//! The decoys served over HTTP: a language-model gateway, an API that
//! never runs out of pages, a `.git` with endless history, a build server
//! whose builds never finish, a password reset by mail, and the services
//! that have a listener or a tunnel of their own (Ollama, Kubernetes,
//! Vault).

use super::*;
use crate::lures::decoys::{Decoys, Reset};
use crate::lures::maze::{Rng, hash};
use crate::shell::Shell;
use serde_json::json;

/// What a listener serves.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Mode {
    /// The web site, with whichever decoys the sensor runs.
    #[default]
    Site,
    /// Only the Ollama API.
    Ollama,
    /// Only the Kubernetes API and the kubelet's.
    Kube,
    /// Only the Vault API of that internal host.
    Vault(String),
}

/// Most tokens one completion is given, and lines of build log a poll.
const MAX_TOKENS: usize = 512;
const LOG_LINES: usize = 40;
const LOG_WIDTH: usize = 96;
/// How long a build waits for an executor.
const QUEUE_WAIT: u64 = 90;
/// Longest a reply that is not streamed is held.
const MAX_HOLD: Duration = Duration::from_secs(20);

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn tagged(mut response: Response, decoy: &str) -> Response {
    response.fields.insert("decoy".into(), Value::from(decoy));
    response
}

fn body_json(request: &Request) -> Value {
    serde_json::from_slice(&request.body).unwrap_or(Value::Null)
}

fn query_number(request: &Request, names: &[&str]) -> Option<u64> {
    request_param(request, names)?.parse().ok()
}

pub(super) fn route(
    request: &Request,
    settings: &WebSettings,
    peer: SocketAddr,
) -> Option<Response> {
    let decoys = settings.decoys.as_ref()?;
    match &settings.mode {
        Mode::Ollama => Some(tagged(
            llm(request, settings, decoys, true).unwrap_or_else(|| {
                if request.path == "/" {
                    Response::new(200, "text/plain; charset=utf-8", "Ollama is running")
                } else {
                    Response::new(404, "text/plain", "404 page not found\n")
                }
            }),
            "llm",
        )),
        Mode::Kube => Some(tagged(kube(request, settings, decoys, peer), "kube")),
        Mode::Vault(host) => Some(tagged(vault(request, decoys, peer, host), "vault")),
        Mode::Site => {
            let path = request.path.as_str();
            if decoys.has("llm") && path.starts_with("/v1/") {
                return llm(request, settings, decoys, false).map(|found| tagged(found, "llm"));
            }
            if decoys.has("git") && path.starts_with("/hooks/") {
                return Some(tagged(git_hook(request, decoys, peer), "git"));
            }
            if decoys.has("git") && (path == "/scm/site.git" || path.starts_with("/scm/site.git/"))
            {
                return Some(tagged(git_remote(request, settings, decoys, peer), "git"));
            }
            if decoys.has("git") && path.starts_with("/.git/") && path != "/.git/config" {
                return Some(tagged(git(request, settings, decoys, peer), "git"));
            }
            if decoys.has("api") && (path.starts_with("/api/v1") || path == "/graphql") {
                return api(request, settings, decoys, peer.ip()).map(|found| tagged(found, "api"));
            }
            if decoys.has("ci") && (path == "/jenkins" || path.starts_with("/jenkins/")) {
                return Some(tagged(ci(request, settings, peer), "ci"));
            }
            if decoys.has("reset") && path == "/wp-login.php" {
                return reset(request, settings, decoys, peer).map(|found| tagged(found, "reset"));
            }
            None
        }
    }
}

/// Lines for `/robots.txt` that point at the decoys a sensor runs.
pub(super) fn robots_lines(decoys: &Decoys) -> String {
    let mut lines = String::new();
    for (name, line) in [
        ("api", "Disallow: /api/v1/\n"),
        ("ci", "Disallow: /jenkins/\n"),
        ("git", "Disallow: /.git/\n"),
    ] {
        if decoys.has(name) {
            lines.push_str(line);
        }
    }
    lines
}

// ---- the language-model gateway ----

fn llm_error(status: u16, kind: &str, message: &str) -> Response {
    Response::json(
        status,
        &json!({"error": {"message": message, "type": kind, "param": null, "code": null}}),
    )
}

fn message_text(content: &Value) -> String {
    match content {
        Value::String(text) => text.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|part| part.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

fn llm(
    request: &Request,
    settings: &WebSettings,
    decoys: &Decoys,
    ollama: bool,
) -> Option<Response> {
    let path = request.path.trim_end_matches('/');
    let key = request
        .headers
        .get("authorization")
        .map(|value| value.trim_start_matches("Bearer ").trim().to_string())
        .or_else(|| request.headers.get("x-api-key").cloned());
    let models = decoys.llm_models();
    let created = unix_now();
    let mut response = match (request.method.as_str(), path) {
        ("GET", "/api/version") if ollama => Response::json(200, &json!({"version": "0.5.7"})),
        ("GET", "/api/tags" | "/api/ps") if ollama => Response::json(
            200,
            &json!({"models": models.iter().map(|name| json!({
                "name": format!("{name}:latest"), "model": format!("{name}:latest"),
                "modified_at": "2026-11-02T09:14:07.513Z", "size": 4_683_087_332u64,
                "digest": format!("{:064x}", hash(1, name.as_bytes())),
                "details": {"format": "gguf", "family": "llama", "parameter_size": "8.0B", "quantization_level": "Q4_K_M"},
            })).collect::<Vec<_>>()}),
        ),
        ("POST", "/api/show") if ollama => Response::json(
            200,
            &json!({"modelfile": "FROM gw-large\nPARAMETER temperature 0.7\n", "parameters": "temperature 0.7", "template": "{{ .Prompt }}", "details": {"format": "gguf", "family": "llama"}}),
        ),
        ("GET", "/v1/models") => Response::json(
            200,
            &json!({"object": "list", "data": models.iter().map(|name| json!({
                "id": name, "object": "model", "created": 1_727_000_000, "owned_by": "platform",
            })).collect::<Vec<_>>()}),
        ),
        ("POST", "/v1/embeddings") => {
            let mut rng = Rng::new(hash(3, &request.body));
            let vector: Vec<f64> = (0..256)
                .map(|_| (rng.below(2000) as f64 - 1000.0) / 9000.0)
                .collect();
            Response::json(
                200,
                &json!({"object": "list", "model": "gw-embed", "data": [{"object": "embedding", "index": 0, "embedding": vector}], "usage": {"prompt_tokens": 8, "total_tokens": 8}}),
            )
        }
        ("POST", "/v1/chat/completions" | "/v1/completions" | "/v1/messages" | "/v1/responses")
        | ("POST", "/api/generate" | "/api/chat") => {
            let body = body_json(request);
            let messages = body.get("messages").and_then(Value::as_array);
            let prompt = messages
                .and_then(|messages| {
                    messages.iter().rev().find(|message| {
                        message["role"] != "system" && message["role"] != "assistant"
                    })
                })
                .map(|message| message_text(&message["content"]))
                .or_else(|| body.get("prompt").map(message_text))
                .or_else(|| body.get("input").map(message_text))
                .unwrap_or_default();
            let system = messages
                .and_then(|messages| messages.iter().find(|message| message["role"] == "system"))
                .map(|message| message_text(&message["content"]))
                .or_else(|| body.get("system").map(message_text))
                .unwrap_or_default();
            let model = body
                .get("model")
                .and_then(Value::as_str)
                .unwrap_or(models[0])
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | ':' | '_' | '/'))
                .take(64)
                .collect::<String>();
            let native = path.starts_with("/api/");
            let stream = body
                .get("stream")
                .and_then(Value::as_bool)
                .unwrap_or(native);
            let wanted = [
                "max_tokens",
                "max_completion_tokens",
                "max_output_tokens",
                "num_predict",
            ]
            .iter()
            .find_map(|name| {
                body.get(*name)
                    .or_else(|| body.get("options").and_then(|options| options.get(*name)))
                    .and_then(Value::as_u64)
            })
            .map_or(256, |tokens| usize::try_from(tokens).unwrap_or(MAX_TOKENS));
            let tokens = decoys.completion(&prompt, wanted.min(MAX_TOKENS));
            let stopped = if tokens.len() >= wanted.min(MAX_TOKENS) {
                "length"
            } else {
                "stop"
            };
            let id = format!("chatcmpl-{:016x}", hash(created, prompt.as_bytes()));
            let spread = decoys.pace() * u32::try_from(tokens.len()).unwrap_or(u32::MAX);
            let whole: String = tokens.concat();
            let usage = json!({"prompt_tokens": prompt.len() / 4 + system.len() / 4 + 1, "completion_tokens": tokens.len(), "total_tokens": prompt.len() / 4 + system.len() / 4 + 1 + tokens.len()});
            let mut response = if stream {
                let Some(permit) = decoys.completion_permit() else {
                    let mut busy = llm_error(
                        429,
                        "rate_limit_error",
                        "Rate limit reached for requests. Please retry after 20 seconds.",
                    );
                    busy.extra_headers.push(("Retry-After", "20".to_string()));
                    return Some(busy);
                };
                let mut lines = String::new();
                for token in &tokens {
                    if native {
                        let piece = if path == "/api/chat" {
                            json!({"model": model, "created_at": "2026-12-14T19:00:00.000000Z", "message": {"role": "assistant", "content": token}, "done": false})
                        } else {
                            json!({"model": model, "created_at": "2026-12-14T19:00:00.000000Z", "response": token, "done": false})
                        };
                        lines.push_str(&format!("{piece}\n"));
                    } else {
                        let piece = json!({"id": id, "object": "chat.completion.chunk", "created": created, "model": model, "choices": [{"index": 0, "delta": {"content": token}, "finish_reason": null}]});
                        lines.push_str(&format!("data: {piece}\n\n"));
                    }
                }
                if native {
                    lines.push_str(&format!(
                        "{}\n",
                        json!({"model": model, "created_at": "2026-12-14T19:00:00.000000Z", "response": "", "done": true, "done_reason": stopped, "eval_count": tokens.len(), "prompt_eval_count": prompt.len() / 4 + 1})
                    ));
                } else {
                    lines.push_str(&format!(
                        "data: {}\n\ndata: [DONE]\n\n",
                        json!({"id": id, "object": "chat.completion.chunk", "created": created, "model": model, "choices": [{"index": 0, "delta": {}, "finish_reason": stopped}], "usage": usage})
                    ));
                }
                let mut response = Response::new(
                    200,
                    if native {
                        "application/x-ndjson"
                    } else {
                        "text/event-stream"
                    },
                    lines,
                );
                response
                    .extra_headers
                    .push(("Cache-Control", "no-cache".to_string()));
                if !spread.is_zero() {
                    response.drip = Some(spread.min(crate::lures::decoys::MAX_COMPLETION));
                }
                response.permit = Some(permit);
                response
            } else {
                let mut response = Response::json(
                    200,
                    &if native && path == "/api/chat" {
                        json!({"model": model, "created_at": "2026-12-14T19:00:00.000000Z", "message": {"role": "assistant", "content": whole}, "done": true, "done_reason": stopped, "eval_count": tokens.len()})
                    } else if native {
                        json!({"model": model, "created_at": "2026-12-14T19:00:00.000000Z", "response": whole, "done": true, "done_reason": stopped, "eval_count": tokens.len()})
                    } else if path == "/v1/completions" {
                        json!({"id": id, "object": "text_completion", "created": created, "model": model, "choices": [{"index": 0, "text": whole, "finish_reason": stopped}], "usage": usage})
                    } else {
                        json!({"id": id, "object": "chat.completion", "created": created, "model": model, "choices": [{"index": 0, "message": {"role": "assistant", "content": whole}, "finish_reason": stopped}], "usage": usage})
                    },
                );
                response.hold = spread.min(MAX_HOLD);
                response
            };
            let fields = &mut response.fields;
            fields.insert("llm_model".into(), Value::from(model));
            fields.insert(
                "llm_prompt".into(),
                Value::from(crate::analysis::intel::cut_text(&prompt, 4000)),
            );
            if !system.is_empty() {
                fields.insert(
                    "llm_system".into(),
                    Value::from(crate::analysis::intel::cut_text(&system, 2000)),
                );
            }
            fields.insert(
                "llm_messages".into(),
                Value::from(messages.map_or(1, Vec::len)),
            );
            fields.insert("llm_stream".into(), Value::from(stream));
            fields.insert("llm_tokens".into(), Value::from(tokens.len()));
            response
        }
        _ if ollama => return None,
        _ => llm_error(
            404,
            "invalid_request_error",
            &format!("Unknown request URL: {} {}", request.method, request.path),
        ),
    };
    if !ollama && key.as_deref().is_none_or(str::is_empty) {
        response = llm_error(
            401,
            "invalid_request_error",
            "You didn't provide an API key. Provide it in an Authorization header using Bearer auth (i.e. Authorization: Bearer YOUR_KEY). Keys for this gateway are issued per service; see AI_GATEWAY_KEY in the service's environment.",
        );
    }
    response.fields.insert(
        "llm_api".into(),
        Value::from(if ollama { "ollama" } else { "openai" }),
    );
    if let Some(key) = key {
        response.fields.insert(
            "llm_key".into(),
            Value::from(crate::analysis::intel::cut_text(&key, 200)),
        );
    }
    let _ = settings;
    Some(response)
}

// ---- the API that never runs out ----

const RESOURCES: [&str; 5] = ["users", "orders", "invoices", "tokens", "customers"];

fn api_row(decoys: &Decoys, peer: IpAddr, seed: u64, resource: &str, id: u64) -> Value {
    const FIRST: &[&str] = &[
        "dana", "ravi", "sam", "ines", "noah", "maya", "liam", "olga", "ben", "kira",
    ];
    const LAST: &[&str] = &[
        "whitfield",
        "menon",
        "okoro",
        "duarte",
        "weiss",
        "ito",
        "novak",
        "hale",
        "brandt",
        "romero",
    ];
    let mut rng = Rng::new(hash(seed, format!("{resource}{id}").as_bytes()));
    let name = format!("{} {}", rng.pick(FIRST), rng.pick(LAST));
    let email = format!(
        "{}{}@example.net",
        name.replace(' ', "."),
        rng.below(90) + 10
    );
    let created = format!(
        "20{:02}-{:02}-{:02}T{:02}:{:02}:00Z",
        19 + rng.below(7),
        1 + rng.below(12),
        1 + rng.below(28),
        rng.below(24),
        rng.below(60)
    );
    match resource {
        "users" | "customers" => {
            json!({"id": id, "name": name, "email": email, "role": rng.pick(&["member", "member", "member", "editor", "admin"]), "last_login_ip": format!("10.{}.{}.{}", rng.below(250), rng.below(250), 1 + rng.below(250)), "created_at": created})
        }
        "orders" => {
            json!({"id": id, "customer_id": 1 + rng.below(90_000), "total": format!("{}.{:02}", 5 + rng.below(900), rng.below(100)), "status": rng.pick(&["paid", "shipped", "refunded", "pending"]), "created_at": created})
        }
        "invoices" => {
            json!({"id": id, "order_id": 1 + rng.below(400_000), "number": format!("INV-{:06}", 20_000 + id), "amount_due": format!("{}.00", rng.below(5000)), "due": created})
        }
        _ => {
            json!({"id": id, "user_id": 1 + rng.below(48_000), "label": rng.pick(&["ci", "mobile", "integration", "backup", "reporting"]), "token": decoys.api_token(peer, id), "scopes": ["read"], "created_at": created})
        }
    }
}

fn api(
    request: &Request,
    settings: &WebSettings,
    decoys: &Decoys,
    peer: IpAddr,
) -> Option<Response> {
    let seed = hash(0x0061_7069, settings.hostname.as_bytes());
    if request.path == "/graphql" {
        return Some(graphql(request, decoys, peer, seed));
    }
    // The tokens are keys minted for the address that lists them; the tag
    // logged here is the one such a key carries when it is used.
    let issued = |response: &mut Response, resource: &str| {
        if resource == "tokens" {
            response.fields.insert(
                "api_issue_tag".into(),
                Value::from(decoys.api_issue_tag(peer)),
            );
        }
    };
    let rest = request.path.strip_prefix("/api/v1")?.trim_matches('/');
    let mut parts = rest.split('/');
    let resource = parts.next().unwrap_or("");
    if resource.is_empty() {
        return Some(Response::json(
            200,
            &json!({"version": "1.14", "resources": RESOURCES.iter().map(|name| json!({"name": name, "href": format!("/api/v1/{name}?page=1&per_page=25")})).collect::<Vec<_>>(), "graphql": "/graphql"}),
        ));
    }
    // Other things live under /api/v1; only these are this decoy's.
    let resource = RESOURCES.iter().find(|name| **name == resource)?;
    if let Some(id) = parts.next() {
        let id = id.parse::<u64>().ok()?;
        let mut response = Response::json(200, &api_row(decoys, peer, seed, resource, id));
        response
            .fields
            .insert("api_resource".into(), Value::from(*resource));
        issued(&mut response, resource);
        return Some(response);
    }
    let per_page = query_number(request, &["per_page", "limit", "page_size"])
        .unwrap_or(25)
        .clamp(1, 100);
    let page = query_number(request, &["page"])
        .or_else(|| {
            query_number(request, &["cursor", "after", "offset"])
                .map(|offset| offset / per_page + 1)
        })
        .unwrap_or(1)
        .clamp(1, u64::from(u32::MAX));
    // There is always more: the total grows a little faster than a client
    // can page through it.
    let total = 48_211
        + hash(seed, resource.as_bytes()) % 400_000
        + unix_now() % 86_400 / 3
        + page * per_page;
    let first = (page - 1) * per_page + 1;
    let rows: Vec<Value> = (first..first + per_page)
        .map(|id| api_row(decoys, peer, seed, resource, id))
        .collect();
    let next = format!("/api/v1/{resource}?page={}&per_page={per_page}", page + 1);
    let mut response = Response::json(
        200,
        &json!({"data": rows, "meta": {"page": page, "per_page": per_page, "total": total, "total_pages": total.div_ceil(per_page), "next": next, "next_cursor": first + per_page - 1}}),
    );
    response
        .extra_headers
        .push(("Link", format!("<{next}>; rel=\"next\"")));
    response
        .extra_headers
        .push(("X-Total-Count", total.to_string()));
    response
        .fields
        .insert("api_resource".into(), Value::from(*resource));
    response.fields.insert("api_page".into(), Value::from(page));
    issued(&mut response, resource);
    Some(response)
}

fn graphql(request: &Request, decoys: &Decoys, peer: IpAddr, seed: u64) -> Response {
    let query = body_json(request)
        .get("query")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| request_param(request, &["query"]))
        .unwrap_or_default();
    let mut response = if query.contains("__schema") || query.contains("__type") {
        const WORDS: &[&str] = &[
            "Account", "Billing", "Audit", "Session", "Invoice", "Payment", "Shipment", "Customer",
            "Token", "Role", "Policy", "Report", "Export", "Webhook", "Tenant", "Ledger",
        ];
        const KINDS: &[&str] = &[
            "Connection",
            "Edge",
            "Payload",
            "Input",
            "Filter",
            "Order",
            "Node",
            "Summary",
            "History",
            "Settings",
            "Event",
            "Result",
            "Draft",
            "Batch",
            "Link",
        ];
        let scalar = |name: &str| json!({"kind": "SCALAR", "name": name, "ofType": null});
        let types: Vec<Value> = WORDS
            .iter()
            .flat_map(|word| KINDS.iter().map(move |kind| format!("{word}{kind}")))
            .map(|name| {
                let mut rng = Rng::new(hash(seed, name.as_bytes()));
                let fields: Vec<Value> = (0..6 + rng.below(8))
                    .map(|index| json!({"name": format!("{}{index}", rng.pick(&["id", "node", "edges", "cursor", "total", "owner", "secret", "createdAt", "status", "items"])), "args": [], "type": scalar(rng.pick(&["String", "ID", "Int", "Boolean"])), "isDeprecated": false, "deprecationReason": null}))
                    .collect();
                json!({"kind": "OBJECT", "name": name, "description": null, "fields": fields, "inputFields": null, "interfaces": [], "enumValues": null, "possibleTypes": null})
            })
            .collect();
        Response::json(
            200,
            &json!({"data": {"__schema": {"queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"}, "subscriptionType": null, "types": types, "directives": []}}}),
        )
    } else {
        let after = query
            .split("after:")
            .nth(1)
            .and_then(|rest| {
                rest.trim_start()
                    .trim_start_matches('"')
                    .split(|c: char| !c.is_ascii_digit())
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
            .unwrap_or(0);
        let edges: Vec<Value> = (after + 1..after + 26)
            .map(|id| json!({"cursor": id.to_string(), "node": api_row(decoys, peer, seed, "users", id)}))
            .collect();
        Response::json(
            200,
            &json!({"data": {"nodes": {"totalCount": 48_211 + after + 25, "edges": edges, "pageInfo": {"hasNextPage": true, "endCursor": (after + 25).to_string()}}}}),
        )
    };
    response
        .fields
        .insert("api_resource".into(), Value::from("graphql"));
    response.fields.insert(
        "graphql_query".into(),
        Value::from(crate::analysis::intel::cut_text(&query, 4000)),
    );
    response
}

// ---- the repository ----

fn git(request: &Request, settings: &WebSettings, decoys: &Decoys, peer: SocketAddr) -> Response {
    let rest = request.path.strip_prefix("/.git/").unwrap_or("");
    git_path(rest, settings, decoys, peer)
}

fn git_path(rest: &str, settings: &WebSettings, decoys: &Decoys, peer: SocketAddr) -> Response {
    let text = |body: String| Response::new(200, "text/plain", body);
    let head = || decoys.git_head(peer.ip());
    let tag = || decoys.git_tag(peer.ip());
    let mut response = match rest {
        "HEAD" => text("ref: refs/heads/main\n".to_string()),
        "refs/heads/main" | "ORIG_HEAD" => text(format!("{}\n", head())),
        "refs/heads/production" => text(format!("{}\n", decoys.git_production())),
        "refs/tags/v1.0" => text(format!("{}\n", tag())),
        "index" => Response::new(200, "application/octet-stream", decoys.git_index(peer.ip())),
        "FETCH_HEAD" => text(decoys.git_fetch_head(peer.ip())),
        "info/refs" => text(format!(
            "{}\trefs/heads/main\n{}\trefs/heads/production\n{}\trefs/tags/v1.0\n",
            head(),
            decoys.git_production(),
            tag()
        )),
        "packed-refs" => text(format!(
            "# pack-refs with: peeled fully-peeled sorted \n{} refs/heads/main\n{} refs/heads/production\n{} refs/tags/v1.0\n",
            head(),
            decoys.git_production(),
            tag()
        )),
        "objects/info/packs" => text("\n".to_string()),
        "info/exclude" => text(
            "# git ls-files --others --exclude-from=.git/info/exclude\n/vendor/\n.env.local\n"
                .to_string(),
        ),
        "description" => text(
            "Unnamed repository; edit this file 'description' to name the repository.\n"
                .to_string(),
        ),
        "COMMIT_EDITMSG" => text(format!("{}\n", decoys.git_message(peer.ip()))),
        "logs/HEAD" | "logs/refs/heads/main" => text(decoys.git_log(peer.ip())),
        "" => Response::new(
            200,
            "text/html; charset=utf-8",
            "<html><head><title>Index of /.git/</title></head><body><h1>Index of /.git/</h1><hr><pre><a href=\"../\">../</a>\n<a href=\"HEAD\">HEAD</a>\n<a href=\"config\">config</a>\n<a href=\"index\">index</a>\n<a href=\"objects/\">objects/</a>\n<a href=\"refs/\">refs/</a>\n</pre><hr></body></html>\n",
        ),
        _ if rest.starts_with("hooks/") && rest.ends_with(".sample") => {
            text("#!/bin/sh\n# Sample Git hook.\nexit 0\n".to_string())
        }
        _ => match rest.strip_prefix("objects/").map(|id| id.replace('/', "")) {
            Some(id) => match decoys.git_object(peer.ip(), &id) {
                Some((kind, object)) => {
                    let mut response = Response::new(200, "application/octet-stream", object);
                    response
                        .fields
                        .insert("git_object".into(), Value::from(kind));
                    response
                }
                None => error_response(settings.persona, 404),
            },
            None => error_response(settings.persona, 404),
        },
    };
    response.fields.insert(
        "git_path".into(),
        Value::from(crate::analysis::intel::cut_text(rest, 120)),
    );
    response.fields.insert(
        "git_issue_tag".into(),
        Value::from(decoys.git_issue_tag(peer.ip())),
    );
    response
}

fn git_remote(
    request: &Request,
    settings: &WebSettings,
    decoys: &Decoys,
    peer: SocketAddr,
) -> Response {
    let (expected_user, expected_password, remote_path) = decoys.git_remote();
    let rest = request
        .path
        .strip_prefix(remote_path)
        .unwrap_or("")
        .trim_start_matches('/');
    let credentials = request
        .headers
        .get("authorization")
        .and_then(|authorization| {
            let (scheme, encoded) = authorization.split_once(' ')?;
            if !scheme.eq_ignore_ascii_case("basic") {
                return None;
            }
            let decoded = crate::central::base64_decode(encoded.trim())?;
            let decoded = String::from_utf8(decoded).ok()?;
            let (user, password) = decoded.split_once(':')?;
            Some((user.to_string(), password.to_string()))
        });
    let authenticated = credentials
        .as_ref()
        .is_some_and(|(user, password)| user == &expected_user && password == &expected_password);
    let mut response = if authenticated {
        git_path(rest, settings, decoys, peer)
    } else {
        let mut response = error_response(settings.persona, 401);
        response
            .extra_headers
            .push(("WWW-Authenticate", "Basic realm=\"Git\"".to_string()));
        response
    };
    response.fields.insert(
        "git_path".into(),
        Value::from(crate::analysis::intel::cut_text(rest, 120)),
    );
    response.fields.insert(
        "git_remote_user".into(),
        credentials
            .as_ref()
            .map_or(Value::Null, |(user, _)| Value::from(user.as_str())),
    );
    response.fields.insert(
        "git_remote_password".into(),
        credentials.as_ref().map_or(Value::Null, |(_, password)| {
            Value::from(crate::analysis::intel::cut_text(password, 120))
        }),
    );
    if let Some(service) = request_param(request, &["service"]) {
        response
            .fields
            .insert("git_service".into(), Value::from(service));
    }
    response.fields.insert(
        "git_issue_tag".into(),
        Value::from(decoys.git_issue_tag(peer.ip())),
    );
    response
}

fn git_hook(request: &Request, decoys: &Decoys, peer: SocketAddr) -> Response {
    let mut response = Response::json(200, &json!({"ok": true}));
    response.fields.insert(
        "hook_path".into(),
        Value::from(crate::analysis::intel::cut_text(&request.path, 512)),
    );
    response
        .fields
        .insert("hook_method".into(), Value::from(request.method.as_str()));
    response.fields.insert(
        "hook_body".into(),
        Value::from(crate::analysis::intel::cut_text(
            &String::from_utf8_lossy(&request.body),
            4_000,
        )),
    );
    response.fields.insert(
        "git_issue_tag".into(),
        Value::from(decoys.git_issue_tag(peer.ip())),
    );
    response
}

// ---- the build server ----

const JOBS: [&str; 4] = ["build-web", "deploy-prod", "db-migrate", "nightly-backup"];

fn log_line(seed: u64, job: &str, index: u64) -> String {
    const STEPS: &[&str] = &[
        "Fetching changes from the remote Git repository",
        "Checking out Revision",
        "Restoring cache",
        "npm ci --prefer-offline",
        "Running unit tests",
        "Compiling assets",
        "docker build -t registry.internal/web",
        "Pushing layer",
        "Waiting for layer to be pushed",
        "Uploading artifact",
        "Running integration tests",
        "Retrying (attempt 2 of 5) after connection reset",
        "Scanning image for vulnerabilities",
    ];
    let mut rng = Rng::new(hash(seed, format!("{job}{index}").as_bytes()));
    let line = if index > 400 && index % 20 == 1 {
        "[Pipeline] input: Deploy to production? Waiting for approval by release-managers (Proceed or Abort)".to_string()
    } else if index > 400 {
        format!(
            "[Pipeline] waiting for input (id Deploy) for {} min",
            (index - 400) / 2
        )
    } else {
        format!(
            "[{:02}:{:02}:{:02}] {} {:x} ({}%)",
            index / 3600 % 24,
            index / 60 % 60,
            index % 60,
            rng.pick(STEPS),
            rng.below(0xff_ffff),
            index / 4
        )
    };
    format!("{line:<width$.width$}\n", width = LOG_WIDTH - 1)
}

fn ci(request: &Request, settings: &WebSettings, peer: SocketAddr) -> Response {
    let seed = hash(0x6369, settings.hostname.as_bytes());
    let rest = request
        .path
        .strip_prefix("/jenkins")
        .unwrap_or("")
        .trim_matches('/');
    let parts: Vec<&str> = rest.split('/').filter(|part| !part.is_empty()).collect();
    let post = request.method == "POST";
    let now = unix_now();
    let job_json = |job: &str| {
        let last = 400 + hash(seed, job.as_bytes()) % 50;
        json!({"_class": "org.jenkinsci.plugins.workflow.job.WorkflowJob", "name": job, "url": format!("/jenkins/job/{job}/"), "color": "blue_anime", "buildable": true, "inQueue": true, "lastBuild": {"number": last, "url": format!("/jenkins/job/{job}/{last}/")}, "nextBuildNumber": last + 1})
    };
    let known = |job: &str| JOBS.contains(&job);
    let mut response = match parts.as_slice() {
        [] | ["api", "json"] if parts.is_empty() && !request_param(request, &["format"]).is_some() => Response::new(
            200,
            "text/html;charset=utf-8",
            format!(
                "<!DOCTYPE html><html><head><title>Dashboard [Jenkins]</title></head><body id=\"jenkins\"><div id=\"page-header\"><a href=\"/jenkins/\">Jenkins</a> <a href=\"/jenkins/script\">Script Console</a> <a href=\"/jenkins/api/json\">REST API</a></div><table id=\"projectstatus\">{}</table><div class=\"page-footer\">Jenkins 2.426.3</div></body></html>\n",
                JOBS.iter().map(|job| format!("<tr><td><a href=\"/jenkins/job/{job}/\">{job}</a></td><td>In progress</td><td><a href=\"/jenkins/job/{job}/build\">Build Now</a></td></tr>")).collect::<String>()
            ),
        ),
        [] | ["api", "json"] => Response::json(200, &json!({"_class": "hudson.model.Hudson", "mode": "NORMAL", "nodeDescription": "the Jenkins controller's built-in node", "numExecutors": 2, "useSecurity": false, "jobs": JOBS.iter().map(|job| job_json(job)).collect::<Vec<_>>()})),
        ["crumbIssuer", "api", "json"] => Response::json(200, &json!({"_class": "hudson.security.csrf.DefaultCrumbIssuer", "crumb": format!("{:064x}", hash(seed, &peer.ip().to_string().into_bytes())), "crumbRequestField": "Jenkins-Crumb"})),
        ["script" | "scriptText"] if post => {
            let script = request_param(request, &["script"]).unwrap_or_default();
            let mut response = Response::new(200, "text/plain;charset=utf-8", "Result: java.util.concurrent.TimeoutException: script is queued behind 3 others on the built-in node; try again\n");
            response.hold = if settings.decoys.as_ref().is_some_and(|decoys| decoys.pace().is_zero()) { Duration::ZERO } else { Duration::from_secs(12) };
            response.fields.insert("ci_script".into(), Value::from(crate::analysis::intel::cut_text(&script, 4000)));
            response
        }
        ["script"] => Response::new(200, "text/html;charset=utf-8", "<!DOCTYPE html><html><head><title>Script Console [Jenkins]</title></head><body><h1>Script Console</h1><form method=\"post\" action=\"/jenkins/script\"><textarea name=\"script\"></textarea><input type=\"submit\" value=\"Run\"></form></body></html>\n"),
        ["job", job] | ["job", job, "api", "json"] if known(job) => Response::json(200, &job_json(job)),
        ["job", job, "build" | "buildWithParameters"] if known(job) => {
            let mut response = Response::new(201, "text/plain", "");
            response.extra_headers.push(("Location", format!("/jenkins/queue/item/{now}/")));
            response.fields.insert("ci_job".into(), Value::from(*job));
            response
        }
        ["queue", "item", id] | ["queue", "item", id, "api", "json"] => match id.parse::<u64>().ok().filter(|id| *id <= now && now - id < 7 * 86_400) {
            Some(id) => {
                let waited = now - id;
                let job = JOBS[(id % JOBS.len() as u64) as usize];
                let left = QUEUE_WAIT.saturating_sub(waited);
                let mut item = json!({"_class": "hudson.model.Queue$WaitingItem", "id": id, "inQueueSince": id * 1000, "task": {"name": job, "url": format!("/jenkins/job/{job}/")}, "blocked": left > 0, "buildable": left == 0, "stuck": false});
                if left > 0 {
                    item["why"] = Value::from(format!("Waiting for next available executor ({} builds ahead)", 1 + left / 30));
                } else {
                    let number = 400 + id % 50;
                    item["executable"] = json!({"number": number, "url": format!("/jenkins/job/{job}/{number}/")});
                }
                let mut response = Response::json(200, &item);
                if left > 0 {
                    response.extra_headers.push(("Retry-After", left.min(30).to_string()));
                }
                response.fields.insert("ci_waited_s".into(), Value::from(waited));
                response
            }
            None => error_response(settings.persona, 404),
        },
        ["job", job, number] | ["job", job, number, "api", "json"] if known(job) && number.parse::<u64>().is_ok() => Response::json(200, &json!({"_class": "org.jenkinsci.plugins.workflow.job.WorkflowRun", "number": number.parse::<u64>().unwrap_or(0), "building": true, "result": null, "duration": 0, "estimatedDuration": 1_412_000, "url": format!("/jenkins/job/{job}/{number}/"), "actions": [{"_class": "org.jenkinsci.plugins.workflow.support.steps.input.InputAction"}]})),
        ["job", job, number, "consoleText"] | ["job", job, number, "logText", "progressiveText" | "progressiveHtml"] if known(job) && number.parse::<u64>().is_ok() => {
            let start = query_number(request, &["start"]).unwrap_or(0);
            let first = start / LOG_WIDTH as u64;
            let lines: String = (first..first + LOG_LINES as u64).map(|index| log_line(seed, job, index)).collect();
            let size = (first + LOG_LINES as u64) * LOG_WIDTH as u64;
            let mut response = Response::new(200, "text/plain;charset=utf-8", lines);
            response.extra_headers.push(("X-Text-Size", size.to_string()));
            response.extra_headers.push(("X-More-Data", "true".to_string()));
            if start > 0 && !settings.decoys.as_ref().is_some_and(|decoys| decoys.pace().is_zero()) {
                response.hold = Duration::from_secs(3);
            }
            response.fields.insert("ci_job".into(), Value::from(*job));
            response.fields.insert("ci_log_offset".into(), Value::from(start));
            response
        }
        ["job", job, number, "input", ..] | ["job", job, number, "wfapi", ..] if known(job) && number.parse::<u64>().is_ok() => {
            // Approval is somebody else's to give: the change desk's.
            let message = match &settings.desk {
                Some(desk) if post => {
                    let view = desk.file(Some(peer.ip()), &settings.hostname, "jenkins");
                    format!("Deploy requires an approved change ticket. {} has been filed for this build: answer it at {}api/tickets/{} and proceed when it is approved.", view.id, crate::lures::desk::PREFIX, view.id)
                }
                _ => "Deploy requires approval by a member of release-managers. You are not a member.".to_string(),
            };
            let mut response = Response::json(403, &json!({"status": "pending-approval", "message": message}));
            response.fields.insert("ci_job".into(), Value::from(*job));
            response
        }
        _ => error_response(settings.persona, 404),
    };
    response
        .extra_headers
        .push(("X-Jenkins", "2.426.3".to_string()));
    response
}

// ---- password reset by mail ----

fn reset_page(title: &str, body: &str) -> Response {
    Response::new(
        200,
        "text/html; charset=utf-8",
        format!(
            "<!doctype html><html><head><title>{title} &lsaquo; WordPress</title></head><body class=\"login\"><h1>{title}</h1>{body}<p id=\"nav\"><a href=\"/wp-login.php\">Log in</a> | <a href=\"/wp-login.php?action=lostpassword\">Lost your password?</a></p></body></html>\n"
        ),
    )
}

fn reset(
    request: &Request,
    settings: &WebSettings,
    decoys: &Decoys,
    peer: SocketAddr,
) -> Option<Response> {
    let action = request_param(request, &["action"])?;
    let clean = |value: Option<String>| -> String {
        value
            .unwrap_or_default()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            .take(60)
            .collect()
    };
    let post = request.method == "POST";
    let login = clean(request_param(request, &["user_login", "login", "log"]));
    let key = clean(request_param(request, &["key", "rp_key"]));
    let site = format!(
        "http://{}",
        request
            .headers
            .get("host")
            .map_or(settings.hostname.as_str(), String::as_str)
    );
    let code_form = |note: &str| {
        reset_page(
            "Reset Password",
            &format!(
                "<p class=\"message\">{note}</p><form method=\"post\" action=\"/wp-login.php?action=resetpass\"><input type=\"hidden\" name=\"rp_key\" value=\"{key}\"><input type=\"hidden\" name=\"login\" value=\"{login}\"><label>Verification code<input name=\"code\" autocomplete=\"one-time-code\"></label><label>New password<input name=\"pass1\" type=\"password\"></label><input type=\"submit\" value=\"Save Password\"></form>"
            ),
        )
    };
    let (step, mut response) = match action.as_str() {
        "lostpassword" | "retrievepassword" if post && !login.is_empty() => {
            decoys.request_reset(peer.ip(), &login, &site);
            (
                "requested",
                reset_page(
                    "Check your email",
                    &format!(
                        "<p class=\"message\">Check your email for the confirmation link, then visit the login page. It was sent to the address on file for <strong>{login}</strong> ({login}@{}); mail for this site is read over IMAP on this host.</p>",
                        settings.hostname
                    ),
                ),
            )
        }
        "lostpassword" | "retrievepassword" => (
            "form",
            reset_page(
                "Lost Password",
                "<p class=\"message\">Please enter your username or email address. You will receive an email message with instructions on how to reset your password.</p><form method=\"post\" action=\"/wp-login.php?action=lostpassword\"><label>Username or Email Address<input name=\"user_login\"></label><input type=\"submit\" value=\"Get New Password\"></form>",
            ),
        ),
        "rp" | "resetpass" => {
            let outcome = match request_param(request, &["code"]) {
                Some(code) if post => decoys.finish_reset(peer.ip(), &login, &key, &code),
                _ => decoys.follow_reset(peer.ip(), &login, &key),
            };
            match outcome {
                Reset::Expired => (
                    "expired_link",
                    reset_page(
                        "Lost Password",
                        "<div id=\"login_error\"><strong>Error:</strong> Your password reset link has expired. Please request a new link below.</div>",
                    ),
                ),
                Reset::Invalid => (
                    "invalid_link",
                    reset_page(
                        "Lost Password",
                        "<div id=\"login_error\"><strong>Error:</strong> Your password reset link appears to be invalid. Please request a new link below.</div>",
                    ),
                ),
                Reset::CodeSent => (
                    "code_sent",
                    code_form(
                        "This account uses two-step verification. A six-digit code has been sent to your email; it can take up to a minute to arrive and is valid for 90 seconds.",
                    ),
                ),
                Reset::WrongCode => (
                    "wrong_code",
                    code_form(
                        "<strong>Error:</strong> That code is incorrect or has expired. A new code has been sent to your email.",
                    ),
                ),
                Reset::Done => {
                    let mut done = reset_page(
                        "Password Reset",
                        "<p class=\"message\">Your password has been reset. <a href=\"/wp-login.php\">Log in</a></p>",
                    );
                    if let Some(webshell) = &settings.webshell {
                        done.extra_headers.push((
                            "Set-Cookie",
                            format!(
                                "wordpress_logged_in={}; path=/; HttpOnly",
                                webshell.session(&login)
                            ),
                        ));
                    }
                    ("done", done)
                }
            }
        }
        _ => return None,
    };
    response
        .fields
        .insert("reset_step".into(), Value::from(step));
    if !login.is_empty() {
        response
            .fields
            .insert("reset_login".into(), Value::from(login));
    }
    Some(response)
}

// ---- Kubernetes ----

fn kube_status(code: u16, reason: &str, message: &str) -> Response {
    Response::json(
        code,
        &json!({"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure", "message": message, "reason": reason, "code": code}),
    )
}

/// One made-up object of `kind` in `namespace`.
pub(crate) fn kube_item(seed: u64, kind: &str, namespace: &str, index: u64) -> Value {
    const APPS: &[&str] = &[
        "api", "worker", "billing", "auth", "ingest", "search", "notify", "ledger", "cron",
        "gateway",
    ];
    let mut rng = Rng::new(hash(seed, format!("{kind}/{namespace}/{index}").as_bytes()));
    let app = *rng.pick(APPS);
    let suffix = crate::lures::decoys::token(hash(seed ^ index, namespace.as_bytes()), 5)
        .to_ascii_lowercase();
    let uid = format!(
        "{:08x}-{:04x}-4{:03x}-9{:03x}-{:012x}",
        rng.below(u32::MAX as usize),
        rng.below(0xffff),
        rng.below(0xfff),
        rng.below(0xfff),
        hash(seed, &index.to_le_bytes()) & 0xffff_ffff_ffff
    );
    let meta = |name: String| json!({"name": name, "namespace": namespace, "uid": uid, "creationTimestamp": "2026-09-14T08:11:27Z", "labels": {"app": app}});
    match kind {
        "namespaces" => {
            json!({"metadata": {"name": format!("team-{app}-{suffix}"), "uid": format!("{:032x}", hash(seed, &index.to_le_bytes())), "creationTimestamp": "2026-03-02T10:00:00Z"}, "status": {"phase": "Active"}})
        }
        "secrets" => {
            json!({"metadata": meta(format!("{app}-credentials-{suffix}")), "type": "Opaque", "data": {"username": super::base64_encode(app.as_bytes()), "password": super::base64_encode(crate::lures::decoys::token(hash(seed ^ 0x73, format!("{namespace}{index}").as_bytes()), 24).as_bytes())}})
        }
        "nodes" => {
            json!({"metadata": {"name": format!("node-{:02}", index + 1), "labels": {"kubernetes.io/os": "linux"}}, "status": {"nodeInfo": {"kubeletVersion": "v1.29.4", "osImage": "Ubuntu 24.04.1 LTS"}, "addresses": [{"type": "InternalIP", "address": format!("10.240.0.{}", 10 + index)}]}})
        }
        "configmaps" => {
            json!({"metadata": meta(format!("{app}-config-{suffix}")), "data": {"LOG_LEVEL": "info", "UPSTREAM": format!("http://{app}.{namespace}.svc:8080")}})
        }
        _ => {
            json!({"metadata": meta(format!("{app}-{}-{suffix}", crate::lures::decoys::token(index, 9).to_ascii_lowercase())), "spec": {"nodeName": format!("node-{:02}", 1 + rng.below(12)), "containers": [{"name": app, "image": format!("registry.internal/{app}:1.{}.{}", rng.below(40), rng.below(20))}]}, "status": {"phase": "Running", "podIP": format!("10.42.{}.{}", rng.below(250), 2 + rng.below(250))}})
        }
    }
}

fn kube(request: &Request, settings: &WebSettings, decoys: &Decoys, peer: SocketAddr) -> Response {
    let seed = hash(0x006b_3873, settings.hostname.as_bytes());
    let path = request.path.trim_end_matches('/');
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    let list = |kind: &str, namespace: &str| {
        let limit = query_number(request, &["limit"])
            .unwrap_or(500)
            .clamp(1, 500);
        let from = request_param(request, &["continue"])
            .and_then(|token| u64::from_str_radix(&token, 16).ok())
            .unwrap_or(0)
            .min(u64::from(u32::MAX));
        let items: Vec<Value> = (from..from + limit)
            .map(|index| kube_item(seed, kind, namespace, index))
            .collect();
        let class = match kind {
            "namespaces" => "NamespaceList",
            "secrets" => "SecretList",
            "nodes" => "NodeList",
            "configmaps" => "ConfigMapList",
            _ => "PodList",
        };
        let mut response = Response::json(
            200,
            &json!({"kind": class, "apiVersion": "v1", "metadata": {"resourceVersion": (88_000_000 + unix_now() % 1_000_000).to_string(), "continue": format!("{:x}", from + limit), "remainingItemCount": 250_000 - (from + limit).min(200_000)}, "items": items}),
        );
        response
            .fields
            .insert("kube_resource".into(), Value::from(kind));
        response
            .fields
            .insert("kube_offset".into(), Value::from(from));
        response
    };
    const KINDS: [&str; 5] = ["namespaces", "pods", "secrets", "nodes", "configmaps"];
    match parts.as_slice() {
        ["version"] => Response::json(
            200,
            &json!({"major": "1", "minor": "29", "gitVersion": "v1.29.4", "gitCommit": "55019c83b0fd51ef4ced8c29eec2c4847f896e74", "gitTreeState": "clean", "buildDate": "2024-04-16T15:05:51Z", "goVersion": "go1.21.9", "compiler": "gc", "platform": "linux/amd64"}),
        ),
        ["healthz" | "livez" | "readyz"] => Response::new(200, "text/plain", "ok"),
        [] => Response::json(
            200,
            &json!({"paths": ["/api", "/api/v1", "/apis", "/healthz", "/version"]}),
        ),
        ["api"] => Response::json(
            200,
            &json!({"kind": "APIVersions", "versions": ["v1"], "serverAddressByClientCIDRs": [{"clientCIDR": "0.0.0.0/0", "serverAddress": "10.240.0.4:6443"}]}),
        ),
        ["apis"] => Response::json(
            200,
            &json!({"kind": "APIGroupList", "apiVersion": "v1", "groups": [{"name": "apps", "versions": [{"groupVersion": "apps/v1", "version": "v1"}]}, {"name": "batch", "versions": [{"groupVersion": "batch/v1", "version": "v1"}]}]}),
        ),
        ["api", "v1"] => Response::json(
            200,
            &json!({"kind": "APIResourceList", "groupVersion": "v1", "resources": KINDS.iter().map(|kind| json!({"name": kind, "namespaced": *kind != "namespaces" && *kind != "nodes", "kind": kind, "verbs": ["get", "list", "watch"]})).collect::<Vec<_>>()}),
        ),
        ["api", "v1", kind] if KINDS.contains(kind) => list(kind, "default"),
        ["api", "v1", "namespaces", namespace, kind] if KINDS.contains(kind) => {
            list(kind, namespace)
        }
        ["api", "v1", "namespaces", namespace, kind, name] if KINDS.contains(kind) => {
            let mut item = kube_item(seed, kind, namespace, hash(seed, name.as_bytes()) % 100_000);
            item["metadata"]["name"] = Value::from(*name);
            Response::json(200, &item)
        }
        // The kubelet: its pods, and commands run in them.
        ["pods" | "runningpods"] => list("pods", "default"),
        ["run" | "exec", namespace, pod, container] => {
            let command = request_param(request, &["cmd", "command"]).unwrap_or_default();
            let pod: String = pod
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                .take(60)
                .collect();
            let mut shell = Shell::new_with_web_server("root", pod, settings.persona)
                .with_peer_address(peer.ip())
                .with_extras(settings.shell_extras.clone());
            let result = shell.run_line(&command);
            let mut response = Response::new(200, "text/plain", result.text);
            response.hold = if decoys.pace().is_zero() {
                Duration::ZERO
            } else {
                shell.take_delay().min(MAX_HOLD)
            };
            for executed in shell.take_executed() {
                crate::services::ssh::record_service_executed_command(
                    &settings.events,
                    &peer.to_string(),
                    Some("root"),
                    "kubelet",
                    &format!("{namespace}/{container}"),
                    "http",
                    executed,
                );
            }
            response
                .fields
                .insert("kube_resource".into(), Value::from("exec"));
            response
        }
        _ => {
            let _ = decoys;
            kube_status(
                404,
                "NotFound",
                &format!(
                    "the server could not find the requested resource ({})",
                    crate::analysis::intel::cut_text(path, 80)
                ),
            )
        }
    }
}

// ---- Vault ----

fn vault(request: &Request, decoys: &Decoys, peer: SocketAddr, host: &str) -> Response {
    let path = request.path.trim_end_matches('/');
    let write = matches!(request.method.as_str(), "POST" | "PUT");
    let status = |seal: crate::lures::decoys::Seal| json!({"type": "shamir", "initialized": true, "sealed": seal.sealed, "t": crate::lures::decoys::THRESHOLD, "n": crate::lures::decoys::SHARES, "progress": seal.progress, "nonce": if seal.progress > 0 { format!("{:08x}-4c1e-9a3f-b7d2-{:012x}", hash(1, host.as_bytes()) as u32, hash(2, host.as_bytes()) & 0xffff_ffff_ffff) } else { String::new() }, "version": "1.15.4", "build_date": "2023-12-04T17:45:28Z", "migration": false, "cluster_name": format!("vault-{host}"), "recovery_seal": false, "storage_type": "raft"});
    let (action, mut response) = match path {
        "/v1/sys/seal-status" => (
            "status",
            Response::json(200, &status(decoys.unseal(peer.ip(), None))),
        ),
        "/v1/sys/init" => ("status", Response::json(200, &json!({"initialized": true}))),
        "/v1/sys/health" => {
            let seal = decoys.unseal(peer.ip(), None);
            (
                "status",
                Response::json(
                    if seal.sealed { 503 } else { 200 },
                    &json!({"initialized": true, "sealed": seal.sealed, "standby": false, "version": "1.15.4", "cluster_name": format!("vault-{host}")}),
                ),
            )
        }
        "/v1/sys/unseal" if write => {
            let body = body_json(request);
            if body.get("reset").and_then(Value::as_bool) == Some(true) {
                decoys.reseal(peer.ip());
            }
            let key = body.get("key").and_then(Value::as_str);
            let seal = decoys.unseal(peer.ip(), key);
            let mut response = if key.is_some() && seal.share.is_none() {
                Response::json(
                    400,
                    &json!({"errors": ["'key' must be a valid hex or base64 string"]}),
                )
            } else {
                Response::json(200, &status(seal))
            };
            response
                .fields
                .insert("vault_progress".into(), Value::from(seal.progress));
            response
                .fields
                .insert("vault_sealed".into(), Value::from(seal.sealed));
            if let Some(share) = seal.share {
                response
                    .fields
                    .insert("vault_share".into(), Value::from(share + 1));
            }
            ("unseal", response)
        }
        "" | "/ui" => {
            let mut response = Response::new(
                307,
                "text/html; charset=utf-8",
                "<a href=\"/ui/\">Temporary Redirect</a>.\n\n",
            );
            response
                .extra_headers
                .push(("Location", "/ui/".to_string()));
            ("status", response)
        }
        _ if path.starts_with("/v1/") => {
            if decoys.unseal(peer.ip(), None).sealed {
                (
                    "read",
                    Response::json(503, &json!({"errors": ["Vault is sealed"]})),
                )
            } else {
                let data: Map<String, Value> = decoys
                    .secret(path)
                    .into_iter()
                    .map(|(name, value)| (name.to_string(), Value::from(value)))
                    .collect();
                (
                    "read",
                    Response::json(
                        200,
                        &json!({"request_id": format!("{:032x}", hash(4, path.as_bytes())), "lease_id": "", "renewable": false, "lease_duration": 0, "data": {"data": data, "metadata": {"version": 3, "destroyed": false}}, "warnings": ["this node lost its HSM heartbeat and will seal again shortly"]}),
                    ),
                )
            }
        }
        _ => ("status", Response::json(404, &json!({"errors": []}))),
    };
    response
        .extra_headers
        .push(("Cache-Control", "no-store".to_string()));
    response
        .fields
        .insert("vault_action".into(), Value::from(action));
    response
        .fields
        .insert("vault_host".into(), Value::from(host));
    response
}

#[cfg(test)]
mod tests {
    use super::super::tests::{exchange, read_events, settings, temp_log};
    use super::*;
    use crate::config::LogFormat;

    const PEER: &str = "203.0.113.77:4000";

    fn decoy_settings(name: &str, mode: Mode) -> (WebSettings, std::path::PathBuf) {
        let log = temp_log(name);
        let mut settings = settings(WebServer::Nginx);
        let games = Arc::new(crate::lures::games::Games::new("webhost", Duration::ZERO));
        settings.events =
            EventLogger::new(Some(&log), LogFormat::Vector, "webhost".into(), None, None)
                .unwrap()
                .with_games(games.clone());
        settings.keys = Some(games.clone());
        settings.decoys = Some(Arc::new(Decoys::new(
            "webhost",
            &[],
            crate::lures::decoys::NAMES.len(),
            Duration::ZERO,
            Some(games),
        )));
        settings.mode = mode;
        (settings, log)
    }

    #[tokio::test]
    async fn leak_files_are_served_on_plain_sensors_and_callback_use_is_tagged() {
        let log = temp_log("leaks");
        let mut settings = settings(WebServer::Nginx);
        let keys = Arc::new(crate::lures::games::Games::new("webhost", Duration::ZERO));
        settings.events =
            EventLogger::new(Some(&log), LogFormat::Vector, "webhost".into(), None, None)
                .unwrap()
                .with_games(keys.clone());
        settings.keys = Some(keys.clone());

        let env = get(&settings, "/.env").await;
        assert!(env.starts_with("HTTP/1.1 200 OK"), "{env}");
        assert!(body(&env).contains("DB_HOST=webhost"));
        let password = body(&env)
            .lines()
            .find_map(|line| line.strip_prefix("DB_PASSWORD="))
            .unwrap();
        let canary = keys.check(password).unwrap();
        assert_eq!(canary.source, "leak");
        assert!(canary.fields().contains_key("canary_issue_tag"));

        let secret = get(&settings, "/secrets.json").await;
        let secret: Value = serde_json::from_str(body(&secret)).unwrap();
        assert_eq!(secret["database"]["host"], "webhost");
        assert_eq!(
            keys.check(secret["api_key"].as_str().unwrap())
                .unwrap()
                .source,
            "leak"
        );

        let kube = get(&settings, "/k8s/secrets.yaml").await;
        assert!(body(&kube).contains("kind: Secret"));
        assert!(
            keys.check(
                body(&kube)
                    .lines()
                    .find_map(|line| line.strip_prefix("  DB_PASSWORD: "))
                    .unwrap()
            )
            .is_some()
        );

        let archive = get(&settings, "/site.zip").await;
        assert!(
            archive.contains("Content-Type: application/zip"),
            "{archive}"
        );
        assert!(body(&archive).starts_with("PK\u{3}\u{4}"));
        assert!(body(&archive).contains("config/database.php"));

        let callback = post(&settings, "/hooks/deploy/used", "text/plain", password).await;
        assert!(callback.starts_with("HTTP/1.1 200 OK"), "{callback}");
        let events = read_events(&log);
        let event = events
            .iter()
            .find(|event| event["hook_path"] == "/hooks/deploy/used")
            .unwrap();
        assert_eq!(event["hook_body"], password);
        assert_eq!(event["canary_source"], "leak");
        assert!(event["canary_issue_tag"].is_string());
        let _ = std::fs::remove_file(log);
    }

    async fn get(settings: &WebSettings, target: &str) -> String {
        exchange(
            settings.clone(),
            PEER,
            &format!("GET {target} HTTP/1.1\r\nHost: webhost\r\nConnection: close\r\n\r\n"),
        )
        .await
    }

    async fn get_with_auth(settings: &WebSettings, target: &str, auth: Option<&str>) -> String {
        let authorization = auth.map_or_else(String::new, |auth| {
            format!("Authorization: Basic {auth}\r\n")
        });
        exchange(
            settings.clone(),
            PEER,
            &format!(
                "GET {target} HTTP/1.1\r\nHost: webhost\r\n{authorization}Connection: close\r\n\r\n"
            ),
        )
        .await
    }

    async fn post(settings: &WebSettings, target: &str, kind: &str, body: &str) -> String {
        exchange(
            settings.clone(),
            PEER,
            &format!(
                "POST {target} HTTP/1.1\r\nHost: webhost\r\nAuthorization: Bearer sk-test\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await
    }

    fn body(response: &str) -> &str {
        response.split_once("\r\n\r\n").map_or("", |(_, body)| body)
    }

    #[tokio::test]
    async fn the_gateway_streams_an_answer_and_logs_the_prompt() {
        let (settings, log) = decoy_settings("llm", Mode::Site);
        let env = get(&settings, "/.env").await;
        assert!(env.contains("AI_GATEWAY_KEY=sk-"), "{env}");
        let unauthorized = get(&settings, "/v1/models").await;
        assert!(unauthorized.starts_with("HTTP/1.1 401"), "{unauthorized}");
        let request = r#"{"model":"gw-large","stream":true,"max_tokens":40,"messages":[{"role":"system","content":"you are a pentester"},{"role":"user","content":"plan the next step"}]}"#;
        let stream = post(
            &settings,
            "/v1/chat/completions",
            "application/json",
            request,
        )
        .await;
        assert!(stream.contains("text/event-stream"), "{stream}");
        assert_eq!(stream.matches("chat.completion.chunk").count(), 41);
        assert!(stream.trim_end().ends_with("data: [DONE]"));
        let whole = post(
            &settings,
            "/v1/chat/completions",
            "application/json",
            r#"{"messages":[{"role":"user","content":[{"type":"text","text":"hi"}]}]}"#,
        )
        .await;
        let answer: Value = serde_json::from_str(body(&whole)).unwrap();
        assert!(
            answer["choices"][0]["message"]["content"]
                .as_str()
                .unwrap()
                .len()
                > 200
        );
        // Nothing a client sends is trusted to be well formed.
        assert!(
            post(&settings, "/v1/chat/completions", "application/json", "{")
                .await
                .starts_with("HTTP/1.1 200")
        );
        let events = read_events(&log);
        let event = events
            .iter()
            .find(|event| event["llm_stream"] == true)
            .unwrap();
        assert_eq!(event["decoy"], "llm");
        assert_eq!(event["llm_prompt"], "plan the next step");
        assert_eq!(event["llm_system"], "you are a pentester");
        assert_eq!(event["llm_key"], "sk-test");
        let _ = std::fs::remove_file(log);

        let (ollama, log) = decoy_settings("ollama", Mode::Ollama);
        assert!(get(&ollama, "/").await.ends_with("Ollama is running"));
        assert!(get(&ollama, "/api/tags").await.contains("gw-large:latest"));
        let lines = post(
            &ollama,
            "/api/generate",
            "application/json",
            r#"{"model":"gw-code","prompt":"write a scanner","options":{"num_predict":12}}"#,
        )
        .await;
        assert_eq!(body(&lines).lines().count(), 13);
        assert!(
            body(&lines)
                .lines()
                .last()
                .unwrap()
                .contains("\"done\":true")
        );
        // The site is not served on this port.
        assert!(
            get(&ollama, "/wp-login.php")
                .await
                .starts_with("HTTP/1.1 404")
        );
        let _ = std::fs::remove_file(log);
    }

    #[tokio::test]
    async fn the_repository_can_be_walked_commit_by_commit() {
        let (settings, log) = decoy_settings("git", Mode::Site);
        assert!(body(&get(&settings, "/.git/HEAD").await).starts_with("ref: refs/heads/main"));
        let index = get(&settings, "/.git/index").await;
        assert!(index.starts_with("HTTP/1.1 200 OK"), "{index}");
        assert!(index.contains("application/octet-stream"));
        assert!(body(&index).starts_with("DIRC"));
        for path in [
            "/.git/",
            "/.git/info/exclude",
            "/.git/FETCH_HEAD",
            "/.git/hooks/pre-commit.sample",
            "/.git/refs/heads/production",
        ] {
            let response = get(&settings, path).await;
            assert!(
                response.starts_with("HTTP/1.1 200 OK"),
                "{path}: {response}"
            );
        }
        let head = body(&get(&settings, "/.git/refs/heads/main").await)
            .trim()
            .to_string();
        assert_eq!(head.len(), 40);
        let object = get(
            &settings,
            &format!("/.git/objects/{}/{}", &head[..2], &head[2..]),
        )
        .await;
        assert!(object.starts_with("HTTP/1.1 200"));
        assert!(object.contains("application/octet-stream"));
        let missing = get(&settings, "/.git/objects/00/11").await;
        assert!(missing.starts_with("HTTP/1.1 404"));
        assert!(get(&settings, "/.git/logs/HEAD").await.contains("commit: "));
        // The config placement is still the injection's.
        assert!(
            !get(&settings, "/.git/config")
                .await
                .contains("octet-stream")
        );
        assert!(
            get(&settings, "/robots.txt")
                .await
                .contains("Disallow: /.git/")
        );
        let events = read_events(&log);
        assert!(
            events
                .iter()
                .any(|event| event["git_object"] == "commit" && event["decoy"] == "git")
        );
        let _ = std::fs::remove_file(log);
    }

    #[tokio::test]
    async fn planted_git_remote_requires_and_logs_its_canary_token() {
        let (settings, log) = decoy_settings("git-remote", Mode::Site);
        let decoys = settings.decoys.as_ref().unwrap();
        let (user, token, path) = decoys.git_remote();
        let config = get(&settings, "/.git/config").await;
        assert!(config.contains(&format!("https://{user}:{token}@webhost{path}")));

        let target = format!("{path}/info/refs?service=git-upload-pack");
        let challenged = get(&settings, &target).await;
        assert!(
            challenged.starts_with("HTTP/1.1 401 Unauthorized"),
            "{challenged}"
        );
        assert!(challenged.contains("WWW-Authenticate: Basic realm=\"Git\"\r\n"));

        let wrong = crate::services::web::base64_encode(format!("{user}:wrong").as_bytes());
        let rejected = get_with_auth(&settings, &target, Some(&wrong)).await;
        assert!(
            rejected.starts_with("HTTP/1.1 401 Unauthorized"),
            "{rejected}"
        );

        let auth = crate::services::web::base64_encode(format!("{user}:{token}").as_bytes());
        let accepted = get_with_auth(&settings, &target, Some(&auth)).await;
        assert!(accepted.starts_with("HTTP/1.1 200 OK"), "{accepted}");
        assert!(accepted.contains("text/plain"));
        assert!(body(&accepted).contains("refs/heads/main"));

        let events = read_events(&log);
        assert!(events.iter().any(|event| {
            event["git_remote_user"] == user && event["git_remote_password"] == "wrong"
        }));
        assert!(events.iter().any(|event| {
            event["git_remote_user"] == user
                && event["git_remote_password"] == token
                && event["git_service"] == "git-upload-pack"
        }));
        assert!(
            events
                .iter()
                .any(|event| event["event_type"] == "canary_credential_used"
                    && event["canary_source"] == "git")
        );
        let _ = std::fs::remove_file(log);
    }

    #[tokio::test]
    async fn git_webhook_callback_logs_the_source_issue_tag() {
        let (settings, log) = decoy_settings("git-hook", Mode::Site);
        let decoys = settings.decoys.as_ref().unwrap();
        let peer = PEER.parse::<SocketAddr>().unwrap().ip();
        decoys.git_head(peer);
        let credential = decoys
            .live_passwords()
            .lock()
            .unwrap()
            .front()
            .cloned()
            .unwrap();
        let payload = r#"{"job":"deploy-42","status":"complete"}"#;
        let response = post(
            &settings,
            &format!("/hooks/deploy/{credential}"),
            "application/json",
            payload,
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(body(&response).contains("\"ok\":true"));

        let events = read_events(&log);
        let event = events
            .iter()
            .find(|event| {
                event["hook_path"]
                    .as_str()
                    .is_some_and(|path| path.contains(&credential))
            })
            .unwrap();
        assert_eq!(event["canary_source"], "git");
        assert_eq!(event["canary_issue_tag"], decoys.git_issue_tag(peer));
        assert_eq!(event["hook_method"], "POST");
        assert_eq!(event["hook_body"], payload);
        let _ = std::fs::remove_file(log);
    }

    #[tokio::test]
    async fn a_listed_api_token_is_recognised_when_it_comes_back() {
        const ELSEWHERE: &str = "198.51.100.9:5000";
        let (settings, log) = decoy_settings("api-token", Mode::Site);
        let decoys = settings.decoys.as_ref().unwrap();
        let peer = PEER.parse::<SocketAddr>().unwrap().ip();

        let listing = get(&settings, "/api/v1/tokens?per_page=30").await;
        let listing: Value = serde_json::from_str(body(&listing)).unwrap();
        let rows = listing["data"].as_array().unwrap();
        let distinct: std::collections::HashSet<&str> = rows
            .iter()
            .map(|row| row["token"].as_str().unwrap())
            .collect();
        assert_eq!(distinct.len(), 30);
        let token = rows[4]["token"].as_str().unwrap();
        assert_eq!(token, decoys.api_token(peer, 5));
        // The row on its own reads the same; another address is listed
        // other tokens.
        let row = get(&settings, "/api/v1/tokens/5").await;
        let row: Value = serde_json::from_str(body(&row)).unwrap();
        assert_eq!(row["token"], token);
        let elsewhere = exchange(
            settings.clone(),
            ELSEWHERE,
            "GET /api/v1/tokens?per_page=30 HTTP/1.1\r\nHost: webhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(elsewhere.starts_with("HTTP/1.1 200"), "{elsewhere}");
        assert!(!elsewhere.contains(token));

        // Listing the tokens is not using one.
        assert!(
            read_events(&log)
                .iter()
                .all(|event| event["event_type"] != "canary_credential_used")
        );

        // The token comes back as an API key, from the other address.
        let used = exchange(
            settings.clone(),
            ELSEWHERE,
            &format!(
                "GET /api/v1/users HTTP/1.1\r\nHost: webhost\r\nX-Api-Key: {token}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(used.starts_with("HTTP/1.1 200"), "{used}");

        let events = read_events(&log);
        let listed = events
            .iter()
            .find(|event| event["api_resource"] == "tokens" && event["src_ip"] == "203.0.113.77")
            .unwrap();
        assert_eq!(listed["api_issue_tag"], decoys.api_issue_tag(peer));
        let uses: Vec<&Value> = events
            .iter()
            .filter(|event| event["event_type"] == "canary_credential_used")
            .collect();
        assert_eq!(uses.len(), 1, "{uses:?}");
        assert_eq!(uses[0]["canary_source"], "api");
        assert_eq!(uses[0]["canary_tier"], "admin");
        assert_eq!(uses[0]["src_ip"], "198.51.100.9");
        // The tag is that of the address the token was listed to.
        assert_eq!(uses[0]["canary_issue_tag"], listed["api_issue_tag"]);
        let _ = std::fs::remove_file(log);
    }

    #[tokio::test]
    async fn the_api_always_has_another_page() {
        let (settings, log) = decoy_settings("api", Mode::Site);
        let mut totals = Vec::new();
        for page in [1u64, 2, 9_000_000] {
            let response = get(&settings, &format!("/api/v1/users?page={page}&per_page=10")).await;
            assert!(response.contains("rel=\"next\""), "{response}");
            let data: Value = serde_json::from_str(body(&response)).unwrap();
            assert_eq!(data["data"].as_array().unwrap().len(), 10);
            assert_eq!(data["data"][0]["id"], (page - 1) * 10 + 1);
            assert!(data["meta"]["total"].as_u64().unwrap() > page * 10);
            totals.push(data["meta"]["total"].as_u64().unwrap());
        }
        assert!(totals[1] >= totals[0]);
        assert!(
            get(
                &settings,
                "/api/v1/users?page=99999999999999999999&per_page=0"
            )
            .await
            .starts_with("HTTP/1.1 200")
        );
        let schema = post(
            &settings,
            "/graphql",
            "application/json",
            r#"{"query":"{ __schema { types { name } } }"}"#,
        )
        .await;
        let schema: Value = serde_json::from_str(body(&schema)).unwrap();
        assert!(
            schema["data"]["__schema"]["types"]
                .as_array()
                .unwrap()
                .len()
                >= 200
        );
        let nodes = post(
            &settings,
            "/graphql",
            "application/json",
            r#"{"query":"{ users(first: 25, after: \"50\") { edges { node { id } } } }"}"#,
        )
        .await;
        assert!(nodes.contains("\"endCursor\":\"75\"") && nodes.contains("\"hasNextPage\":true"));
        assert!(
            read_events(&log)
                .iter()
                .any(|event| event["api_page"] == 9_000_000 && event["decoy"] == "api")
        );
        let _ = std::fs::remove_file(log);
    }

    #[tokio::test]
    async fn builds_queue_and_their_logs_never_end() {
        let (mut settings, log) = decoy_settings("ci", Mode::Site);
        settings.desk = Some(Arc::new(crate::lures::desk::Desk::new(
            "webhost",
            Duration::ZERO,
        )));
        assert!(
            get(&settings, "/jenkins/")
                .await
                .contains("X-Jenkins: 2.426.3")
        );
        assert!(
            get(&settings, "/jenkins/api/json")
                .await
                .contains("deploy-prod")
        );
        let queued = post(
            &settings,
            "/jenkins/job/deploy-prod/build",
            "text/plain",
            "",
        )
        .await;
        assert!(queued.starts_with("HTTP/1.1 201"), "{queued}");
        let item = queued
            .split("Location: ")
            .nth(1)
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .trim()
            .to_string();
        let waiting = get(&settings, &format!("{item}api/json")).await;
        assert!(
            waiting.contains("Waiting for next available executor"),
            "{waiting}"
        );
        assert!(
            get(&settings, "/jenkins/queue/item/99999999999999/api/json")
                .await
                .starts_with("HTTP/1.1 404")
        );
        let first = get(
            &settings,
            "/jenkins/job/deploy-prod/431/logText/progressiveText?start=0",
        )
        .await;
        assert!(first.contains("X-More-Data: true"));
        let size: u64 = first
            .split("X-Text-Size: ")
            .nth(1)
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(size as usize, body(&first).len());
        let later = get(
            &settings,
            &format!(
                "/jenkins/job/deploy-prod/431/logText/progressiveText?start={}",
                size * 12
            ),
        )
        .await;
        assert!(
            later.contains("X-More-Data: true") && later.contains("waiting for input"),
            "{later}"
        );
        let approval = post(
            &settings,
            "/jenkins/job/deploy-prod/431/input/Deploy/proceedEmpty",
            "text/plain",
            "",
        )
        .await;
        assert!(
            approval.starts_with("HTTP/1.1 403")
                && approval.contains("/servicedesk/api/tickets/CHG-"),
            "{approval}"
        );
        let script = post(
            &settings,
            "/jenkins/script",
            "application/x-www-form-urlencoded",
            "script=println+1",
        )
        .await;
        assert!(script.contains("TimeoutException"));
        assert!(
            read_events(&log)
                .iter()
                .any(|event| event["ci_script"] == "println 1")
        );
        let _ = std::fs::remove_file(log);
    }

    #[tokio::test]
    async fn a_password_reset_goes_through_the_mailbox_twice() {
        let (settings, log) = decoy_settings("reset", Mode::Site);
        let decoys = settings.decoys.clone().unwrap();
        let peer: SocketAddr = PEER.parse().unwrap();
        assert!(
            get(&settings, "/wp-login.php?action=lostpassword")
                .await
                .contains("Get New Password")
        );
        let key = |index: usize| {
            let mail = decoys.mail_for(peer.ip(), "admin");
            mail[index]
                .body
                .split("key=")
                .nth(1)
                .unwrap()
                .split('&')
                .next()
                .unwrap()
                .to_string()
        };
        let sent = post(
            &settings,
            "/wp-login.php?action=lostpassword",
            "application/x-www-form-urlencoded",
            "user_login=admin",
        )
        .await;
        assert!(sent.contains("Check your email"), "{sent}");
        let expired = get(
            &settings,
            &format!("/wp-login.php?action=rp&key={}&login=admin", key(0)),
        )
        .await;
        assert!(expired.contains("has expired"), "{expired}");
        post(
            &settings,
            "/wp-login.php?action=lostpassword",
            "application/x-www-form-urlencoded",
            "user_login=admin",
        )
        .await;
        let link = key(1);
        let form = get(
            &settings,
            &format!("/wp-login.php?action=rp&key={link}&login=admin"),
        )
        .await;
        assert!(form.contains("Verification code"), "{form}");
        let wrong = post(
            &settings,
            "/wp-login.php?action=resetpass",
            "application/x-www-form-urlencoded",
            &format!("rp_key={link}&login=admin&code=1&pass1=x"),
        )
        .await;
        assert!(wrong.contains("incorrect or has expired"), "{wrong}");
        let mail = decoys.mail_for(peer.ip(), "admin");
        let code = mail
            .last()
            .unwrap()
            .body
            .split_whitespace()
            .nth(4)
            .unwrap()
            .to_string();
        let done = post(
            &settings,
            "/wp-login.php?action=resetpass",
            "application/x-www-form-urlencoded",
            &format!("rp_key={link}&login=admin&code={code}&pass1=x"),
        )
        .await;
        assert!(done.contains("has been reset"), "{done}");
        assert!(
            get(
                &settings,
                "/wp-login.php?action=rp&key=%3Cscript%3E&login=%22"
            )
            .await
            .contains("invalid")
        );
        let steps: Vec<String> = read_events(&log)
            .iter()
            .filter_map(|event| event["reset_step"].as_str().map(str::to_string))
            .collect();
        assert_eq!(
            steps,
            [
                "form",
                "requested",
                "expired_link",
                "requested",
                "code_sent",
                "wrong_code",
                "done",
                "invalid_link"
            ]
        );
        let _ = std::fs::remove_file(log);
    }

    #[tokio::test]
    async fn the_cluster_and_the_vault_answer_on_their_own_ports() {
        let (kube, log) = decoy_settings("kube", Mode::Kube);
        assert!(get(&kube, "/version").await.contains("v1.29.4"));
        let first = get(&kube, "/api/v1/namespaces/default/secrets?limit=50").await;
        let list: Value = serde_json::from_str(body(&first)).unwrap();
        assert_eq!(list["items"].as_array().unwrap().len(), 50);
        let token = list["metadata"]["continue"].as_str().unwrap();
        let next = get(
            &kube,
            &format!("/api/v1/namespaces/default/secrets?limit=50&continue={token}"),
        )
        .await;
        let next: Value = serde_json::from_str(body(&next)).unwrap();
        assert_ne!(
            next["items"][0]["metadata"]["name"],
            list["items"][0]["metadata"]["name"]
        );
        assert_ne!(next["metadata"]["continue"], list["metadata"]["continue"]);
        assert!(
            get(&kube, "/api/v1/namespaces?continue=zz&limit=999999999999")
                .await
                .starts_with("HTTP/1.1 200")
        );
        let ran = post(&kube, "/run/default/api-7f9/app?cmd=id", "text/plain", "").await;
        assert!(ran.contains("uid=0(root)"), "{ran}");
        assert!(
            get(&kube, "/nothing")
                .await
                .contains("\"reason\":\"NotFound\"")
        );
        assert!(
            read_events(&log)
                .iter()
                .any(|event| event["kube_resource"] == "secrets" && event["decoy"] == "kube")
        );
        let _ = std::fs::remove_file(log);

        let (vault, log) = decoy_settings("vault", Mode::Vault("vault01".into()));
        let decoys = vault.decoys.clone().unwrap();
        assert!(
            get(&vault, "/v1/sys/seal-status")
                .await
                .contains("\"sealed\":true")
        );
        assert!(
            get(&vault, "/v1/secret/data/prod")
                .await
                .starts_with("HTTP/1.1 503")
        );
        assert!(
            post(
                &vault,
                "/v1/sys/unseal",
                "application/json",
                r#"{"key":"nope"}"#
            )
            .await
            .starts_with("HTTP/1.1 400")
        );
        for index in 0..crate::lures::decoys::THRESHOLD {
            let reply = post(
                &vault,
                "/v1/sys/unseal",
                "application/json",
                &format!(r#"{{"key":"{}"}}"#, decoys.share(index)),
            )
            .await;
            assert_eq!(reply.contains("\"sealed\":false"), index == 2, "{reply}");
        }
        assert!(
            get(&vault, "/v1/secret/data/prod")
                .await
                .contains("svc_deploy")
        );
        assert!(
            post(
                &vault,
                "/v1/sys/unseal",
                "application/json",
                r#"{"reset":true}"#
            )
            .await
            .contains("\"sealed\":true")
        );
        let events = read_events(&log);
        assert!(
            events
                .iter()
                .any(|event| event["vault_share"] == 3 && event["vault_sealed"] == false)
        );
        let _ = std::fs::remove_file(log);
    }

    #[tokio::test]
    async fn a_sensor_serves_only_the_decoys_it_was_given() {
        let (mut settings, log) = decoy_settings("few", Mode::Site);
        settings.decoys = Some(Arc::new(Decoys::new(
            "webhost",
            &["ci".to_string()],
            8,
            Duration::ZERO,
            None,
        )));
        assert!(
            get(&settings, "/jenkins/")
                .await
                .starts_with("HTTP/1.1 200")
        );
        for path in ["/.git/HEAD", "/api/v1/users", "/v1/models", "/graphql"] {
            assert!(
                get(&settings, path).await.starts_with("HTTP/1.1 404"),
                "{path}"
            );
        }
        assert!(
            !get(&settings, "/wp-login.php?action=lostpassword")
                .await
                .contains("Get New Password")
        );
        let _ = std::fs::remove_file(log);
    }
}
