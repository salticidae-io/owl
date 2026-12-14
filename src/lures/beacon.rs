//! Browser beacon: a script added to HTML pages that reports what the
//! visiting browser says about itself (timezone, languages, screen, WebGL
//! renderer, automation hints). Scanners that only fetch HTML never run it;
//! a real or headless browser, including one driven by an LLM agent, does.

use serde_json::{Map, Value};

/// Where the script posts its report.
pub const PATH: &str = "/api/rum";

/// Inserted before `</body>`. ES5, same-origin, no dependencies; every
/// probe is wrapped so a missing API never stops the report.
pub const SCRIPT: &str = r#"<script>(function(){try{var n=navigator,s=screen,w=window,d={t:Date.now(),off:new Date().getTimezoneOffset(),lang:n.languages?[].slice.call(n.languages,0,8):[n.language],plat:n.platform||"",ua:n.userAgent,wd:!!n.webdriver,cores:n.hardwareConcurrency||0,mem:n.deviceMemory||0,touch:n.maxTouchPoints||0,plugins:n.plugins?n.plugins.length:0,scr:[s.width,s.height,s.colorDepth,w.devicePixelRatio||1],vp:[w.innerWidth,w.innerHeight],page:location.pathname,ref:document.referrer};try{var o=Intl.DateTimeFormat().resolvedOptions();d.tz=o.timeZone;d.loc=o.locale}catch(e){}try{var u=n.userAgentData;if(u){d.brands=u.brands.map(function(b){return b.brand+" "+b.version});d.mobile=u.mobile;d.uaplat=u.platform}}catch(e){}try{var g=document.createElement("canvas").getContext("webgl"),x=g&&g.getExtension("WEBGL_debug_renderer_info");if(x){d.glv=g.getParameter(x.UNMASKED_VENDOR_WEBGL);d.glr=g.getParameter(x.UNMASKED_RENDERER_WEBGL)}}catch(e){}var b=JSON.stringify(d);if(!(n.sendBeacon&&n.sendBeacon("/api/rum",new Blob([b],{type:"application/json"})))){var r=new XMLHttpRequest();r.open("POST","/api/rum");r.setRequestHeader("Content-Type","application/json");r.send(b)}}catch(e){}})();</script>"#;

/// Adds the script to an HTML page, before its last `</body>`.
pub fn add_script(page: &mut Vec<u8>) {
    const CLOSE: &[u8] = b"</body>";
    let at = page
        .windows(CLOSE.len())
        .rposition(|window| window.eq_ignore_ascii_case(CLOSE))
        .unwrap_or(page.len());
    page.splice(at..at, SCRIPT.bytes());
}

/// Event fields from a beacon report, or `None` when the body is not a JSON
/// object. `header_ua` is the request's `User-Agent`; `now_ms` the server
/// clock in Unix milliseconds.
pub fn fields(body: &[u8], header_ua: Option<&str>, now_ms: i64) -> Option<Map<String, Value>> {
    let Ok(Value::Object(report)) = serde_json::from_slice::<Value>(body) else {
        return None;
    };
    let mut fields = Map::new();
    let mut put = |name: &str, value: Option<Value>| {
        if let Some(value) = value {
            fields.insert(format!("browser_{name}"), value);
        }
    };
    let text = |key: &str, max: usize| {
        report
            .get(key)
            .and_then(Value::as_str)
            .map(|value| clean(value, max))
            .filter(|value| !value.is_empty())
    };
    let int = |key: &str, min: i64, max: i64| {
        report
            .get(key)
            .and_then(Value::as_f64)
            .filter(|value| value.is_finite() && *value >= min as f64 && *value <= max as f64)
            .map(|value| value.round() as i64)
    };
    let strings = |key: &str, max_items: usize, max_len: usize| {
        report.get(key).and_then(Value::as_array).map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(|value| clean(value, max_len))
                .filter(|value| !value.is_empty())
                .take(max_items)
                .collect::<Vec<_>>()
        })
    };
    let numbers = |key: &str| {
        report.get(key).and_then(Value::as_array).map(|items| {
            items
                .iter()
                .map(|item| {
                    item.as_f64()
                        .filter(|value| value.is_finite() && value.abs() < 1e6)
                })
                .collect::<Vec<_>>()
        })
    };

    let timezone = text("tz", 64);
    let user_agent = text("ua", 512);
    let renderer = text("glr", 256);
    let languages = strings("lang", 8, 35);
    let webdriver = report.get("wd").and_then(Value::as_bool);
    let plugins = int("plugins", 0, 1000);

    put("timezone", timezone.map(Value::from));
    put("tz_offset", int("off", -1440, 1440).map(Value::from));
    put("locale", text("loc", 35).map(Value::from));
    put("languages", languages.clone().map(Value::from));
    put("platform", text("plat", 64).map(Value::from));
    put("ua_platform", text("uaplat", 64).map(Value::from));
    put("brands", strings("brands", 8, 64).map(Value::from));
    put(
        "mobile",
        report
            .get("mobile")
            .and_then(Value::as_bool)
            .map(Value::from),
    );
    put("user_agent", user_agent.clone().map(Value::from));
    put("webdriver", webdriver.map(Value::from));
    put("cores", int("cores", 0, 4096).map(Value::from));
    put(
        "memory_gb",
        report
            .get("mem")
            .and_then(Value::as_f64)
            .filter(|value| value.is_finite() && (0.0..=4096.0).contains(value))
            .map(Value::from),
    );
    put("touch_points", int("touch", 0, 256).map(Value::from));
    put("plugins", plugins.map(Value::from));
    if let Some(screen) = numbers("scr")
        && let [Some(width), Some(height), depth, ratio] = screen.as_slice()
    {
        put("screen", Some(Value::from(format!("{width}x{height}"))));
        put(
            "color_depth",
            depth
                .filter(|depth| (0.0..=255.0).contains(depth))
                .map(|depth| Value::from(depth.round() as u8)),
        );
        put("pixel_ratio", ratio.map(Value::from));
    }
    if let Some(viewport) = numbers("vp")
        && let [Some(width), Some(height)] = viewport.as_slice()
    {
        put("viewport", Some(Value::from(format!("{width}x{height}"))));
    }
    put("webgl_vendor", text("glv", 256).map(Value::from));
    put("webgl_renderer", renderer.clone().map(Value::from));
    put("page", text("page", 512).map(Value::from));
    put("referrer", text("ref", 1024).map(Value::from));
    // Within ten years either way; anything else is not a clock.
    const TEN_YEARS_MS: i64 = 10 * 366 * 86_400_000;
    put(
        "clock_skew_ms",
        int("t", now_ms - TEN_YEARS_MS, now_ms + TEN_YEARS_MS).map(|t| Value::from(t - now_ms)),
    );

    let mut automation = Vec::new();
    if webdriver == Some(true) {
        automation.push("webdriver");
    }
    if user_agent
        .as_deref()
        .is_some_and(|ua| ua.contains("HeadlessChrome") || ua.contains("Headless"))
    {
        automation.push("headless_ua");
    }
    if renderer.as_deref().is_some_and(|renderer| {
        let renderer = renderer.to_ascii_lowercase();
        ["swiftshader", "llvmpipe", "softpipe", "software"]
            .iter()
            .any(|name| renderer.contains(name))
    }) {
        automation.push("software_gl");
    }
    if let (Some(reported), Some(header)) = (user_agent.as_deref(), header_ua)
        && reported != clean(header, 512)
    {
        automation.push("ua_mismatch");
    }
    if languages.as_ref().is_some_and(Vec::is_empty) {
        automation.push("no_languages");
    }
    if plugins == Some(0)
        && user_agent
            .as_deref()
            .is_some_and(|ua| ua.contains("Chrome/") && !ua.contains("Mobile"))
    {
        automation.push("no_plugins");
    }
    fields.insert("browser_automation".to_string(), Value::from(automation));
    Some(fields)
}

/// Drops control characters and cuts to `max` characters.
fn clean(value: &str, max: usize) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: i64 = 1_800_000_000_000;

    #[test]
    fn script_goes_before_the_last_body_close() {
        let mut page = b"<html><body><p>a</p></BODY></html>".to_vec();
        add_script(&mut page);
        let page = String::from_utf8(page).unwrap();
        assert!(page.starts_with("<html><body><p>a</p><script>"));
        assert!(page.ends_with("</script></BODY></html>"));
        assert!(SCRIPT.contains(PATH));

        let mut bare = b"no body".to_vec();
        add_script(&mut bare);
        assert!(String::from_utf8(bare).unwrap().ends_with("</script>"));
    }

    #[test]
    fn report_becomes_bounded_fields_with_automation_hints() {
        let ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36";
        let report = json!({
            "t": NOW + 1500,
            "off": -60,
            "tz": "Europe/Berlin",
            "loc": "de-DE",
            "lang": ["de-DE", "en-US"],
            "plat": "Linux x86_64",
            "ua": ua,
            "wd": true,
            "cores": 8,
            "mem": 8,
            "touch": 0,
            "plugins": 0,
            "scr": [800, 600, 24, 1],
            "vp": [800, 600],
            "page": "/",
            "ref": "",
            "brands": ["Chromium 131"],
            "mobile": false,
            "uaplat": "Linux",
            "glv": "Google Inc. (Google)",
            "glr": "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero)), SwiftShader driver)",
        });
        let fields = fields(
            report.to_string().as_bytes(),
            Some("python-requests/2.32"),
            NOW,
        )
        .unwrap();
        assert_eq!(fields["browser_timezone"], "Europe/Berlin");
        assert_eq!(fields["browser_tz_offset"], -60);
        assert_eq!(fields["browser_locale"], "de-DE");
        assert_eq!(fields["browser_languages"], json!(["de-DE", "en-US"]));
        assert_eq!(fields["browser_screen"], "800x600");
        assert_eq!(fields["browser_color_depth"], 24);
        assert_eq!(fields["browser_viewport"], "800x600");
        assert_eq!(fields["browser_clock_skew_ms"], 1500);
        assert_eq!(fields["browser_brands"], json!(["Chromium 131"]));
        assert!(!fields.contains_key("browser_referrer"));
        assert_eq!(
            fields["browser_automation"],
            json!([
                "webdriver",
                "headless_ua",
                "software_gl",
                "ua_mismatch",
                "no_plugins"
            ])
        );
    }

    #[test]
    fn hostile_reports_are_cut_or_dropped() {
        assert!(fields(b"not json", None, NOW).is_none());
        assert!(fields(b"[1,2]", None, NOW).is_none());

        let report = json!({
            "t": "soon",
            "off": 99999,
            "tz": format!("A\u{0}B{}", "x".repeat(500)),
            "lang": [1, "en", null],
            "scr": [1e300, 2],
            "cores": -4,
            "mem": f64::MAX,
        });
        let fields = fields(report.to_string().as_bytes(), None, NOW).unwrap();
        let timezone = fields["browser_timezone"].as_str().unwrap();
        assert!(timezone.starts_with("AB") && timezone.chars().count() == 64);
        assert_eq!(fields["browser_languages"], json!(["en"]));
        for absent in [
            "browser_clock_skew_ms",
            "browser_tz_offset",
            "browser_screen",
            "browser_cores",
            "browser_memory_gb",
        ] {
            assert!(!fields.contains_key(absent), "{absent}");
        }
        assert_eq!(fields["browser_automation"], json!([]));
    }
}
