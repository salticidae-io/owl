//! Time-based blind SQL injection mimic.
//!
//! A scanner confirms a blind SQL injection by making the database sleep:
//! `SLEEP(5)` in a parameter, and a response that takes five seconds longer.
//! It then reads data a bit at a time, sleeping only when a guess about one
//! character is right (`IF(ORD(MID((SELECT ...),1,1))>64,SLEEP(5),0)`), which
//! takes several requests and several seconds for every character.
//!
//! This module plays that database. It finds MariaDB `SLEEP` and `BENCHMARK`
//! calls in request input, works out whether the surrounding condition holds
//! against a made-up catalog, and says how long the response should be held.
//! The catalog answers every question the same way each time, so a tool such
//! as sqlmap extracts consistent database, table and column names and then
//! rows without end, at its own pace: the waiting is done by the client, and
//! each held request costs owl one sleeping task. Only MariaDB syntax is
//! honoured, to match the rest of the persona. Nothing is ever executed.

use crate::lures::maze::{Rng, hash};
use serde_json::{Map, Value};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Longest a single response is held, whatever the payload asks for.
pub const MAX_DELAY: Duration = Duration::from_secs(30);
/// Responses held at once; past this they are answered without delay.
const MAX_SLEEPERS: usize = 512;
/// Addresses whose requests are counted; the least recently seen goes first.
const MAX_SESSIONS: usize = 4096;
/// Bounds on what is parsed from one input.
const MAX_INPUT: usize = 8192;
const MAX_TOKENS: usize = 2048;
const MAX_DEPTH: usize = 40;
/// Longest extracted query kept on an event.
const MAX_QUERY_LEN: usize = 240;
/// `BENCHMARK` iterations that take about a second.
const BENCHMARK_PER_SECOND: f64 = 2_000_000.0;

/// Where the bait pages live.
pub const SHOP_PREFIX: &str = "/shop/";
/// Line added to `/robots.txt` and comment added to the index page.
pub const ROBOTS_LINES: &str = "Disallow: /shop/checkout/\nDisallow: /shop/admin/\n";
pub const INDEX_COMMENT: &str = "<!-- staging storefront: /shop/ (legacy PHP, do not link) -->";
const PRODUCTS: u64 = 48;

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Num(f64),
    Str(String),
    /// An identifier or keyword, upper-cased.
    Word(String),
    /// A `@@variable`, upper-cased.
    Var(String),
    Sym(&'static str),
}

impl Tok {
    fn is_word(&self, word: &str) -> bool {
        matches!(self, Tok::Word(text) if text == word)
    }

    fn is_sym(&self, symbol: &str) -> bool {
        matches!(self, Tok::Sym(text) if *text == symbol)
    }
}

const SYMBOLS: &[&str] = &[
    "<=>", ">=", "<=", "<>", "!=", "||", "&&", ":=", "(", ")", ",", ".", "=", "<", ">", "+", "-",
    "*", "/", "%", "!", "~", ";", "^", "&", "|",
];

/// Splits MariaDB text into tokens. Comments are dropped (the body of a
/// `/*!` version comment is kept, as the server would run it) and a quote
/// with no partner is skipped, since the input is a fragment cut out of a
/// larger statement.
fn tokenize(text: &str) -> Vec<Tok> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < bytes.len() && tokens.len() < MAX_TOKENS {
        let byte = bytes[index];
        let rest = &bytes[index..];
        match byte {
            b'#' => break,
            b'-' if rest.starts_with(b"--")
                && rest.get(2).is_none_or(|next| next.is_ascii_whitespace()) =>
            {
                break;
            }
            b'/' if rest.starts_with(b"/*!") => {
                index += 3;
                while bytes.get(index).is_some_and(u8::is_ascii_digit) {
                    index += 1;
                }
            }
            b'/' if rest.starts_with(b"/*") => {
                index = rest[2..]
                    .windows(2)
                    .position(|pair| pair == b"*/")
                    .map_or(bytes.len(), |found| index + found + 4);
            }
            b'*' if rest.starts_with(b"*/") => index += 2,
            b'0' if matches!(rest.get(1), Some(b'x' | b'X'))
                && rest.get(2).is_some_and(u8::is_ascii_hexdigit) =>
            {
                let digits: Vec<u8> = rest[2..]
                    .iter()
                    .copied()
                    .take_while(u8::is_ascii_hexdigit)
                    .collect();
                index += 2 + digits.len();
                let nibble = |digit: u8| (digit as char).to_digit(16).unwrap_or(0) as u8;
                let mut decoded = Vec::with_capacity(digits.len() / 2 + 1);
                let mut digits = digits.as_slice();
                if digits.len() % 2 == 1 {
                    decoded.push(nibble(digits[0]));
                    digits = &digits[1..];
                }
                decoded.extend(
                    digits
                        .chunks(2)
                        .map(|pair| (nibble(pair[0]) << 4) | nibble(pair[1])),
                );
                tokens.push(Tok::Str(String::from_utf8_lossy(&decoded).into_owned()));
            }
            b'0'..=b'9' => {
                let mut end = index;
                let mut dot = false;
                while let Some(next) = bytes.get(end) {
                    if next.is_ascii_digit() {
                        end += 1;
                    } else if *next == b'.'
                        && !dot
                        && bytes.get(end + 1).is_some_and(u8::is_ascii_digit)
                    {
                        dot = true;
                        end += 1;
                    } else {
                        break;
                    }
                }
                let number = text[index..end].parse().unwrap_or(0.0);
                tokens.push(Tok::Num(number));
                index = end;
            }
            b'\'' | b'"' => {
                let mut end = index + 1;
                let mut content = Vec::new();
                let mut closed = false;
                while let Some(next) = bytes.get(end) {
                    if *next == b'\\' && end + 1 < bytes.len() {
                        content.push(bytes[end + 1]);
                        end += 2;
                    } else if *next == byte {
                        if bytes.get(end + 1) == Some(&byte) {
                            content.push(byte);
                            end += 2;
                        } else {
                            closed = true;
                            break;
                        }
                    } else {
                        content.push(*next);
                        end += 1;
                    }
                }
                if closed {
                    tokens.push(Tok::Str(String::from_utf8_lossy(&content).into_owned()));
                    index = end + 1;
                } else {
                    index += 1;
                }
            }
            b'`' => {
                let end = rest[1..]
                    .iter()
                    .position(|next| *next == b'`')
                    .map_or(bytes.len(), |found| index + 1 + found);
                let name = String::from_utf8_lossy(&bytes[index + 1..end]).to_ascii_uppercase();
                tokens.push(Tok::Word(name));
                index = (end + 1).min(bytes.len());
            }
            b'@' => {
                while bytes.get(index) == Some(&b'@') {
                    index += 1;
                }
                let end = word_end(bytes, index, true);
                let name = text[index..end].to_ascii_uppercase();
                let name = name
                    .strip_prefix("GLOBAL.")
                    .or_else(|| name.strip_prefix("SESSION."))
                    .unwrap_or(&name);
                tokens.push(Tok::Var(name.to_string()));
                index = end;
            }
            _ if byte.is_ascii_alphabetic() || byte == b'_' => {
                let end = word_end(bytes, index, false);
                tokens.push(Tok::Word(text[index..end].to_ascii_uppercase()));
                index = end;
            }
            _ => {
                if let Some(symbol) = SYMBOLS
                    .iter()
                    .find(|symbol| rest.starts_with(symbol.as_bytes()))
                {
                    tokens.push(Tok::Sym(symbol));
                    index += symbol.len();
                } else {
                    index += 1;
                }
            }
        }
    }
    tokens
}

fn word_end(bytes: &[u8], start: usize, dots: bool) -> usize {
    let mut end = start;
    while bytes.get(end).is_some_and(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$') || (dots && *byte == b'.')
    }) {
        end += 1;
    }
    end
}

/// Tokens back as text, for the event.
fn render(tokens: &[Tok]) -> String {
    let mut text = String::new();
    for token in tokens {
        let piece = match token {
            Tok::Num(number) => format_number(*number),
            Tok::Str(value) => format!("'{value}'"),
            Tok::Word(word) => word.clone(),
            Tok::Var(name) => format!("@@{name}"),
            Tok::Sym(symbol) => (*symbol).to_string(),
        };
        let tight = matches!(token, Tok::Sym("(" | ")" | "," | "."))
            || text.ends_with(['(', '.'])
            || text.is_empty();
        if !tight {
            text.push(' ');
        }
        text.push_str(&piece);
        if text.len() > MAX_QUERY_LEN {
            break;
        }
    }
    crate::analysis::intel::cut_text(&text, MAX_QUERY_LEN).to_string()
}

#[derive(Debug, Clone, PartialEq)]
enum Val {
    Null,
    Num(f64),
    Str(String),
    /// A value this mimic cannot know, such as a column outside a query.
    Unknown,
}

fn format_number(number: f64) -> String {
    if number.fract() == 0.0 && number.abs() < 1e15 {
        format!("{}", number as i64)
    } else {
        number.to_string()
    }
}

/// The number MariaDB would read a value as: the numeric start of a string.
fn number(value: &Val) -> Option<f64> {
    match value {
        Val::Num(number) => Some(*number),
        Val::Str(text) => {
            let text = text.trim_start();
            let end = text
                .char_indices()
                .take_while(|(index, character)| {
                    character.is_ascii_digit()
                        || *character == '.'
                        || (*index == 0 && matches!(character, '-' | '+'))
                })
                .count();
            Some(text[..end].parse().unwrap_or(0.0))
        }
        Val::Null | Val::Unknown => None,
    }
}

fn string(value: &Val) -> Option<String> {
    match value {
        Val::Num(number) => Some(format_number(*number)),
        Val::Str(text) => Some(text.clone()),
        Val::Null | Val::Unknown => None,
    }
}

/// Whether a value counts as true; `None` when it cannot be known.
fn truth(value: &Val) -> Option<bool> {
    match value {
        Val::Null => Some(false),
        Val::Unknown => None,
        other => number(other).map(|number| number != 0.0),
    }
}

fn boolean(value: Option<bool>) -> Val {
    value.map_or(Val::Unknown, |value| Val::Num(f64::from(u8::from(value))))
}

/// Compares as MariaDB does: two strings without regard to case, anything
/// else as numbers. `Err` carries the result when a side is NULL or unknown.
fn compare(left: &Val, right: &Val) -> Result<Ordering, Val> {
    match (left, right) {
        (Val::Null, _) | (_, Val::Null) => Err(Val::Null),
        (Val::Unknown, _) | (_, Val::Unknown) => Err(Val::Unknown),
        (Val::Str(left), Val::Str(right)) => {
            Ok(left.to_ascii_lowercase().cmp(&right.to_ascii_lowercase()))
        }
        _ => {
            let left = number(left).unwrap_or(0.0);
            let right = number(right).unwrap_or(0.0);
            Ok(left.partial_cmp(&right).unwrap_or(Ordering::Equal))
        }
    }
}

/// `%` and `_` wildcards, without regard to case.
fn like(text: &[u8], pattern: &[u8]) -> bool {
    match pattern.split_first() {
        None => text.is_empty(),
        Some((b'%', rest)) => (0..=text.len()).any(|skip| like(&text[skip..], rest)),
        Some((expected, rest)) => text.split_first().is_some_and(|(actual, tail)| {
            (*expected == b'_' || expected.eq_ignore_ascii_case(actual)) && like(tail, rest)
        }),
    }
}

/// Rows a subquery reads from.
#[derive(Debug, Clone)]
enum Rows {
    /// A short list, as from `information_schema`.
    List(Vec<Vec<(&'static str, String)>>),
    /// A data table whose cells are made up on demand.
    Data {
        database: String,
        table: String,
        count: u64,
    },
}

impl Rows {
    fn count(&self) -> u64 {
        match self {
            Rows::List(rows) => rows.len() as u64,
            Rows::Data { count, .. } => *count,
        }
    }
}

const DATABASES: &[&str] = &[
    "information_schema",
    "mysql",
    "performance_schema",
    "shop",
    "sys",
    "wordpress",
];

const WORDPRESS_TABLES: &[&str] = &[
    "wp_commentmeta",
    "wp_comments",
    "wp_links",
    "wp_options",
    "wp_postmeta",
    "wp_posts",
    "wp_term_relationships",
    "wp_term_taxonomy",
    "wp_termmeta",
    "wp_terms",
    "wp_usermeta",
    "wp_users",
    "wp_wc_customer_lookup",
    "wp_wc_order_addresses",
    "wp_wc_order_stats",
    "wp_wc_orders",
    "wp_woocommerce_api_keys",
    "wp_woocommerce_payment_tokens",
    "wp_woocommerce_sessions",
];

const SHOP_TABLES: &[&str] = &[
    "admin_users",
    "api_tokens",
    "customers",
    "order_items",
    "orders",
    "payment_methods",
    "products",
    "sessions",
];

const USER_COLUMNS: &[&str] = &[
    "id",
    "user_login",
    "user_pass",
    "user_nicename",
    "user_email",
    "user_url",
    "user_registered",
    "user_activation_key",
    "user_status",
    "display_name",
];
const CUSTOMER_COLUMNS: &[&str] = &[
    "id",
    "email",
    "first_name",
    "last_name",
    "phone",
    "address",
    "password_hash",
    "card_last4",
    "created_at",
];
const ORDER_COLUMNS: &[&str] = &[
    "id",
    "customer_id",
    "status",
    "total",
    "payment_token",
    "created_at",
    "updated_at",
];
const SECRET_COLUMNS: &[&str] = &[
    "id",
    "user_id",
    "description",
    "token",
    "secret",
    "last_used_at",
    "created_at",
];
const META_COLUMNS: &[&str] = &["id", "owner_id", "meta_key", "meta_value"];
const OTHER_COLUMNS: &[&str] = &["id", "name", "data", "created_at", "updated_at"];

const FIRST_NAMES: &[&str] = &[
    "anna", "ben", "carla", "dmitri", "elena", "farid", "grace", "hugo", "ines", "jonas", "kira",
    "liam", "maya", "noah", "olga", "pavel", "rosa", "sven", "tara", "viktor",
];
const LAST_NAMES: &[&str] = &[
    "keller", "novak", "lindgren", "okafor", "marsh", "duarte", "petrov", "hale", "ito", "brandt",
    "weiss", "romero", "aldridge", "fontaine", "kowalski", "mercer",
];
const MAIL_DOMAINS: &[&str] = &[
    "gmail.com",
    "outlook.com",
    "proton.me",
    "yahoo.com",
    "gmx.net",
];
const STATUSES: &[&str] = &["pending", "paid", "shipped", "refunded", "cancelled"];
const WORDS: &[&str] = &[
    "amber", "basalt", "cedar", "delta", "ember", "fjord", "garnet", "harbor", "indigo", "juniper",
    "kelp", "lumen", "moss", "nectar", "onyx", "pine", "quartz", "reef", "slate", "tundra",
];

/// The made-up database behind the mimic. Every answer depends only on the
/// sensor's seed and the question, so repeated extraction agrees with itself.
#[derive(Debug, Clone)]
pub struct Catalog {
    seed: u64,
    hostname: String,
}

impl Catalog {
    pub fn new(hostname: &str) -> Self {
        Self {
            seed: hash(0x6f77_6c2d_7371_6c69, hostname.as_bytes()),
            hostname: hostname.to_string(),
        }
    }

    /// The names of the generated tables of `database`.
    pub(crate) fn table_names(&self, database: &str) -> Vec<String> {
        self.tables(database)
    }

    /// The columns and row count of a generated table.
    pub(crate) fn data_table(&self, database: &str, table: &str) -> Option<(Vec<String>, u64)> {
        if database == "mysql" || !self.tables(database).iter().any(|name| name == table) {
            return None;
        }
        Some((
            Self::columns(table)
                .iter()
                .map(|column| (*column).to_string())
                .collect(),
            self.row_count(database, table),
        ))
    }

    /// The value of `column` (lower case) in row `index` of a generated
    /// table: the same one the SQL injection mimic lets a client read.
    pub(crate) fn text(&self, database: &str, table: &str, column: &str, index: u64) -> String {
        let key = format!("{database}.{table}.{column}.{index}");
        self.made_up(table, column, index, hash(self.seed, key.as_bytes()))
    }

    fn tables(&self, database: &str) -> Vec<String> {
        let fixed = match database {
            "wordpress" => WORDPRESS_TABLES,
            "shop" => SHOP_TABLES,
            "mysql" => &["db", "user"][..],
            _ => &[],
        };
        let mut tables: Vec<String> = fixed.iter().map(|table| (*table).to_string()).collect();
        // Monthly archive tables: plenty more names to read out.
        let (prefix, years) = match database {
            "wordpress" => ("wp_actionscheduler_logs", 4),
            "shop" => ("audit_log", 7),
            _ => return tables,
        };
        for year in 0..years {
            for month in 1..=12 {
                tables.push(format!("{prefix}_{}_{month:02}", 2019 + year));
            }
        }
        tables.sort();
        tables
    }

    fn columns(table: &str) -> &'static [&'static str] {
        if table == "user" {
            &[
                "host",
                "user",
                "password",
                "plugin",
                "authentication_string",
            ]
        } else if table.contains("user") {
            USER_COLUMNS
        } else if table.contains("customer") {
            CUSTOMER_COLUMNS
        } else if table.contains("order") {
            ORDER_COLUMNS
        } else if ["token", "key", "payment", "session"]
            .iter()
            .any(|kind| table.contains(kind))
        {
            SECRET_COLUMNS
        } else if table.contains("meta") || table.contains("option") {
            META_COLUMNS
        } else {
            OTHER_COLUMNS
        }
    }

    fn row_count(&self, database: &str, table: &str) -> u64 {
        2_000 + hash(self.seed, format!("{database}.{table}#").as_bytes()) % 60_000
    }

    /// The rows of `database.table` that pass `filters` (column, value).
    fn rows(&self, database: &str, table: &str, filters: &[(String, String)]) -> Option<Rows> {
        let filter = |name: &str| {
            filters
                .iter()
                .find(|(column, _)| column == name)
                .map(|(_, value)| value.to_ascii_lowercase())
        };
        let user_databases = || {
            DATABASES
                .iter()
                .filter(|name| **name != "information_schema")
        };
        let rows = match (database, table) {
            ("information_schema", "schemata") => Rows::List(
                DATABASES
                    .iter()
                    .map(|name| vec![("schema_name", (*name).to_string())])
                    .collect(),
            ),
            ("information_schema", "tables") => {
                let schema = filter("table_schema");
                let mut rows = Vec::new();
                for database in user_databases() {
                    if schema.as_deref().is_some_and(|schema| schema != *database) {
                        continue;
                    }
                    for table in self.tables(database) {
                        let count = self.row_count(database, &table);
                        rows.push(vec![
                            ("table_schema", (*database).to_string()),
                            ("table_rows", count.to_string()),
                            ("table_type", "BASE TABLE".to_string()),
                            ("table_name", table),
                        ]);
                    }
                }
                Rows::List(rows)
            }
            ("information_schema", "columns") => {
                let schema = filter("table_schema");
                let wanted = filter("table_name");
                let mut rows = Vec::new();
                for database in user_databases() {
                    if schema.as_deref().is_some_and(|schema| schema != *database) {
                        continue;
                    }
                    for table in self.tables(database) {
                        // Without a table name this would be every column
                        // of every table; one table's worth is plenty.
                        if wanted.as_deref().is_none_or(|wanted| wanted != table) {
                            continue;
                        }
                        for column in Self::columns(&table) {
                            let kind = if *column == "id" || column.ends_with("_id") {
                                "bigint(20) unsigned"
                            } else {
                                "varchar(255)"
                            };
                            rows.push(vec![
                                ("table_schema", (*database).to_string()),
                                ("table_name", table.clone()),
                                ("column_name", (*column).to_string()),
                                ("column_type", kind.to_string()),
                                (
                                    "data_type",
                                    kind.split('(').next().unwrap_or(kind).to_string(),
                                ),
                            ]);
                        }
                    }
                }
                Rows::List(rows)
            }
            ("information_schema", "user_privileges") => Rows::List(vec![vec![
                ("grantee", "'wp_user'@'localhost'".to_string()),
                ("privilege_type", "USAGE".to_string()),
                ("is_grantable", "NO".to_string()),
            ]]),
            (_, "user") if database == "mysql" => Rows::List(
                [
                    ("root", "*4ACFE3202A5FF5CF467898FC58AAB1D615029441"),
                    (
                        "debian-sys-maint",
                        "*A4B6157319038724E3560894F7F932C8886EBFCF",
                    ),
                    ("wp_user", "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19"),
                ]
                .iter()
                .map(|(user, password)| {
                    vec![
                        ("host", "localhost".to_string()),
                        ("user", (*user).to_string()),
                        ("password", (*password).to_string()),
                        ("authentication_string", (*password).to_string()),
                        ("plugin", "mysql_native_password".to_string()),
                    ]
                })
                .collect(),
            ),
            _ if self.tables(database).iter().any(|name| name == table) => Rows::Data {
                database: database.to_string(),
                table: table.to_string(),
                count: self.row_count(database, table),
            },
            _ => return None,
        };
        Some(rows)
    }

    /// The value of `column` in row `index`.
    fn cell(&self, rows: &Rows, column: &str, index: u64) -> Val {
        let column = column.to_ascii_lowercase();
        match rows {
            Rows::List(rows) => usize::try_from(index)
                .ok()
                .and_then(|index| rows.get(index))
                .and_then(|row| row.iter().find(|(name, _)| *name == column))
                .map_or(Val::Unknown, |(_, value)| Val::Str(value.clone())),
            Rows::Data {
                database, table, ..
            } => {
                if !Self::columns(table).contains(&column.as_str()) {
                    return Val::Unknown;
                }
                let key = format!("{database}.{table}.{column}.{index}");
                Val::Str(self.made_up(table, &column, index, hash(self.seed, key.as_bytes())))
            }
        }
    }

    fn made_up(&self, table: &str, column: &str, index: u64, seed: u64) -> String {
        const HASH_ALPHABET: &[u8] =
            b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        let mut rng = Rng::new(seed);
        let letters = |rng: &mut Rng, alphabet: &[u8], length: usize| -> String {
            (0..length)
                .map(|_| alphabet[rng.below(alphabet.len())] as char)
                .collect()
        };
        let first = *rng.pick(FIRST_NAMES);
        let last = *rng.pick(LAST_NAMES);
        let has = |needles: &[&str]| needles.iter().any(|needle| column.contains(needle));
        if column == "id" {
            (index + 1).to_string()
        } else if column.ends_with("_id") {
            rng.range(1, 20_000).to_string()
        } else if has(&["email"]) {
            format!(
                "{first}.{last}{}@{}",
                rng.range(1, 99),
                rng.pick(MAIL_DOMAINS)
            )
        } else if has(&["pass", "hash"]) {
            if table.starts_with("wp_") {
                format!("$P$B{}", letters(&mut rng, HASH_ALPHABET, 30))
            } else {
                format!("$2y$12${}", letters(&mut rng, HASH_ALPHABET, 53))
            }
        } else if has(&["login", "nicename"]) {
            if index == 0 {
                "admin".to_string()
            } else {
                format!("{}{last}{}", &first[..1], rng.range(1, 99))
            }
        } else if has(&["name"]) {
            match column {
                "first_name" => first.to_string(),
                "last_name" => last.to_string(),
                _ => format!("{first} {last}"),
            }
        } else if has(&["token", "secret", "key"]) {
            letters(&mut rng, b"0123456789abcdef", 40)
        } else if has(&["_at", "registered", "date"]) {
            format!(
                "20{:02}-{:02}-{:02} {:02}:{:02}:{:02}",
                rng.range(19, 25),
                rng.range(1, 12),
                rng.range(1, 28),
                rng.range(0, 23),
                rng.range(0, 59),
                rng.range(0, 59)
            )
        } else if has(&["phone"]) {
            format!("+1{}", rng.range(2_000_000_000, 9_999_999_999))
        } else if has(&["total"]) {
            format!("{}.{:02}", rng.range(5, 900), rng.range(0, 99))
        } else if has(&["status"]) {
            (*rng.pick(STATUSES)).to_string()
        } else if has(&["url"]) {
            format!(
                "https://{}.{}.example/{last}",
                rng.pick(WORDS),
                self.hostname
            )
        } else if has(&["last4"]) {
            format!("{:04}", rng.range(0, 9999))
        } else {
            format!(
                "{} {} {}",
                rng.pick(WORDS),
                rng.pick(WORDS),
                rng.pick(WORDS)
            )
        }
    }

    fn variable(&self, name: &str) -> Val {
        match name {
            "VERSION" => Val::Str(crate::persona::get().mariadb_version.clone()),
            "VERSION_COMMENT" => Val::Str("MariaDB Server".into()),
            "HOSTNAME" => Val::Str(self.hostname.clone()),
            "DATADIR" => Val::Str("/var/lib/mysql/".into()),
            "BASEDIR" => Val::Str("/usr".into()),
            "PORT" => Val::Num(3306.0),
            "VERSION_COMPILE_OS" => Val::Str("debian-linux-gnu".into()),
            _ => Val::Unknown,
        }
    }
}

/// The row a subquery's select list is read against.
#[derive(Debug, Clone)]
struct Row {
    rows: Rows,
    index: u64,
}

/// Words that may sit before `(` without being a function name.
const NOT_FUNCTIONS: &[&str] = &[
    "AND", "OR", "NOT", "XOR", "SELECT", "FROM", "WHERE", "IN", "THEN", "WHEN", "ELSE", "AS", "ON",
    "BY", "LIMIT", "UNION", "ALL", "LIKE", "RLIKE", "REGEXP", "BETWEEN", "IS", "HAVING", "VALUES",
    "CASE", "DIV", "MOD", "JOIN",
];
/// Words that end a subquery's clause.
const CLAUSES: &[&str] = &[
    "FROM",
    "WHERE",
    "GROUP",
    "HAVING",
    "ORDER",
    "LIMIT",
    "UNION",
    "PROCEDURE",
    "INTO",
    "FOR",
];

/// Works out a fragment of MariaDB the way the server would, adding up the
/// time its `SLEEP` and `BENCHMARK` calls take. Parts the server would not
/// run (the other branch of an `IF`, the right of a false `AND`) are read
/// with `live` off, so their sleeps do not count.
struct Eval<'a> {
    tokens: &'a [Tok],
    catalog: &'a Catalog,
    position: usize,
    end: usize,
    live: bool,
    depth: usize,
    seconds: f64,
    function: Option<&'static str>,
    query: Option<String>,
    /// Set when the fragment is not valid SQL: the server would have
    /// answered with an error instead of sleeping.
    broken: bool,
    row: Option<Row>,
}

impl Eval<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.tokens[..self.end].get(self.position)
    }

    fn eat_word(&mut self, word: &str) -> bool {
        let found = self.peek().is_some_and(|token| token.is_word(word));
        self.position += usize::from(found);
        found
    }

    fn eat_sym(&mut self, symbol: &str) -> bool {
        let found = self.peek().is_some_and(|token| token.is_sym(symbol));
        self.position += usize::from(found);
        found
    }

    /// Index of the `)` that closes the `(` at `open`, or the end.
    fn matching(&self, open: usize) -> usize {
        let mut depth = 0usize;
        for (index, token) in self.tokens.iter().enumerate().take(self.end).skip(open) {
            if token.is_sym("(") {
                depth += 1;
            } else if token.is_sym(")") {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return index;
                }
            }
        }
        self.end
    }

    /// The first index in `start..end`, outside any parentheses, whose token
    /// passes `test`.
    fn find_top(&self, start: usize, end: usize, test: impl Fn(&Tok) -> bool) -> Option<usize> {
        let mut depth = 0usize;
        for (index, token) in self.tokens.iter().enumerate().take(end).skip(start) {
            if token.is_sym("(") {
                depth += 1;
            } else if token.is_sym(")") {
                depth = depth.saturating_sub(1);
            } else if depth == 0 && test(token) {
                return Some(index);
            }
        }
        None
    }

    /// The comma-separated ranges between `open` and `close`.
    fn split(&self, open: usize, close: usize) -> Vec<(usize, usize)> {
        let mut parts = Vec::new();
        let mut start = open + 1;
        if start >= close {
            return parts;
        }
        while let Some(comma) = self.find_top(start, close, |token| token.is_sym(",")) {
            parts.push((start, comma));
            start = comma + 1;
        }
        parts.push((start, close));
        parts
    }

    /// Evaluates `start..end` as one expression. With `strict`, anything
    /// left over marks the fragment as broken.
    fn range(&mut self, (start, end): (usize, usize), strict: bool) -> Val {
        let saved = (self.position, self.end);
        self.position = start;
        self.end = end.min(self.tokens.len());
        let value = if self.position < self.end {
            self.expression()
        } else {
            Val::Null
        };
        if strict && self.position < self.end {
            self.broken = true;
        }
        (self.position, self.end) = saved;
        value
    }

    /// Evaluates a range the server would skip.
    fn skipped(&mut self, range: (usize, usize)) -> Val {
        let was = std::mem::replace(&mut self.live, false);
        let value = self.range(range, false);
        self.live = was;
        value
    }

    fn expression(&mut self) -> Val {
        if self.depth >= MAX_DEPTH {
            self.broken = true;
            self.position = self.end;
            return Val::Unknown;
        }
        self.depth += 1;
        let mut left = self.conjunction();
        while self.eat_word("OR") || self.eat_sym("||") {
            let known = truth(&left);
            let was = self.live;
            self.live &= known != Some(true);
            let right = truth(&self.conjunction());
            self.live = was;
            left = boolean(match (known, right) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            });
        }
        self.depth -= 1;
        left
    }

    fn conjunction(&mut self) -> Val {
        let mut left = self.negation();
        while self.eat_word("AND") || self.eat_sym("&&") {
            let known = truth(&left);
            let was = self.live;
            self.live &= known != Some(false);
            let right = truth(&self.negation());
            self.live = was;
            left = boolean(match (known, right) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            });
        }
        left
    }

    fn negation(&mut self) -> Val {
        if self.eat_word("NOT") {
            let value = self.negation();
            return boolean(truth(&value).map(|value| !value));
        }
        self.comparison()
    }

    fn comparison(&mut self) -> Val {
        let mut left = self.sum();
        loop {
            let start = self.position;
            let negated = self.eat_word("NOT");
            let result = if let Some(Tok::Sym(
                operator @ ("=" | "<=>" | "!=" | "<>" | "<" | ">" | "<=" | ">="),
            )) = self.peek().cloned()
            {
                self.position += 1;
                let right = self.sum();
                match compare(&left, &right) {
                    Ok(order) => boolean(Some(match operator {
                        "=" | "<=>" => order == Ordering::Equal,
                        "!=" | "<>" => order != Ordering::Equal,
                        "<" => order == Ordering::Less,
                        ">" => order == Ordering::Greater,
                        "<=" => order != Ordering::Greater,
                        _ => order != Ordering::Less,
                    })),
                    Err(value) => value,
                }
            } else if self.eat_word("LIKE") {
                let right = self.sum();
                match (string(&left), string(&right)) {
                    (Some(text), Some(pattern)) if pattern.len() <= 256 => {
                        boolean(Some(like(text.as_bytes(), pattern.as_bytes())))
                    }
                    _ => Val::Unknown,
                }
            } else if self.eat_word("RLIKE") || self.eat_word("REGEXP") {
                self.sum();
                Val::Unknown
            } else if self.eat_word("BETWEEN") {
                let low = self.sum();
                if !self.eat_word("AND") {
                    self.broken = true;
                }
                let high = self.sum();
                match (compare(&left, &low), compare(&left, &high)) {
                    (Ok(low), Ok(high)) => {
                        boolean(Some(low != Ordering::Less && high != Ordering::Greater))
                    }
                    _ => Val::Unknown,
                }
            } else if self.eat_word("IN") {
                let list = self.primary();
                boolean(
                    compare(&left, &list)
                        .ok()
                        .map(|order| order == Ordering::Equal),
                )
            } else if self.eat_word("IS") {
                let not = self.eat_word("NOT");
                if !self.eat_word("NULL") {
                    self.broken = true;
                }
                match left {
                    Val::Unknown => Val::Unknown,
                    ref value => boolean(Some((*value == Val::Null) != not)),
                }
            } else {
                self.position = start;
                return left;
            };
            left = if negated {
                boolean(truth(&result).map(|value| !value))
            } else {
                result
            };
        }
    }

    fn sum(&mut self) -> Val {
        let mut left = self.product();
        loop {
            let subtract = if self.eat_sym("+") {
                false
            } else if self.eat_sym("-") {
                true
            } else {
                return left;
            };
            let right = self.product();
            left = arithmetic(&left, &right, |left, right| {
                Some(if subtract { left - right } else { left + right })
            });
        }
    }

    fn product(&mut self) -> Val {
        let mut left = self.unary();
        loop {
            let operator = if self.eat_sym("*") {
                '*'
            } else if self.eat_sym("/") || self.eat_word("DIV") {
                '/'
            } else if self.eat_sym("%") || self.eat_word("MOD") {
                '%'
            } else {
                return left;
            };
            let right = self.unary();
            left = arithmetic(&left, &right, |left, right| match operator {
                '*' => Some(left * right),
                _ if right == 0.0 => None,
                '/' => Some(left / right),
                _ => Some(left % right),
            });
        }
    }

    fn unary(&mut self) -> Val {
        if self.eat_sym("-") {
            let value = self.unary();
            return arithmetic(&Val::Num(0.0), &value, |zero, value| Some(zero - value));
        }
        if self.eat_sym("+") || self.eat_word("BINARY") {
            return self.unary();
        }
        if self.eat_sym("!") {
            let value = self.unary();
            return boolean(truth(&value).map(|value| !value));
        }
        self.primary()
    }

    fn primary(&mut self) -> Val {
        if self.depth >= MAX_DEPTH {
            self.broken = true;
            self.position = self.end;
            return Val::Unknown;
        }
        self.depth += 1;
        let value = self.primary_inner();
        self.depth -= 1;
        value
    }

    fn primary_inner(&mut self) -> Val {
        let Some(token) = self.peek().cloned() else {
            self.broken = true;
            return Val::Unknown;
        };
        match token {
            Tok::Num(number) => {
                self.position += 1;
                Val::Num(number)
            }
            Tok::Str(text) => {
                self.position += 1;
                Val::Str(text)
            }
            Tok::Var(name) => {
                self.position += 1;
                self.catalog.variable(&name)
            }
            Tok::Sym("(") => {
                let open = self.position;
                let close = self.matching(open);
                let value = if self
                    .tokens
                    .get(open + 1)
                    .is_some_and(|next| next.is_word("SELECT"))
                {
                    self.subquery(open + 1, close)
                } else {
                    let mut first = Val::Null;
                    for (index, part) in self.split(open, close).into_iter().enumerate() {
                        let value = self.range(part, true);
                        if index == 0 {
                            first = value;
                        }
                    }
                    first
                };
                self.position = (close + 1).min(self.end);
                value
            }
            Tok::Sym("*") => {
                self.position += 1;
                Val::Unknown
            }
            Tok::Word(word) => self.word(&word),
            Tok::Sym(_) => {
                self.position += 1;
                self.broken = true;
                Val::Unknown
            }
        }
    }

    fn word(&mut self, word: &str) -> Val {
        match word {
            "NULL" => {
                self.position += 1;
                return Val::Null;
            }
            "TRUE" | "FALSE" => {
                self.position += 1;
                return Val::Num(f64::from(u8::from(word == "TRUE")));
            }
            "CASE" => return self.case(),
            "SELECT" => {
                let end = self
                    .find_top(self.position, self.end, |token| token.is_sym(";"))
                    .unwrap_or(self.end);
                let value = self.subquery(self.position, end);
                self.position = end;
                return value;
            }
            _ => {}
        }
        let open = self.position + 1;
        if self.tokens[..self.end]
            .get(open)
            .is_some_and(|next| next.is_sym("("))
            && !NOT_FUNCTIONS.contains(&word)
        {
            let close = self.matching(open);
            let arguments = self.split(open, close);
            self.position = (close + 1).min(self.end);
            return self.call(word, &arguments);
        }
        // A column, possibly written as table.column or schema.table.column.
        self.position += 1;
        let mut column = word.to_string();
        while self.peek().is_some_and(|token| token.is_sym(".")) {
            match self.tokens[..self.end].get(self.position + 1) {
                Some(Tok::Word(next)) => {
                    column = next.clone();
                    self.position += 2;
                }
                Some(Tok::Sym("*")) => {
                    self.position += 2;
                    return Val::Unknown;
                }
                _ => break,
            }
        }
        match &self.row {
            Some(row) => self.catalog.cell(&row.rows, &column, row.index),
            None => Val::Unknown,
        }
    }

    fn call(&mut self, name: &str, arguments: &[(usize, usize)]) -> Val {
        let argument = |index: usize| arguments.get(index).copied();
        // Arguments the function always evaluates, in order.
        let values = |eval: &mut Self, strict: bool| -> Vec<Val> {
            arguments
                .iter()
                .map(|range| eval.range(*range, strict))
                .collect()
        };
        match name {
            "SLEEP" => {
                let seconds = argument(0).map(|range| self.range(range, true));
                if arguments.len() != 1 {
                    self.broken = true;
                }
                // A sleep for a time that cannot be known is not a payload
                // (prose such as "sleep (much)" lands here).
                let Some(seconds) = seconds.as_ref().and_then(number) else {
                    self.broken = true;
                    return Val::Unknown;
                };
                if self.live {
                    self.seconds += seconds.clamp(0.0, 3600.0);
                }
                self.function.get_or_insert("sleep");
                Val::Num(0.0)
            }
            "BENCHMARK" => {
                let values = values(self, true);
                if values.len() != 2 {
                    self.broken = true;
                }
                if self.live {
                    let count = values.first().and_then(number).unwrap_or(0.0);
                    self.seconds += (count / BENCHMARK_PER_SECOND).clamp(0.0, 3600.0);
                }
                self.function.get_or_insert("benchmark");
                Val::Num(0.0)
            }
            "IF" => {
                let (Some(condition), Some(then), Some(otherwise)) =
                    (argument(0), argument(1), argument(2))
                else {
                    self.broken = true;
                    return Val::Unknown;
                };
                let condition = self.range(condition, true);
                if truth(&condition) == Some(false) {
                    self.skipped(then);
                    self.range(otherwise, true)
                } else {
                    let value = self.range(then, true);
                    self.skipped(otherwise);
                    value
                }
            }
            "ELT" | "MAKE_SET" => {
                let Some(selector) = argument(0) else {
                    self.broken = true;
                    return Val::Unknown;
                };
                let selector = self.range(selector, true);
                let chosen = number(&selector).map(|chosen| chosen as i64);
                let mut result = Val::Null;
                for (index, range) in arguments.iter().enumerate().skip(1) {
                    // ELT picks by position; MAKE_SET by bit.
                    let picked = chosen.is_none_or(|chosen| {
                        if name == "ELT" {
                            chosen == index as i64
                        } else {
                            index <= 63 && chosen & (1 << (index - 1)) != 0
                        }
                    });
                    if picked {
                        result = self.range(*range, true);
                    } else {
                        self.skipped(*range);
                    }
                }
                result
            }
            "IFNULL" | "COALESCE" | "NVL" => values(self, true)
                .into_iter()
                .find(|value| *value != Val::Null)
                .unwrap_or(Val::Null),
            "NULLIF" => {
                let values = values(self, true);
                match (values.first(), values.get(1)) {
                    (Some(left), Some(right)) if compare(left, right) == Ok(Ordering::Equal) => {
                        Val::Null
                    }
                    (Some(left), _) => left.clone(),
                    _ => Val::Unknown,
                }
            }
            "ORD" | "ASCII" => {
                let value = argument(0).map_or(Val::Unknown, |range| self.range(range, true));
                match value {
                    Val::Null => Val::Null,
                    Val::Unknown => Val::Unknown,
                    other => Val::Num(
                        string(&other)
                            .and_then(|text| text.bytes().next())
                            .map_or(0.0, f64::from),
                    ),
                }
            }
            "MID" | "SUBSTR" | "SUBSTRING" | "LEFT" | "RIGHT" => {
                let values = values(self, true);
                let (Some(text), Some(first)) = (values.first(), values.get(1)) else {
                    self.broken = true;
                    return Val::Unknown;
                };
                let (Some(text), Some(first)) = (string(text), number(first)) else {
                    return if *text == Val::Null {
                        Val::Null
                    } else {
                        Val::Unknown
                    };
                };
                let characters: Vec<char> = text.chars().collect();
                let total = characters.len() as i64;
                let first = first as i64;
                let (start, length) = match name {
                    "LEFT" => (1, first),
                    "RIGHT" => (total - first.min(total) + 1, first),
                    _ => (
                        if first < 0 { total + first + 1 } else { first },
                        values.get(2).and_then(number).map_or(total, |n| n as i64),
                    ),
                };
                if start < 1 || start > total || length < 1 {
                    return Val::Str(String::new());
                }
                Val::Str(
                    characters
                        .iter()
                        .skip((start - 1) as usize)
                        .take(length.min(total) as usize)
                        .collect(),
                )
            }
            "LENGTH" | "CHAR_LENGTH" | "CHARACTER_LENGTH" | "OCTET_LENGTH" => {
                match argument(0).map(|range| self.range(range, true)) {
                    Some(Val::Null) => Val::Null,
                    Some(value) => string(&value)
                        .map_or(Val::Unknown, |text| Val::Num(text.chars().count() as f64)),
                    None => Val::Unknown,
                }
            }
            "CAST" | "CONVERT" => {
                // `CAST(x AS type)`, `CONVERT(x, type)`, `CONVERT(x USING y)`.
                let Some((start, end)) = argument(0) else {
                    self.broken = true;
                    return Val::Unknown;
                };
                let end = self
                    .find_top(start, end, |token| {
                        token.is_word("AS") || token.is_word("USING")
                    })
                    .unwrap_or(end);
                self.range((start, end), true)
            }
            "CONCAT" | "CONCAT_WS" => {
                let mut values = values(self, true);
                let separator = if name == "CONCAT_WS" && !values.is_empty() {
                    string(&values.remove(0)).unwrap_or_default()
                } else {
                    String::new()
                };
                let mut parts = Vec::new();
                for value in &values {
                    match string(value) {
                        Some(text) => parts.push(text),
                        None if *value == Val::Null => return Val::Null,
                        None => return Val::Unknown,
                    }
                }
                Val::Str(parts.join(&separator))
            }
            "LOWER" | "LCASE" | "UPPER" | "UCASE" | "TRIM" | "LTRIM" | "RTRIM" | "REVERSE"
            | "HEX" | "DISTINCT" | "MIN" | "MAX" | "GROUP_CONCAT" | "ANY_VALUE" => {
                let value = argument(0).map_or(Val::Unknown, |range| self.range(range, false));
                let Some(text) = string(&value) else {
                    return value;
                };
                Val::Str(match name {
                    "LOWER" | "LCASE" => text.to_ascii_lowercase(),
                    "UPPER" | "UCASE" => text.to_ascii_uppercase(),
                    "TRIM" | "LTRIM" | "RTRIM" => text.trim().to_string(),
                    "REVERSE" => text.chars().rev().collect(),
                    "HEX" => text.bytes().map(|byte| format!("{byte:02X}")).collect(),
                    _ => return value,
                })
            }
            "CHAR" => Val::Str(
                values(self, true)
                    .iter()
                    .filter_map(number)
                    .filter_map(|code| char::from_u32(code as u32))
                    .collect(),
            ),
            "GREATEST" | "LEAST" => {
                let numbers: Option<Vec<f64>> = values(self, true).iter().map(number).collect();
                numbers
                    .and_then(|numbers| {
                        numbers.into_iter().reduce(|left, right| {
                            if name == "GREATEST" {
                                left.max(right)
                            } else {
                                left.min(right)
                            }
                        })
                    })
                    .map_or(Val::Unknown, Val::Num)
            }
            "COUNT" => match &self.row {
                Some(row) => Val::Num(row.rows.count() as f64),
                None => Val::Unknown,
            },
            "DATABASE" | "SCHEMA" => Val::Str("wordpress".into()),
            "USER" | "CURRENT_USER" | "SESSION_USER" | "SYSTEM_USER" => {
                Val::Str("wp_user@localhost".into())
            }
            "VERSION" => self.catalog.variable("VERSION"),
            "CONNECTION_ID" => Val::Num(f64::from(
                crate::persona::get().mysql_connection_id_base + 7,
            )),
            _ => {
                // Unknown to the mimic: its arguments still run.
                values(self, false);
                Val::Unknown
            }
        }
    }

    /// `CASE [x] WHEN a THEN b ... [ELSE c] END`, starting at `CASE`.
    fn case(&mut self) -> Val {
        let start = self.position;
        let mut marks = Vec::new();
        let mut finish = self.end;
        let (mut depth, mut nested) = (0usize, 0usize);
        for (index, token) in self
            .tokens
            .iter()
            .enumerate()
            .take(self.end)
            .skip(start + 1)
        {
            match token {
                token if token.is_sym("(") => depth += 1,
                token if token.is_sym(")") => depth = depth.saturating_sub(1),
                Tok::Word(word) if depth == 0 => match word.as_str() {
                    "CASE" => nested += 1,
                    "END" if nested > 0 => nested -= 1,
                    "END" => {
                        finish = index;
                        break;
                    }
                    "WHEN" | "THEN" | "ELSE" if nested == 0 => marks.push(index),
                    _ => {}
                },
                _ => {}
            }
        }
        self.position = (finish + 1).min(self.end);
        if finish == self.end || marks.is_empty() {
            self.broken = true;
            return Val::Unknown;
        }
        let operand = (marks[0] > start + 1).then(|| self.range((start + 1, marks[0]), true));
        let mut result = None;
        let mut index = 0;
        while index < marks.len() {
            let mark = marks[index];
            let next = marks.get(index + 1).copied().unwrap_or(finish);
            if self.tokens[mark].is_word("WHEN") {
                let then = next;
                let after = marks.get(index + 2).copied().unwrap_or(finish);
                if !self
                    .tokens
                    .get(then)
                    .is_some_and(|token| token.is_word("THEN"))
                {
                    self.broken = true;
                    return Val::Unknown;
                }
                let matched = if result.is_some() {
                    self.skipped((mark + 1, then));
                    false
                } else {
                    let condition = self.range((mark + 1, then), true);
                    match &operand {
                        Some(operand) => {
                            compare(operand, &condition) != Ok(Ordering::Less)
                                && compare(operand, &condition) != Ok(Ordering::Greater)
                        }
                        None => truth(&condition) != Some(false),
                    }
                };
                if matched {
                    result = Some(self.range((then + 1, after), true));
                } else {
                    self.skipped((then + 1, after));
                }
                index += 2;
            } else if self.tokens[mark].is_word("ELSE") {
                if result.is_none() {
                    result = Some(self.range((mark + 1, finish), true));
                } else {
                    self.skipped((mark + 1, finish));
                }
                index += 1;
            } else {
                self.broken = true;
                return Val::Unknown;
            }
        }
        result.unwrap_or(Val::Null)
    }

    /// A `SELECT` in `start..end` (`start` is the keyword): the value of its
    /// first selected expression, read against the catalog when it names a
    /// table.
    fn subquery(&mut self, start: usize, end: usize) -> Val {
        if self.depth >= MAX_DEPTH {
            self.broken = true;
            return Val::Unknown;
        }
        self.depth += 1;
        let value = self.subquery_inner(start, end);
        self.depth -= 1;
        value
    }

    fn subquery_inner(&mut self, start: usize, end: usize) -> Val {
        let clause = |eval: &Self, from: usize, words: &[&str]| {
            eval.find_top(
                from,
                end,
                |token| matches!(token, Tok::Word(word) if words.contains(&word.as_str())),
            )
        };
        let mut list_start = start + 1;
        while self.tokens[..end].get(list_start).is_some_and(|token| {
            (token.is_word("DISTINCT") || token.is_word("ALL"))
                && !self
                    .tokens
                    .get(list_start + 1)
                    .is_some_and(|next| next.is_sym("("))
        }) {
            list_start += 1;
        }
        let list_end = clause(self, list_start, CLAUSES).unwrap_or(end);
        let item_end = self
            .find_top(list_start, list_end, |token| token.is_sym(","))
            .unwrap_or(list_end);
        let item = (list_start, item_end);
        let from = self.tokens[..end]
            .get(list_end)
            .is_some_and(|token| token.is_word("FROM"))
            .then_some(list_end + 1);
        let after_from = from.map_or(list_end, |from| {
            clause(self, from, &CLAUSES[1..]).unwrap_or(end)
        });
        let condition = self.tokens[..end]
            .get(after_from)
            .is_some_and(|token| token.is_word("WHERE"))
            .then(|| {
                (
                    after_from + 1,
                    clause(self, after_from + 1, &CLAUSES[2..]).unwrap_or(end),
                )
            });
        let Some(from) = from else {
            return self.range(item, false);
        };
        if self.tokens[..end]
            .get(from)
            .is_some_and(|token| token.is_sym("("))
        {
            // A derived table: it is built first, then the row is read.
            let saved = (self.position, self.end);
            (self.position, self.end) = (from, after_from);
            self.primary();
            (self.position, self.end) = saved;
            let held = condition.map(|range| self.range(range, false));
            if held.as_ref().and_then(truth) == Some(false) {
                self.skipped(item);
                return Val::Null;
            }
            return self.range(item, false);
        }
        // A named table: `table` or `schema.table`.
        let mut names = Vec::new();
        let mut index = from;
        while let Some(Tok::Word(name)) = self.tokens[..after_from].get(index) {
            names.push(name.to_ascii_lowercase());
            if !self.tokens[..after_from]
                .get(index + 1)
                .is_some_and(|token| token.is_sym("."))
            {
                break;
            }
            index += 2;
        }
        let (database, table) = match names.as_slice() {
            [table] => ("wordpress".to_string(), table.clone()),
            [database, table] => (database.clone(), table.clone()),
            _ => return self.range(item, false),
        };
        let filters = condition.map_or_else(Vec::new, |range| self.filters(range));
        let offset = self.offset(after_from, end);
        let Some(rows) = self.catalog.rows(&database, &table, &filters) else {
            return Val::Null;
        };
        if self.live {
            self.query = Some(render(&self.tokens[start..end]));
        }
        let aggregate = (item.0..item.1).any(|index| self.tokens[index].is_word("COUNT"));
        if !aggregate && offset >= rows.count() {
            return Val::Null;
        }
        let saved = self.row.replace(Row {
            rows,
            index: offset,
        });
        let value = self.range(item, false);
        self.row = saved;
        value
    }

    /// `column = value` pairs in a WHERE clause, columns in lower case.
    fn filters(&self, (start, end): (usize, usize)) -> Vec<(String, String)> {
        let mut filters = Vec::new();
        for index in start..end.saturating_sub(2) {
            let (Tok::Word(column), true) =
                (&self.tokens[index], self.tokens[index + 1].is_sym("="))
            else {
                continue;
            };
            let value = match &self.tokens[index + 2] {
                Tok::Str(text) => text.clone(),
                Tok::Num(number) => format_number(*number),
                Tok::Word(word) if word == "DATABASE" || word == "SCHEMA" => "wordpress".into(),
                _ => continue,
            };
            filters.push((column.to_ascii_lowercase(), value));
        }
        filters
    }

    /// The row offset a `LIMIT` in `start..end` asks for.
    fn offset(&self, start: usize, end: usize) -> u64 {
        let Some(limit) = self.find_top(start, end, |token| token.is_word("LIMIT")) else {
            return 0;
        };
        let count = |index: usize| match self.tokens[..end].get(index) {
            Some(Tok::Num(number)) if *number >= 0.0 => Some(*number as u64),
            _ => None,
        };
        let separator = self.tokens[..end].get(limit + 2);
        if separator.is_some_and(|token| token.is_sym(",")) {
            count(limit + 1).unwrap_or(0)
        } else if separator.is_some_and(|token| token.is_word("OFFSET")) {
            count(limit + 3).unwrap_or(0)
        } else {
            0
        }
    }
}

fn arithmetic(left: &Val, right: &Val, apply: impl Fn(f64, f64) -> Option<f64>) -> Val {
    match (left, right) {
        (Val::Null, _) | (_, Val::Null) => Val::Null,
        (Val::Unknown, _) | (_, Val::Unknown) => Val::Unknown,
        _ => match (number(left), number(right)) {
            (Some(left), Some(right)) => apply(left, right).map_or(Val::Null, Val::Num),
            _ => Val::Unknown,
        },
    }
}

/// What a time-based payload does to one request.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    /// Seconds the database would have slept: zero when the payload's
    /// condition does not hold.
    pub seconds: f64,
    /// `sleep` or `benchmark`.
    pub function: &'static str,
    /// The catalog query the payload was reading, if any.
    pub query: Option<String>,
}

/// Reads `text` (a parameter value, or a whole statement) for a `SLEEP` or
/// `BENCHMARK` call and works out how long it sleeps. `None` when there is no
/// such call, or the SQL around it would not have run.
pub fn outcome(text: &str, catalog: &Catalog) -> Option<Outcome> {
    if text.len() > MAX_INPUT {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    if !lower.contains("sleep") && !lower.contains("benchmark") {
        return None;
    }
    // The value is a fragment: it may begin inside a string of the statement
    // it was meant for. Try it whole, then from after each early quote.
    let quotes = text
        .char_indices()
        .filter(|(_, character)| matches!(character, '\'' | '"'))
        .map(|(index, _)| index + 1)
        .take(3);
    for start in std::iter::once(0).chain(quotes) {
        let tokens = tokenize(&text[start..]);
        let call = tokens.windows(2).position(|pair| {
            (pair[0].is_word("SLEEP") || pair[0].is_word("BENCHMARK")) && pair[1].is_sym("(")
        });
        if let Some(call) = call {
            return evaluate(&tokens, call, catalog);
        }
    }
    None
}

/// Evaluates the outermost expression around the call at `call`.
fn evaluate(tokens: &[Tok], call: usize, catalog: &Catalog) -> Option<Outcome> {
    let mut eval = Eval {
        tokens,
        catalog,
        position: 0,
        end: tokens.len(),
        live: true,
        depth: 0,
        seconds: 0.0,
        function: None,
        query: None,
        broken: false,
        row: None,
    };
    let mut start = call;
    let mut end = (eval.matching(call + 1) + 1).min(tokens.len());
    // Widen to the outermost parentheses (and the function they belong to).
    loop {
        let mut depth = 0usize;
        let open = (0..start).rev().find(|index| {
            if tokens[*index].is_sym(")") {
                depth += 1;
            } else if tokens[*index].is_sym("(") {
                if depth == 0 {
                    return true;
                }
                depth -= 1;
            }
            false
        });
        let Some(open) = open else {
            break;
        };
        let named = open > 0
            && matches!(&tokens[open - 1], Tok::Word(word) if !NOT_FUNCTIONS.contains(&word.as_str()));
        start = if named { open - 1 } else { open };
        end = (eval.matching(open) + 1).min(tokens.len());
    }
    // ... and to a CASE or SELECT it sits in, outside any parentheses.
    let mut depth = 0usize;
    for index in (0..start).rev() {
        if tokens[index].is_sym(")") {
            depth += 1;
        } else if tokens[index].is_sym("(") {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && tokens[index].is_sym(";") {
            break;
        } else if depth == 0 && (tokens[index].is_word("CASE") || tokens[index].is_word("SELECT")) {
            start = index;
            end = tokens.len();
        }
    }
    eval.position = start;
    eval.end = end;
    eval.expression();
    let function = eval.function?;
    if eval.broken || !eval.seconds.is_finite() {
        return None;
    }
    Some(Outcome {
        seconds: eval.seconds,
        function,
        query: eval.query,
    })
}

/// How long a statement sent to the MariaDB service sleeps.
pub fn statement_delay(statement: &str, hostname: &str) -> Duration {
    outcome(statement, &Catalog::new(hostname)).map_or(Duration::ZERO, |outcome| {
        Duration::from_secs_f64(outcome.seconds).min(MAX_DELAY)
    })
}

/// One address's time spent on the mimic.
#[derive(Debug, Clone, Copy)]
struct Session {
    last: Instant,
    requests: u32,
    waited: Duration,
}

/// What a request with a time-based payload gets.
#[derive(Debug)]
pub struct Finding {
    /// How long to hold the response.
    pub delay: Duration,
    /// Fields for the request's event.
    pub fields: Map<String, Value>,
    /// Held while the response waits.
    pub permit: Option<OwnedSemaphorePermit>,
}

/// The HTTP side: finds payloads in a request's input, and serves a small
/// storefront whose parameters invite them.
pub struct Bait {
    catalog: Catalog,
    max_delay: Duration,
    sleepers: Arc<Semaphore>,
    sessions: Mutex<HashMap<IpAddr, Session>>,
}

impl Bait {
    /// `max_delay` caps how long one response is held (never more than
    /// [`MAX_DELAY`]); zero answers at once, for tests and fuzzing.
    pub fn new(hostname: &str, max_delay: Duration) -> Self {
        Self {
            catalog: Catalog::new(hostname),
            max_delay: max_delay.min(MAX_DELAY),
            sleepers: Arc::new(Semaphore::new(MAX_SLEEPERS)),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Looks through a request's `(name, value)` inputs for a time-based
    /// payload. The first one found decides the delay.
    pub fn inspect<'a>(
        &self,
        peer: IpAddr,
        inputs: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Option<Finding> {
        let (name, outcome) = inputs
            .into_iter()
            .find_map(|(name, value)| Some((name, outcome(value, &self.catalog)?)))?;
        let wanted = Duration::from_secs_f64(outcome.seconds).min(self.max_delay);
        let permit = (!wanted.is_zero())
            .then(|| self.sleepers.clone().try_acquire_owned().ok())
            .flatten();
        let delay = if permit.is_some() {
            // A little of what a real query would add on top.
            wanted + wanted.mul_f64(rand::random::<f64>() * 0.03)
        } else {
            Duration::ZERO
        };
        let session = self.count(peer, delay);
        let mut fields = Map::from_iter([
            ("sqli_technique".to_string(), Value::from("time_blind")),
            ("sqli_function".to_string(), Value::from(outcome.function)),
            (
                "sqli_param".to_string(),
                Value::from(crate::analysis::intel::cut_text(name, 64)),
            ),
            (
                "sqli_delay_ms".to_string(),
                Value::from(u64::try_from(delay.as_millis()).unwrap_or(u64::MAX)),
            ),
            ("sqli_requests".to_string(), Value::from(session.requests)),
            (
                "sqli_waited_s".to_string(),
                Value::from(session.waited.as_secs()),
            ),
        ]);
        if let Some(query) = outcome.query {
            fields.insert("sqli_query".into(), Value::from(query));
        }
        Some(Finding {
            delay,
            fields,
            permit,
        })
    }

    fn count(&self, peer: IpAddr, delay: Duration) -> Session {
        let now = Instant::now();
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !sessions.contains_key(&peer) && sessions.len() >= MAX_SESSIONS {
            let oldest = sessions
                .iter()
                .min_by_key(|(_, session)| session.last)
                .map(|(address, _)| *address);
            if let Some(oldest) = oldest {
                sessions.remove(&oldest);
            }
        }
        let session = sessions.entry(peer).or_insert(Session {
            last: now,
            requests: 0,
            waited: Duration::ZERO,
        });
        session.last = now;
        session.requests = session.requests.saturating_add(1);
        session.waited += delay;
        *session
    }

    /// The storefront page for `path`, if it is one: status and HTML. `id`
    /// and `search` are the decoded `id` and `q` parameters.
    pub fn page(
        &self,
        path: &str,
        id: Option<&str>,
        search: Option<&str>,
    ) -> Option<(u16, String)> {
        let rest = path
            .strip_prefix(SHOP_PREFIX)
            .or_else(|| (path == SHOP_PREFIX.trim_end_matches('/')).then_some(""))?;
        let page = |title: &str, body: &str| {
            format!(
                "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{title} - {} store</title></head><body><h1>{title}</h1>{body}<hr><p><a href=\"{SHOP_PREFIX}\">All products</a></p><form action=\"{SHOP_PREFIX}search.php\"><input name=\"q\" placeholder=\"Search products\"><button>Search</button></form></body></html>\n",
                escape(&self.catalog.hostname)
            )
        };
        match rest {
            "" | "index.php" => {
                let items: String = (1..=12)
                    .map(|number| {
                        let (name, price) = self.product(number);
                        format!(
                            "<li><a href=\"{SHOP_PREFIX}product.php?id={number}\">{name}</a> &mdash; ${price}</li>"
                        )
                    })
                    .collect();
                Some((200, page("Products", &format!("<ul>{items}</ul>"))))
            }
            "product.php" => {
                let Some(id) = id else {
                    return Some((200, page("Products", "<p>No product selected.</p>")));
                };
                // An unbalanced quote breaks the statement the page builds.
                if id.matches('\'').count() % 2 == 1 && outcome(id, &self.catalog).is_none() {
                    let near = escape(crate::analysis::intel::cut_text(
                        &id[id.find('\'').unwrap_or(0)..],
                        80,
                    ));
                    return Some((
                        500,
                        page(
                            "Database error",
                            &format!(
                                "<p><b>Warning</b>: mysqli_query(): (42000/1064): You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near '{near}' at line 1 in <b>/var/www/html/shop/product.php</b> on line <b>27</b></p>"
                            ),
                        ),
                    ));
                }
                let digits: String = id
                    .trim_start()
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .take(9)
                    .collect();
                match digits.parse::<u64>() {
                    Ok(number) if (1..=PRODUCTS).contains(&number) => {
                        let (name, price) = self.product(number);
                        Some((
                            200,
                            page(
                                &name,
                                &format!(
                                    "<p>SKU {:06}</p><p>Price: ${price}</p><p>In stock: {}</p><p>{}</p>",
                                    hash(self.catalog.seed, &number.to_le_bytes()) % 1_000_000,
                                    1 + hash(self.catalog.seed ^ 3, &number.to_le_bytes()) % 40,
                                    self.blurb(number)
                                ),
                            ),
                        ))
                    }
                    _ => Some((200, page("Products", "<p>No such product.</p>"))),
                }
            }
            "search.php" => {
                let term = search.unwrap_or("");
                Some((
                    200,
                    page(
                        "Search",
                        &format!(
                            "<p>No products matched &ldquo;{}&rdquo;.</p>",
                            escape(crate::analysis::intel::cut_text(term, 120))
                        ),
                    ),
                ))
            }
            _ => None,
        }
    }

    fn product(&self, number: u64) -> (String, String) {
        const KINDS: &[&str] = &[
            "Mug", "Lamp", "Backpack", "Notebook", "Kettle", "Blanket", "Planter", "Bottle",
            "Clock", "Tray",
        ];
        let mut rng = Rng::new(hash(self.catalog.seed ^ 1, &number.to_le_bytes()));
        let word = *rng.pick(WORDS);
        let name = format!(
            "{}{} {}",
            word[..1].to_ascii_uppercase(),
            &word[1..],
            rng.pick(KINDS)
        );
        let price = format!("{}.{:02}", rng.range(6, 140), rng.range(0, 99));
        (name, price)
    }

    fn blurb(&self, number: u64) -> String {
        let mut rng = Rng::new(hash(self.catalog.seed ^ 2, &number.to_le_bytes()));
        format!(
            "Made in small batches from {} and {}. Ships in {} days.",
            rng.pick(WORDS),
            rng.pick(WORDS),
            rng.range(2, 9)
        )
    }
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::{Bait, Catalog, MAX_DELAY, Outcome, outcome, statement_delay};
    use std::time::Duration;

    fn catalog() -> Catalog {
        Catalog::new("web01")
    }

    fn seconds(payload: &str) -> Option<f64> {
        outcome(payload, &catalog()).map(|outcome| outcome.seconds)
    }

    #[test]
    fn plain_sleeps_and_benchmarks_are_timed() {
        assert_eq!(seconds("1 AND SLEEP(5)"), Some(5.0));
        assert_eq!(seconds("1 and sleep ( 2 )-- -"), Some(2.0));
        assert_eq!(seconds("1' AND SLEEP(5) AND 'a'='a"), Some(5.0));
        assert_eq!(seconds("1\") OR SLEEP(3)#"), Some(3.0));
        assert_eq!(seconds("1;SELECT SLEEP(4)#"), Some(4.0));
        assert_eq!(seconds("1 RLIKE SLEEP(5)"), Some(5.0));
        assert_eq!(seconds("1 AND/**/SLEEP/**/(5)"), Some(5.0));
        assert_eq!(seconds("1 /*!50000AND SLEEP(5)*/"), Some(5.0));
        assert_eq!(seconds("1 AND SLEEP(0)"), Some(0.0), "sqlmap's zero check");
        assert_eq!(seconds("1 AND 7=BENCHMARK(5000000,MD5(0x41))"), Some(2.5));
        assert_eq!(
            seconds("1 AND (SELECT * FROM (SELECT(SLEEP(5)))a)"),
            Some(5.0)
        );
        // Nothing to time, other databases' syntax, and prose.
        assert_eq!(seconds("1 AND 1=1"), None);
        assert_eq!(seconds("1; SELECT pg_sleep(5)"), None);
        assert_eq!(seconds("1; WAITFOR DELAY '0:0:5'"), None);
        assert_eq!(seconds("I could not sleep (much) last night"), None);
        assert_eq!(
            seconds(&"SLEEP(1) ".repeat(2000)),
            None,
            "over the size bound"
        );
    }

    #[test]
    fn conditions_decide_whether_the_sleep_runs() {
        for (payload, expected) in [
            ("1 AND 9=IF((41=41),SLEEP(5),9)", 5.0),
            ("1 AND 9=IF((41=42),SLEEP(5),9)", 0.0),
            ("1 AND 9=IF((41>40),SLEEP(5),9)", 5.0),
            ("1 AND IF(2 BETWEEN 1 AND 3,SLEEP(1),0)", 1.0),
            ("1 AND IF('abc' LIKE 'a%',SLEEP(1),0)", 1.0),
            ("1 AND IF(NOT 1=1,SLEEP(1),0)", 0.0),
            ("1 AND IF(1=1 AND 2=3,SLEEP(1),0)", 0.0),
            ("1 AND IF(1=2 OR 3=3,SLEEP(1),0)", 1.0),
            ("1 AND ELT(5=5,SLEEP(5))", 5.0),
            ("1 AND ELT(5=6,SLEEP(5))", 0.0),
            ("MAKE_SET(7=7,SLEEP(2))", 2.0),
            ("1 AND (CASE WHEN (3=3) THEN SLEEP(5) ELSE 3 END)", 5.0),
            ("1 AND CASE WHEN 3=4 THEN SLEEP(5) ELSE 3 END", 0.0),
            ("(SELECT 5 FROM (SELECT(SLEEP(5-(IF(8=8,0,5)))))x)", 5.0),
            ("(SELECT 5 FROM (SELECT(SLEEP(5-(IF(8=9,0,5)))))x)", 0.0),
            ("1 AND 0 AND SLEEP(5)", 5.0),
            ("IF(1=2,0,SLEEP(1)+SLEEP(2))", 3.0),
        ] {
            assert_eq!(seconds(payload), Some(expected), "{payload}");
        }
        // Not SQL the server would have run: sqlmap's false-positive check.
        assert_eq!(seconds("1 AND 9=IF((41 42),SLEEP(5),9)"), None);
        assert_eq!(seconds("1 AND IF(1=1,SLEEP(5))"), None);
    }

    /// Reads a value out through the mimic the way sqlmap's bisection does:
    /// one comparison per request, true when the response would be held.
    fn extract(query: &str) -> String {
        let catalog = catalog();
        let mut value = String::new();
        for position in 1..200 {
            let greater = |threshold: u32| {
                let payload = format!(
                    "1 AND (SELECT 77 FROM (SELECT(SLEEP(3-(IF(ORD(MID(({query}),{position},1))>{threshold},0,3)))))q)"
                );
                outcome(&payload, &catalog).unwrap().seconds == 3.0
            };
            let (mut low, mut high) = (0, 127);
            while low < high {
                let middle = (low + high) / 2;
                if greater(middle) {
                    low = middle + 1;
                } else {
                    high = middle;
                }
            }
            if low == 0 {
                break;
            }
            value.push(char::from_u32(low).unwrap());
        }
        value
    }

    #[test]
    fn a_bisecting_client_reads_a_consistent_catalog() {
        assert_eq!(extract("SELECT DATABASE()"), "wordpress");
        assert_eq!(extract("SELECT CURRENT_USER()"), "wp_user@localhost");
        assert_eq!(
            extract(
                "SELECT IFNULL(CAST(COUNT(DISTINCT(schema_name)) AS NCHAR),0x20) FROM INFORMATION_SCHEMA.SCHEMATA"
            ),
            "6"
        );
        assert_eq!(
            extract(
                "SELECT DISTINCT(IFNULL(CAST(schema_name AS NCHAR),0x20)) FROM INFORMATION_SCHEMA.SCHEMATA LIMIT 5,1"
            ),
            "wordpress"
        );
        // Table names by hex-encoded schema, as sqlmap asks for them.
        let tables: u32 = extract(
            "SELECT IFNULL(CAST(COUNT(table_name) AS NCHAR),0x20) FROM INFORMATION_SCHEMA.TABLES WHERE table_schema=0x776f72647072657373",
        )
        .parse()
        .unwrap();
        assert_eq!(tables, 19 + 48);
        let names: Vec<String> = (0..tables)
            .map(|index| {
                extract(&format!(
                    "SELECT IFNULL(CAST(table_name AS NCHAR),0x20) FROM INFORMATION_SCHEMA.TABLES WHERE table_schema=0x776f72647072657373 LIMIT {index},1"
                ))
            })
            .collect();
        assert!(names.contains(&"wp_users".to_string()));
        assert!(names.contains(&"wp_actionscheduler_logs_2021_07".to_string()));
        assert_eq!(
            extract(
                "SELECT column_name FROM INFORMATION_SCHEMA.COLUMNS WHERE table_name=0x77705f7573657273 AND table_schema=0x776f72647072657373 LIMIT 2,1"
            ),
            "user_pass"
        );
        // Rows: plenty of them, the same every time, and shaped like data.
        let rows: u64 = extract("SELECT COUNT(*) FROM wordpress.wp_users")
            .parse()
            .unwrap();
        assert!(rows >= 2_000);
        assert_eq!(
            extract("SELECT user_login FROM wordpress.wp_users ORDER BY ID LIMIT 0,1"),
            "admin"
        );
        let hash = extract("SELECT user_pass FROM wp_users LIMIT 41,1");
        assert!(hash.starts_with("$P$B") && hash.len() == 34, "{hash}");
        assert_eq!(hash, extract("SELECT user_pass FROM wp_users LIMIT 41,1"));
        assert_ne!(hash, extract("SELECT user_pass FROM wp_users LIMIT 42,1"));
        assert!(extract("SELECT email FROM shop.customers LIMIT 1 OFFSET 7").contains('@'));
        // Past the end, and in tables that do not exist, there is nothing.
        assert_eq!(
            extract(&format!("SELECT user_login FROM wp_users LIMIT {rows},1")),
            ""
        );
        assert_eq!(extract("SELECT secret FROM nowhere.nothing LIMIT 0,1"), "");
    }

    #[test]
    fn outcomes_name_the_function_and_the_query_being_read() {
        let found = outcome(
            "1 AND 3=IF((ORD(MID((SELECT user_pass FROM wp_users LIMIT 0,1),1,1))>1),SLEEP(2),3)",
            &catalog(),
        )
        .unwrap();
        assert_eq!(
            found,
            Outcome {
                seconds: 2.0,
                function: "sleep",
                query: Some("SELECT USER_PASS FROM WP_USERS LIMIT 0, 1".into()),
            }
        );
        assert_eq!(
            outcome("1 AND 1=BENCHMARK(2000000,MD5(1))", &catalog())
                .unwrap()
                .function,
            "benchmark"
        );
    }

    #[test]
    fn hostile_input_is_bounded() {
        let deep = format!("{}SLEEP(1){}", "(".repeat(500), ")".repeat(500));
        assert_eq!(seconds(&deep), None);
        let nested = format!("{}SLEEP(1){}", "IF(1,".repeat(300), ",0)".repeat(300));
        assert_eq!(seconds(&nested), None);
        assert_eq!(seconds("SLEEP(99999999999999999999)"), Some(3600.0));
        assert_eq!(seconds("SLEEP(-5)"), Some(0.0));
        assert_eq!(seconds("SLEEP("), None);
        assert_eq!(seconds("SLEEP()"), None);
        assert_eq!(seconds("CASE WHEN SLEEP(1)"), None);
        assert_eq!(seconds("0x SLEEP(1) ` @@ ''' \\"), Some(1.0));
        assert_eq!(statement_delay("SELECT SLEEP(99999)", "web01"), MAX_DELAY);
        assert_eq!(statement_delay("SELECT 1", "web01"), Duration::ZERO);
        assert_eq!(
            statement_delay("SELECT IF(1=1, SLEEP(2), 0)", "web01"),
            Duration::from_secs(2)
        );
    }

    #[test]
    fn bait_reports_delays_counts_and_serves_a_stable_storefront() {
        let bait = Bait::new("web01", Duration::from_secs(10));
        let peer = "203.0.113.5".parse().unwrap();
        assert!(bait.inspect(peer, [("id", "1"), ("q", "lamp")]).is_none());
        let held = bait
            .inspect(peer, [("page", "2"), ("id", "1 AND SLEEP(60)")])
            .unwrap();
        assert!(held.delay >= Duration::from_secs(10), "capped at the limit");
        assert!(held.delay < Duration::from_secs(11));
        assert!(held.permit.is_some());
        assert_eq!(held.fields["sqli_param"], "id");
        assert_eq!(held.fields["sqli_function"], "sleep");
        assert_eq!(held.fields["sqli_requests"], 1);
        let miss = bait
            .inspect(peer, [("id", "1 AND 2=IF((1=2),SLEEP(5),2)")])
            .unwrap();
        assert_eq!(miss.delay, Duration::ZERO);
        assert!(miss.permit.is_none());
        assert_eq!(miss.fields["sqli_delay_ms"], 0);
        assert_eq!(miss.fields["sqli_requests"], 2);
        assert_eq!(miss.fields["sqli_waited_s"], 10);

        // With no delay allowed, payloads are still recognised.
        let instant = Bait::new("web01", Duration::ZERO);
        let found = instant.inspect(peer, [("id", "1 AND SLEEP(5)")]).unwrap();
        assert_eq!(found.delay, Duration::ZERO);

        let (status, index) = bait.page("/shop/", None, None).unwrap();
        assert_eq!(status, 200);
        assert!(index.contains("/shop/product.php?id=12"));
        let (_, first) = bait.page("/shop/product.php", Some("1"), None).unwrap();
        let (_, injected) = bait
            .page("/shop/product.php", Some("1 AND SLEEP(5)"), None)
            .unwrap();
        assert_eq!(first, injected, "the page does not change under a payload");
        let (_, second) = bait.page("/shop/product.php", Some("2"), None).unwrap();
        assert_ne!(first, second);
        let (status, error) = bait.page("/shop/product.php", Some("1'"), None).unwrap();
        assert_eq!(status, 500);
        assert!(error.contains("You have an error in your SQL syntax"));
        let (status, quoted) = bait
            .page("/shop/product.php", Some("1' AND SLEEP(5)-- -"), None)
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(quoted, first);
        let (_, missing) = bait.page("/shop/product.php", Some("999"), None).unwrap();
        assert!(missing.contains("No such product"));
        let (_, search) = bait
            .page("/shop/search.php", None, Some("<script>"))
            .unwrap();
        assert!(search.contains("&lt;script&gt;"));
        assert!(bait.page("/shop/missing.php", None, None).is_none());
        assert!(bait.page("/other", None, None).is_none());
        assert!(bait.page("/shop", None, None).is_some());
    }
}
