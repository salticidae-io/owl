#![forbid(unsafe_code)]

//! Generates central-policy signing keys and signs or checks policy documents.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(error) = owl::policy_tool(&args) {
        eprintln!("{error}");
        std::process::exit(2);
    }
}
