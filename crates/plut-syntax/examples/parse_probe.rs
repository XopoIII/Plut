//! Read newline-separated paths from stdin and print the ones `full_moon` rejects.
//!
//! Used by `scripts/parse-parity.sh` to compare the parser against the official Luau
//! analyzer on the corpus. It is an example, not a shipped binary.

use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let Ok(path) = line else {
            break;
        };
        if path.is_empty() {
            continue;
        }
        // Encoding is a separate GB000 case (`stream did not contain valid UTF-8`); the
        // parity gate compares the parser on valid UTF-8 sources only.
        let Ok(bytes) = std::fs::read(&path) else {
            println!("{path}");
            continue;
        };
        let Ok(source) = String::from_utf8(bytes) else {
            continue;
        };
        if plut_syntax::ParsedFile::parse(&source).is_err() {
            println!("{path}");
        }
    }
}
