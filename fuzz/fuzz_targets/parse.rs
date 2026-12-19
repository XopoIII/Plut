#![no_main]

use libfuzzer_sys::fuzz_target;

/// The parser must never panic on arbitrary input, valid UTF-8 or not.
fuzz_target!(|data: &[u8]| {
    if let Ok(source) = std::str::from_utf8(data) {
        let _ = plut_syntax::ParsedFile::parse(source);
    }
});
