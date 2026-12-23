//! File URI helpers for the LSP transport.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

pub(super) fn uri_from_path(path: &Path) -> String {
    let text = path.to_string_lossy().replace('\\', "/");
    let mut out = if text.starts_with('/') {
        String::from("file://")
    } else {
        // Windows: C:/... needs file:///C:/...
        String::from("file:///")
    };

    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' | b':' => {
                out.push(char::from(byte));
            }
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

pub(super) fn uri_path(uri: &str) -> PathBuf {
    let path = uri.strip_prefix("file://").unwrap_or(uri);
    let path = if cfg!(windows) && path.starts_with('/') && path.as_bytes().get(2) == Some(&b':') {
        &path[1..]
    } else {
        path
    };
    PathBuf::from(percent_decode(path))
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) = (hex(bytes[index + 1]), hex(bytes[index + 2]))
        {
            out.push(high * 16 + low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{hex, percent_decode, uri_from_path};

    #[test]
    fn percent_decodes_a_space() {
        assert_eq!(percent_decode("src/My%20File.luau"), "src/My File.luau");
    }

    #[test]
    fn hex_is_case_insensitive() {
        assert_eq!(hex(b'a'), hex(b'A'));
    }

    #[test]
    fn a_uri_encodes_a_space() {
        assert_eq!(
            uri_from_path(std::path::Path::new("/tmp/My File.luau")),
            "file:///tmp/My%20File.luau"
        );
    }
}
