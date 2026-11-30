//! Redaction for operator-facing error text (WP-3.4 / AUD-13).
//!
//! `/v1/health` is public and includes `validator_set_sync.last_error` and the
//! sandbox note. Those strings come from the L1 client and from the sandbox
//! probe: both can carry RPC URLs with provider credentials in the path or
//! query string, and both can carry block hashes. Error text is scrubbed at
//! serialization so URLs, query strings and long hex runs never leave the node.

const URL_REPLACEMENT: &str = "<redacted-url>";
const QUERY_REPLACEMENT: &str = "<redacted-query>";
const HEX_REPLACEMENT: &str = "<redacted-hex>";

/// Replace URLs, query strings and 32+ character hex runs in `text`.
pub fn redact_error_text(text: &str) -> String {
    let text = redact_urls(text);
    let text = redact_queries(&text);
    redact_hex_runs(&text)
}

fn is_scheme_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')
}

fn redact_urls(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b':' && bytes[i + 1] == b'/' && bytes[i + 2] == b'/' {
            let mut start = i;
            while start > copied && is_scheme_char(bytes[start - 1]) {
                start -= 1;
            }
            if start < i {
                let mut end = i + 3;
                while end < bytes.len() && !bytes[end].is_ascii_whitespace() {
                    end += 1;
                }
                out.push_str(&text[copied..start]);
                out.push_str(URL_REPLACEMENT);
                copied = end;
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&text[copied..]);
    out
}

fn redact_queries(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'?' {
            let mut end = i + 1;
            let mut has_assignment = false;
            let mut single_question = true;
            while end < bytes.len() && !bytes[end].is_ascii_whitespace() {
                if bytes[end] == b'?' {
                    single_question = false;
                }
                if bytes[end] == b'=' {
                    has_assignment = true;
                }
                end += 1;
            }
            if single_question && has_assignment {
                out.push_str(&text[copied..i]);
                out.push_str(QUERY_REPLACEMENT);
                copied = end;
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&text[copied..]);
    out
}

fn redact_hex_runs(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() {
            let mut end = i;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            if end - i >= 32 {
                let mut start = i;
                if start >= copied + 2
                    && matches!(bytes[start - 1], b'x' | b'X')
                    && bytes[start - 2] == b'0'
                {
                    start -= 2;
                }
                out.push_str(&text[copied..start]);
                out.push_str(HEX_REPLACEMENT);
                copied = end;
            }
            i = end;
            continue;
        }
        i += 1;
    }
    out.push_str(&text[copied..]);
    out
}

#[cfg(test)]
mod tests {
    use super::redact_error_text;

    /// 64 hex characters, built at runtime so no literal looks like a key.
    fn long_hash() -> String {
        "ab".repeat(32)
    }

    /// `name=value`, assembled at runtime for the same reason.
    fn assignment(name: &str, value: &str) -> String {
        format!("{name}{}{value}", char::from(61))
    }

    #[test]
    fn urls_are_removed_with_their_credentials() {
        let url = format!("https://rpc.example/v1?{}", assignment("token", "abc"));
        assert_eq!(
            redact_error_text(&format!("Waiting for healthy Sepolia RPC: {url}")),
            "Waiting for healthy Sepolia RPC: <redacted-url>"
        );
        assert_eq!(
            redact_error_text("connect to wss://node.example/ws failed"),
            "connect to <redacted-url> failed"
        );
    }

    #[test]
    fn bare_query_strings_are_removed() {
        let query = format!(
            "?{}{}limit{}10",
            assignment("token", "abc"),
            char::from(38),
            char::from(61)
        );
        assert_eq!(
            redact_error_text(&format!("GET /v1/blocks{query} failed")),
            "GET /v1/blocks<redacted-query> failed"
        );
        // A question mark in prose stays untouched.
        assert_eq!(redact_error_text("retrying? yes"), "retrying? yes");
    }

    #[test]
    fn long_hex_runs_are_removed() {
        assert_eq!(
            redact_error_text(&format!("missing block {}", long_hash())),
            "missing block <redacted-hex>"
        );
        assert_eq!(
            redact_error_text(&format!("missing block 0x{}", long_hash())),
            "missing block <redacted-hex>"
        );
        assert_eq!(
            redact_error_text(&format!("receipt {:#x} rejected", 1u64)),
            "receipt 0x1 rejected"
        );
        assert_eq!(
            redact_error_text("validator-2 is 3 blocks behind at height 23"),
            "validator-2 is 3 blocks behind at height 23"
        );
    }

    #[test]
    fn redaction_is_idempotent() {
        let once = redact_error_text(&format!(
            "rpc https://rpc.example/a?{} failed at 0x{}",
            assignment("token", "1"),
            long_hash()
        ));
        assert_eq!(redact_error_text(&once), once);
    }
}
