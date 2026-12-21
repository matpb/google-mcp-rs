//! Plain-text view of a Gmail `format=full` message, for the `format=text` reads.

use std::collections::HashMap;

use encoding_rs::{Encoding, UTF_8};
use serde_json::{Map, Value};

use super::decode_base64;
use super::signature::html_to_text;

/// Default cap on each message body, in characters.
pub const DEFAULT_MAX_BODY_CHARS: usize = 20_000;

/// Deepest MIME nesting walked.
const MAX_DEPTH: usize = 32;

/// Headers copied into the view, as (output field, header name).
const HEADERS: [(&str, &str); 6] = [
    ("date", "Date"),
    ("from", "From"),
    ("to", "To"),
    ("cc", "Cc"),
    ("bcc", "Bcc"),
    ("subject", "Subject"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Plain,
    Html,
}

struct Leaf<'a> {
    kind: Kind,
    part: &'a Value,
}

/// Attachment IDs of the body parts Gmail stores out of line (no inline `data`).
/// Fetch them with `users.messages.attachments.get` and pass the results to [`message_view`].
pub fn out_of_line_body_ids(payload: &Value) -> Vec<String> {
    body_leaves(payload, 0)
        .into_iter()
        .filter_map(|leaf| {
            let body = leaf.part.get("body")?;
            if body.get("data").and_then(Value::as_str).is_some() {
                return None;
            }
            body.get("attachmentId")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .collect()
}

/// Slim view of a `format=full` message: ids, labels, main headers, the body as plain text
/// (cut to `max_chars` characters) and the given attachment list. `fetched` maps
/// out-of-line body attachment IDs to the base64url `data` Gmail returned for them.
pub fn message_view(
    msg: &Value,
    fetched: &HashMap<String, String>,
    attachments: Vec<Value>,
    max_chars: usize,
) -> Value {
    let payload = msg.get("payload").unwrap_or(&Value::Null);
    let mut out = Map::new();
    for key in ["id", "threadId", "labelIds"] {
        if let Some(v) = msg.get(key) {
            out.insert(key.into(), v.clone());
        }
    }
    for (field, name) in HEADERS {
        if let Some(v) = header(payload, name) {
            out.insert(field.into(), Value::String(v.to_string()));
        }
    }

    let leaves = body_leaves(payload, 0);
    let text = leaves
        .iter()
        .map(|leaf| leaf_text(leaf, fetched))
        .filter(|t| !t.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");
    let total = text.chars().count();
    let body = match text.char_indices().nth(max_chars) {
        Some((cut, _)) => &text[..cut],
        None => &text,
    };
    out.insert("body".into(), Value::String(body.to_string()));
    if !leaves.is_empty() {
        let kind = if leaves.iter().any(|l| l.kind == Kind::Html) {
            "text/html"
        } else {
            "text/plain"
        };
        out.insert("bodyType".into(), kind.into());
    }
    out.insert("bodyChars".into(), total.into());
    out.insert("truncated".into(), (total > max_chars).into());
    out.insert("attachments".into(), Value::Array(attachments));
    Value::Object(out)
}

/// The text parts that make up the body, in order. `multipart/alternative` contributes one
/// alternative: the first that is plain text only, else the last (richest) one.
fn body_leaves(part: &Value, depth: usize) -> Vec<Leaf<'_>> {
    if depth > MAX_DEPTH || is_attachment(part) {
        return vec![];
    }
    let mime = part
        .get("mimeType")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let children = part
        .get("parts")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    match mime.as_str() {
        "text/plain" => vec![Leaf {
            kind: Kind::Plain,
            part,
        }],
        "text/html" => vec![Leaf {
            kind: Kind::Html,
            part,
        }],
        "multipart/alternative" => {
            let mut options: Vec<Vec<Leaf>> = children
                .iter()
                .map(|c| body_leaves(c, depth + 1))
                .filter(|l| !l.is_empty())
                .collect();
            match options
                .iter()
                .position(|o| o.iter().all(|l| l.kind == Kind::Plain))
            {
                Some(i) => options.swap_remove(i),
                None => options.pop().unwrap_or_default(),
            }
        }
        m if m.starts_with("multipart/") || m == "message/rfc822" => children
            .iter()
            .flat_map(|c| body_leaves(c, depth + 1))
            .collect(),
        _ => vec![],
    }
}

fn is_attachment(part: &Value) -> bool {
    let named = part
        .get("filename")
        .and_then(Value::as_str)
        .is_some_and(|f| !f.is_empty());
    let disposition = header(part, "Content-Disposition").is_some_and(|d| {
        d.trim_start()
            .get(..10)
            .is_some_and(|s| s.eq_ignore_ascii_case("attachment"))
    });
    named || disposition
}

fn leaf_text(leaf: &Leaf, fetched: &HashMap<String, String>) -> String {
    let body = leaf.part.get("body");
    let data = body
        .and_then(|b| b.get("data"))
        .and_then(Value::as_str)
        .or_else(|| {
            body.and_then(|b| b.get("attachmentId"))
                .and_then(Value::as_str)
                .and_then(|id| fetched.get(id))
                .map(String::as_str)
        });
    let Some(bytes) = data.and_then(|d| decode_base64(d).ok()) else {
        return String::new();
    };
    let encoding = charset(leaf.part)
        .and_then(|c| Encoding::for_label(c.as_bytes()))
        .unwrap_or(UTF_8);
    let (text, _, _) = encoding.decode(&bytes);
    match leaf.kind {
        Kind::Plain => text.replace("\r\n", "\n").trim().to_string(),
        Kind::Html => tidy(&html_to_text(&text)),
    }
}

/// `charset` parameter of the part's `Content-Type` header.
fn charset(part: &Value) -> Option<&str> {
    header(part, "Content-Type")?
        .split(';')
        .skip(1)
        .find_map(|p| {
            let (key, value) = p.split_once('=')?;
            key.trim()
                .eq_ignore_ascii_case("charset")
                .then(|| value.trim().trim_matches('"'))
        })
}

/// Collapse the whitespace HTML source leaves in rendered text, keeping at most one blank line.
fn tidy(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut blank = false;
    for line in text.lines() {
        let words = line.split_whitespace().collect::<Vec<_>>();
        if words.is_empty() {
            blank = !out.is_empty();
            continue;
        }
        if !out.is_empty() {
            out.push_str(if blank { "\n\n" } else { "\n" });
        }
        blank = false;
        out.push_str(&words.join(" "));
    }
    out
}

fn header<'a>(part: &'a Value, name: &str) -> Option<&'a str> {
    part.get("headers")?.as_array()?.iter().find_map(|h| {
        h.get("name")
            .and_then(Value::as_str)
            .is_some_and(|n| n.eq_ignore_ascii_case(name))
            .then(|| h.get("value").and_then(Value::as_str))
            .flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::json;

    fn b64(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn text_part(mime: &str, content: &str) -> Value {
        json!({
            "mimeType": mime,
            "filename": "",
            "headers": [{"name": "Content-Type", "value": format!("{mime}; charset=\"UTF-8\"")}],
            "body": {"size": content.len(), "data": b64(content.as_bytes())}
        })
    }

    fn multipart(mime: &str, parts: Vec<Value>) -> Value {
        json!({"mimeType": mime, "filename": "", "body": {"size": 0}, "parts": parts})
    }

    fn message(payload: Value) -> Value {
        // A single-part message carries its message headers and its part headers together.
        let mut payload = payload;
        let mut headers = vec![
            json!({"name": "Date", "value": "Mon, 21 Dec 2026 09:00:00 +0000"}),
            json!({"name": "From", "value": "Sam <sam@example.com>"}),
            json!({"name": "To", "value": "me@example.com"}),
            json!({"name": "Subject", "value": "Quote"}),
        ];
        if let Some(own) = payload["headers"].as_array() {
            headers.extend(own.iter().cloned());
        }
        payload["headers"] = Value::Array(headers);
        json!({"id": "m1", "threadId": "t1", "labelIds": ["INBOX"], "snippet": "x", "payload": payload})
    }

    fn view(payload: Value) -> Value {
        message_view(&message(payload), &HashMap::new(), vec![], 100)
    }

    #[test]
    fn plain_message_keeps_ids_and_headers() {
        let v = view(text_part("text/plain", "Hello\r\nthere\r\n"));
        assert_eq!(
            v,
            json!({
                "id": "m1",
                "threadId": "t1",
                "labelIds": ["INBOX"],
                "date": "Mon, 21 Dec 2026 09:00:00 +0000",
                "from": "Sam <sam@example.com>",
                "to": "me@example.com",
                "subject": "Quote",
                "body": "Hello\nthere",
                "bodyType": "text/plain",
                "bodyChars": 11,
                "truncated": false,
                "attachments": []
            })
        );
    }

    #[test]
    fn alternative_prefers_plain_text() {
        let v = view(multipart(
            "multipart/alternative",
            vec![
                text_part("text/plain", "plain"),
                text_part("text/html", "<p>html</p>"),
            ],
        ));
        assert_eq!(v["body"], "plain");
        assert_eq!(v["bodyType"], "text/plain");
    }

    #[test]
    fn alternative_with_related_html_still_prefers_plain() {
        let image = json!({"mimeType": "image/png", "filename": "logo.png", "body": {"attachmentId": "img", "size": 10}});
        let related = multipart(
            "multipart/related",
            vec![text_part("text/html", "<p>html</p>"), image],
        );
        let v = view(multipart(
            "multipart/alternative",
            vec![text_part("text/plain", "plain"), related.clone()],
        ));
        assert_eq!(v["body"], "plain");

        let v = view(multipart("multipart/alternative", vec![related]));
        assert_eq!(v["body"], "html");
        assert_eq!(v["bodyType"], "text/html");
    }

    #[test]
    fn html_only_is_rendered_and_tidied() {
        let html = "<html><head><title>T</title><style>p{}</style></head>\r\n<body>\r\n    <p>Dear   Sam,</p>\r\n\r\n\r\n    <table><tr><td>Price</td><td>100</td></tr></table>\r\n</body></html>";
        let v = view(text_part("text/html", html));
        assert_eq!(v["body"], "Dear Sam,\n\nPrice 100");
        assert_eq!(v["bodyType"], "text/html");
    }

    #[test]
    fn mixed_skips_attachments_and_joins_inline_text() {
        let pdf = json!({
            "mimeType": "application/pdf",
            "filename": "quote.pdf",
            "body": {"attachmentId": "pdf", "size": 1000}
        });
        let named_text = json!({
            "mimeType": "text/plain",
            "filename": "notes.txt",
            "body": {"data": b64(b"attached file"), "size": 13}
        });
        let disposed_text = json!({
            "mimeType": "text/plain",
            "filename": "",
            "headers": [{"name": "Content-Disposition", "value": "ATTACHMENT"}],
            "body": {"data": b64(b"also attached"), "size": 13}
        });
        let v = view(multipart(
            "multipart/mixed",
            vec![
                multipart(
                    "multipart/alternative",
                    vec![
                        text_part("text/plain", "first"),
                        text_part("text/html", "<b>first</b>"),
                    ],
                ),
                pdf,
                named_text,
                disposed_text,
                text_part("text/plain", "second"),
            ],
        ));
        assert_eq!(v["body"], "first\n\nsecond");
    }

    #[test]
    fn descends_into_inline_rfc822() {
        let inner = json!({
            "mimeType": "message/rfc822",
            "filename": "",
            "body": {"size": 0},
            "parts": [text_part("text/plain", "forwarded text")]
        });
        let v = view(multipart(
            "multipart/mixed",
            vec![text_part("text/plain", "see below"), inner],
        ));
        assert_eq!(v["body"], "see below\n\nforwarded text");
    }

    #[test]
    fn out_of_line_body_is_listed_and_used() {
        let big = json!({
            "mimeType": "text/html",
            "filename": "",
            "body": {"attachmentId": "body-1", "size": 900000}
        });
        let payload = multipart(
            "multipart/mixed",
            vec![
                big,
                json!({"mimeType": "application/pdf", "filename": "a.pdf", "body": {"attachmentId": "pdf"}}),
            ],
        );
        assert_eq!(out_of_line_body_ids(&payload), vec!["body-1".to_string()]);

        let fetched = HashMap::from([("body-1".to_string(), b64(b"<p>big body</p>"))]);
        let v = message_view(&message(payload.clone()), &fetched, vec![], 100);
        assert_eq!(v["body"], "big body");

        let v = message_view(&message(payload), &HashMap::new(), vec![], 100);
        assert_eq!(v["body"], "");
        assert_eq!(v["bodyChars"], 0);
    }

    #[test]
    fn decodes_declared_charsets() {
        let part = |ct: &str, bytes: &[u8]| {
            json!({
                "mimeType": "text/plain",
                "headers": [{"name": "content-type", "value": ct}],
                "body": {"data": b64(bytes)}
            })
        };
        let latin1 = view(part("text/plain; charset=ISO-8859-1", b"caf\xe9"));
        assert_eq!(latin1["body"], "café");
        let cp1252 = view(part(
            "text/plain; format=flowed; charset=\"windows-1252\"",
            b"\x80 5",
        ));
        assert_eq!(cp1252["body"], "€ 5");
        let koi8 = view(part(
            "text/plain; charset=koi8-r",
            b"\xf0\xd2\xc9\xd7\xc5\xd4",
        ));
        assert_eq!(koi8["body"], "Привет");
        let unknown = view(part("text/plain; charset=x-unknown", "Zoë".as_bytes()));
        assert_eq!(unknown["body"], "Zoë");
        let none = view(part("text/plain", "Zoë".as_bytes()));
        assert_eq!(none["body"], "Zoë");
    }

    #[test]
    fn truncates_on_char_boundaries() {
        let msg = message(text_part("text/plain", "héllo wörld"));
        let v = message_view(&msg, &HashMap::new(), vec![], 5);
        assert_eq!(v["body"], "héllo");
        assert_eq!(v["bodyChars"], 11);
        assert_eq!(v["truncated"], true);

        let v = message_view(&msg, &HashMap::new(), vec![], 11);
        assert_eq!(v["body"], "héllo wörld");
        assert_eq!(v["truncated"], false);
    }

    #[test]
    fn passes_attachments_through_and_omits_missing_fields() {
        let att = json!({"filename": "a.pdf", "mimeType": "application/pdf", "attachmentId": "x", "size": 3});
        let msg = json!({"id": "m2", "payload": {"mimeType": "image/png", "filename": "a.png"}});
        let v = message_view(&msg, &HashMap::new(), vec![att.clone()], 100);
        assert_eq!(
            v,
            json!({"id": "m2", "body": "", "bodyChars": 0, "truncated": false, "attachments": [att]})
        );
    }

    #[test]
    fn stops_at_max_depth() {
        let mut part = text_part("text/plain", "deep");
        for _ in 0..=MAX_DEPTH {
            part = multipart("multipart/mixed", vec![part]);
        }
        assert_eq!(view(part)["body"], "");
    }
}
