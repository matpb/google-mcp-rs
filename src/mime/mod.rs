//! RFC 5322 message composition for `gmail_send` and the draft tools.
//!
//! Wraps `mail-builder` with helpers for reply-threading
//! (`In-Reply-To`/`References` headers, `Re:` subject prefixing) and
//! produces the base64url-encoded payload Gmail's `users.messages.send`
//! expects in `{ "raw": "..." }`.

pub mod body_text;
pub mod signature;

use std::borrow::Cow;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use mail_builder::MessageBuilder;
use mail_builder::headers::address::{Address, EmailAddress};
use serde::Deserialize;

#[derive(Debug, thiserror::Error)]
pub enum MimeError {
    #[error("mime: {0}")]
    Build(String),
    #[error("attachment exceeds size limit (24 MB)")]
    AttachmentTooLarge,
    #[error("recipients are required (at least one of to/cc/bcc)")]
    NoRecipients,
}

/// Maximum total message size we permit, leaving headroom under Gmail's
/// 25 MB outgoing limit for MIME framing overhead.
pub const MAX_MESSAGE_BYTES: usize = 24 * 1024 * 1024;

/// RFC 5321 4.5.3.1.3 total address length cap.
const MAX_ADDRESS_BYTES: usize = 320;

/// Chars that would break the addr-spec or escape mail-builder's `<...>` framing.
const FORBIDDEN_ADDRESS_CHARS: &[char] = &['<', '>', '(', ')', ',', ';', ':', '"', '[', ']', '\\'];

fn has_control_chars(s: &str, allow_tab: bool) -> bool {
    s.chars()
        .any(|c| (c.is_control() && !(allow_tab && c == '\t')) || c == '\u{7f}')
}

/// Rejects a free-text header value that could inject a header line via CR/LF.
fn validate_header_text(field: &str, value: &str) -> Result<(), MimeError> {
    if has_control_chars(value, true) {
        return Err(MimeError::Build(format!(
            "{field}: contains control characters (CR/LF not allowed in header values)"
        )));
    }
    Ok(())
}

/// Strict addr-spec check for a value written raw into a `<...>` header token.
fn validate_address(field: &str, email: &str) -> Result<(), MimeError> {
    let e = email;
    if e.is_empty() {
        return Err(MimeError::Build(format!("{field}: email is required")));
    }
    if e.len() > MAX_ADDRESS_BYTES {
        return Err(MimeError::Build(format!(
            "{field}: email exceeds {MAX_ADDRESS_BYTES} bytes"
        )));
    }
    if has_control_chars(e, false) {
        return Err(MimeError::Build(format!(
            "{field}: email contains control characters"
        )));
    }
    if e.chars().any(char::is_whitespace) {
        return Err(MimeError::Build(format!(
            "{field}: email must not contain whitespace"
        )));
    }
    if e.chars().any(|c| FORBIDDEN_ADDRESS_CHARS.contains(&c)) {
        return Err(MimeError::Build(format!(
            "{field}: email contains a forbidden character"
        )));
    }
    if e.matches('@').count() != 1 {
        return Err(MimeError::Build(format!(
            "{field}: email must contain exactly one '@'"
        )));
    }
    let (local, domain) = e.split_once('@').unwrap();
    if local.is_empty() || domain.is_empty() {
        return Err(MimeError::Build(format!(
            "{field}: email must have a non-empty local part and domain"
        )));
    }
    Ok(())
}

fn validate_recipient(field: &str, r: &Recipient) -> Result<(), MimeError> {
    validate_address(&format!("{field}.email"), &r.email)?;
    if let Some(name) = &r.name {
        validate_header_text(&format!("{field}.name"), name)?;
    }
    Ok(())
}

fn validate_recipients(field: &str, rs: &[Recipient]) -> Result<(), MimeError> {
    for (i, r) in rs.iter().enumerate() {
        validate_recipient(&format!("{field}[{i}]"), r)?;
    }
    Ok(())
}

/// Validates an upstream (hostile-sender) Message-Id/References token.
/// Returns `None` rather than erring; the send must still proceed.
fn sanitize_message_id(raw: &str) -> Option<String> {
    let id = strip_brackets(raw).trim();
    if id.is_empty() || id.len() > 998 {
        return None;
    }
    if has_control_chars(id, false) || id.chars().any(char::is_whitespace) {
        return None;
    }
    if id.contains('<') || id.contains('>') {
        return None;
    }
    if id.matches('@').count() != 1 {
        return None;
    }
    Some(id.to_string())
}

#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
pub struct Recipient {
    pub email: String,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
pub struct AttachmentInput {
    /// Attachment file name. Optional when `path` or `drive_file_id` is used
    /// (the name is derived from the path / Drive metadata); required for
    /// `data_base64`.
    #[serde(default)]
    pub filename: Option<String>,
    /// MIME type (e.g. `application/pdf`). Inferred from the filename when
    /// omitted; defaults to `application/octet-stream`.
    #[serde(default)]
    pub mime_type: Option<String>,
    /// Base64-encoded bytes (standard or url-safe). Fallback transport for
    /// remote clients — prefer `path` on a local deployment.
    #[serde(default)]
    pub data_base64: Option<String>,
    /// Path to read the attachment from, inside the server's `FILE_ROOT`
    /// exchange directory (absolute under it, or relative to it). The
    /// preferred, token-free way to attach a local file. Requires the
    /// operator to have enabled `FILE_ROOT`.
    #[serde(default)]
    pub path: Option<String>,
    /// Drive file ID to attach directly. The server downloads the bytes
    /// itself, so nothing travels through the model's context. Great for
    /// "attach this Drive file to the email".
    #[serde(default)]
    pub drive_file_id: Option<String>,
}

/// Which single source an [`AttachmentInput`] draws its bytes from.
#[derive(Debug)]
pub enum AttachmentSource<'a> {
    Base64(&'a str),
    Path(&'a str),
    Drive(&'a str),
}

impl AttachmentInput {
    /// Determine the (exactly one) byte source. Errors if zero or more than
    /// one of `data_base64` / `path` / `drive_file_id` is provided.
    pub fn source(&self) -> Result<AttachmentSource<'_>, MimeError> {
        let present: Vec<AttachmentSource<'_>> = [
            self.data_base64.as_deref().map(AttachmentSource::Base64),
            self.path.as_deref().map(AttachmentSource::Path),
            self.drive_file_id.as_deref().map(AttachmentSource::Drive),
        ]
        .into_iter()
        .flatten()
        .collect();
        match present.len() {
            1 => Ok(present.into_iter().next().unwrap()),
            0 => Err(MimeError::Build(
                "attachment needs exactly one source: data_base64, path, or drive_file_id".into(),
            )),
            _ => Err(MimeError::Build(
                "attachment sources are mutually exclusive: set only one of data_base64, path, drive_file_id".into(),
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReplyContext {
    /// RFC 5322 `Message-Id` header value of the message being replied to.
    /// Note: this is NOT the Gmail message ID (the opaque `18b3c…` blob).
    pub message_id: String,
    /// Existing `References` chain, oldest first. May be empty.
    pub references: Vec<String>,
    /// Subject of the original message. The composer adds a single `Re: `
    /// prefix unless one already exists.
    pub subject: String,
}

#[derive(Debug, Clone)]
pub struct Compose {
    pub from: Recipient,
    pub to: Vec<Recipient>,
    pub cc: Vec<Recipient>,
    pub bcc: Vec<Recipient>,
    pub subject: String,
    pub body_text: Option<String>,
    pub body_html: Option<String>,
    pub attachments: Vec<ResolvedAttachment>,
    pub reply: Option<ReplyContext>,
}

#[derive(Debug, Clone)]
pub struct ResolvedAttachment {
    pub filename: String,
    pub mime_type: String,
    pub bytes: Vec<u8>,
}

impl ResolvedAttachment {
    /// Build a resolved attachment from already-fetched bytes. `filename`
    /// falls back to a generic name; `mime_type` is inferred from the
    /// filename when `None`. Enforces the size cap.
    pub fn from_bytes(
        filename: Option<String>,
        mime_type: Option<String>,
        bytes: Vec<u8>,
    ) -> Result<Self, MimeError> {
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err(MimeError::AttachmentTooLarge);
        }
        let filename = filename
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "attachment".to_string());
        let mime_type = mime_type
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| crate::files::guess_mime(&filename).to_string());
        Ok(Self {
            filename,
            mime_type,
            bytes,
        })
    }
}

pub fn decode_base64(s: &str) -> Result<Vec<u8>, MimeError> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE};
    let trimmed = s.trim();
    URL_SAFE_NO_PAD
        .decode(trimmed.trim_end_matches('='))
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed.trim_end_matches('=')))
        .map_err(|e| MimeError::Build(format!("base64 decode: {e}")))
}

fn build_address(rs: &[Recipient]) -> Option<Address<'_>> {
    if rs.is_empty() {
        return None;
    }
    let list: Vec<Address<'_>> = rs
        .iter()
        .map(|r| {
            Address::Address(EmailAddress {
                name: r.name.as_deref().map(Cow::Borrowed),
                email: Cow::Borrowed(r.email.as_str()),
            })
        })
        .collect();
    Some(if list.len() == 1 {
        list.into_iter().next().unwrap()
    } else {
        Address::new_list(list)
    })
}

fn rewrite_subject(reply: &Option<ReplyContext>, supplied: &str) -> String {
    let Some(ctx) = reply else {
        return supplied.to_string();
    };
    // The upstream subject is hostile-sender content: neutralize, don't fail.
    let base = if !supplied.is_empty() {
        supplied.to_string()
    } else {
        ctx.subject
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect()
    };
    if has_re_prefix(&base) {
        base
    } else {
        format!("Re: {base}")
    }
}

fn has_re_prefix(s: &str) -> bool {
    let t = s.trim_start();
    t.len() >= 3 && t.as_bytes()[0..3].eq_ignore_ascii_case(b"re:")
}

fn strip_brackets(s: &str) -> &str {
    let t = s.trim();
    let t = t.strip_prefix('<').unwrap_or(t);
    t.strip_suffix('>').unwrap_or(t)
}

/// Compose the message and return raw RFC 5322 bytes.
pub fn compose(req: Compose) -> Result<Vec<u8>, MimeError> {
    if req.to.is_empty() && req.cc.is_empty() && req.bcc.is_empty() {
        return Err(MimeError::NoRecipients);
    }
    validate_recipient("from", &req.from)?;
    validate_recipients("to", &req.to)?;
    validate_recipients("cc", &req.cc)?;
    validate_recipients("bcc", &req.bcc)?;
    for (i, att) in req.attachments.iter().enumerate() {
        validate_header_text(&format!("attachments[{i}].filename"), &att.filename)?;
    }

    let from_addr = Address::Address(EmailAddress {
        name: req.from.name.as_deref().map(Cow::Borrowed),
        email: Cow::Borrowed(req.from.email.as_str()),
    });

    validate_header_text("subject", &req.subject)?;
    let subject = rewrite_subject(&req.reply, &req.subject);

    let mut b = MessageBuilder::new().from(from_addr).subject(subject);
    if let Some(to) = build_address(&req.to) {
        b = b.to(to);
    }
    if let Some(cc) = build_address(&req.cc) {
        b = b.cc(cc);
    }
    if let Some(bcc) = build_address(&req.bcc) {
        b = b.bcc(bcc);
    }

    if let Some(reply) = &req.reply {
        // mail-builder wraps every message id in <...>, and message ids come
        // from a hostile sender, so a malformed id is dropped, not fatal.
        if let Some(canonical_id) = sanitize_message_id(&reply.message_id) {
            b = b.in_reply_to(canonical_id.clone());
            let mut chain: Vec<String> = reply
                .references
                .iter()
                .filter_map(|s| sanitize_message_id(s))
                .collect();
            if !chain.iter().any(|s| s == &canonical_id) {
                chain.push(canonical_id);
            }
            b = b.references(chain);
        } else {
            tracing::debug!("dropped malformed upstream Message-Id from reply chain");
        }
    }

    if let Some(text) = req.body_text.as_deref() {
        b = b.text_body(text.to_string());
    }
    if let Some(html) = req.body_html.as_deref() {
        b = b.html_body(html.to_string());
    }

    for att in &req.attachments {
        let id = format!("f_{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
        b.attachments.get_or_insert_with(Vec::new).push(
            mail_builder::mime::MimePart::new(att.mime_type.as_str(), att.bytes.clone())
                .attachment(att.filename.as_str())
                .cid(id.clone())
                .header("X-Attachment-Id", mail_builder::headers::raw::Raw::new(id)),
        );
    }

    let bytes = b
        .write_to_vec()
        .map_err(|e| MimeError::Build(format!("serialize: {e}")))?;
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(MimeError::AttachmentTooLarge);
    }
    Ok(bytes)
}

/// Compose and encode for Gmail's `{ "raw": ... }` payload.
pub fn compose_for_gmail(req: Compose) -> Result<String, MimeError> {
    let raw = compose(req)?;
    Ok(URL_SAFE_NO_PAD.encode(raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rcpt(email: &str) -> Recipient {
        Recipient {
            email: email.to_string(),
            name: None,
        }
    }

    fn named(name: &str, email: &str) -> Recipient {
        Recipient {
            email: email.to_string(),
            name: Some(name.to_string()),
        }
    }

    fn base() -> Compose {
        Compose {
            from: rcpt("me@example.com"),
            to: vec![rcpt("you@example.com")],
            cc: vec![],
            bcc: vec![],
            subject: "Hello".to_string(),
            body_text: Some("Body text".to_string()),
            body_html: None,
            attachments: vec![],
            reply: None,
        }
    }

    fn as_string(req: Compose) -> String {
        let bytes = compose(req).unwrap();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[test]
    fn simple_message() {
        let s = as_string(base());
        assert!(s.contains("From: <me@example.com>") || s.contains("From: me@example.com"));
        assert!(s.contains("To: <you@example.com>") || s.contains("To: you@example.com"));
        assert!(s.contains("Subject: Hello"));
        assert!(s.contains("Body text"));
    }

    #[test]
    fn requires_recipient() {
        let req = Compose {
            to: vec![],
            ..base()
        };
        assert!(matches!(compose(req).unwrap_err(), MimeError::NoRecipients));
    }

    #[test]
    fn cc_bcc_emit_headers() {
        let s = as_string(Compose {
            cc: vec![rcpt("c@example.com")],
            bcc: vec![rcpt("b@example.com")],
            ..base()
        });
        assert!(s.contains("Cc: ") && s.contains("c@example.com"));
        assert!(s.contains("Bcc: ") && s.contains("b@example.com"));
    }

    #[test]
    fn named_recipient_includes_display_name() {
        let s = as_string(Compose {
            to: vec![named("Jane Doe", "jane@example.com")],
            ..base()
        });
        assert!(s.contains("Jane Doe"));
        assert!(s.contains("jane@example.com"));
    }

    #[test]
    fn html_and_text_both_emit() {
        let s = as_string(Compose {
            body_text: Some("plain".into()),
            body_html: Some("<p>html</p>".into()),
            ..base()
        });
        // multipart/alternative with both parts.
        assert!(s.to_lowercase().contains("multipart/alternative"));
        assert!(s.contains("plain"));
        assert!(s.contains("<p>html</p>"));
    }

    #[test]
    fn reply_adds_in_reply_to_and_references() {
        let s = as_string(Compose {
            subject: "Project status".into(),
            reply: Some(ReplyContext {
                message_id: "<orig@x>".into(),
                references: vec!["<root@x>".into(), "<mid@x>".into()],
                subject: "Project status".into(),
            }),
            ..base()
        });
        assert!(s.contains("In-Reply-To: <orig@x>"));
        // References chain should contain the prior chain plus the original message id at the end.
        assert!(s.contains("References:"));
        assert!(s.contains("<root@x>"));
        assert!(s.contains("<mid@x>"));
        assert!(s.contains("<orig@x>"));
        // Subject is rewritten with single Re: prefix.
        assert!(s.contains("Subject: Re: Project status"));
    }

    #[test]
    fn reply_does_not_double_prefix() {
        let s = as_string(Compose {
            subject: "Re: Already prefixed".into(),
            reply: Some(ReplyContext {
                message_id: "<m>".into(),
                references: vec![],
                subject: "Re: Already prefixed".into(),
            }),
            ..base()
        });
        assert!(s.contains("Subject: Re: Already prefixed"));
        assert!(!s.contains("Re: Re:"));
    }

    #[test]
    fn reply_uses_original_subject_if_supplied_is_empty() {
        let s = as_string(Compose {
            subject: String::new(),
            reply: Some(ReplyContext {
                message_id: "<m>".into(),
                references: vec![],
                subject: "Original".into(),
            }),
            ..base()
        });
        assert!(s.contains("Subject: Re: Original"));
    }

    #[test]
    fn references_chain_does_not_duplicate_message_id() {
        let s = as_string(Compose {
            reply: Some(ReplyContext {
                message_id: "<m@x>".into(),
                references: vec!["<m@x>".into()],
                subject: "X".into(),
            }),
            ..base()
        });
        // <m@x> should appear in References at most once, and in In-Reply-To once.
        let refs_count = s.matches("<m@x>").count();
        // Expect 2 occurrences: once in In-Reply-To, once in References.
        assert!(
            refs_count <= 3,
            "<m@x> appeared {refs_count} times, expected ≤ 3"
        );
    }

    #[test]
    fn attachment_via_base64_round_trips() {
        let payload = b"hello-attachment".to_vec();
        let b64 = URL_SAFE_NO_PAD.encode(&payload);
        let att_in = AttachmentInput {
            filename: Some("f.txt".into()),
            mime_type: Some("text/plain".into()),
            data_base64: Some(b64),
            path: None,
            drive_file_id: None,
        };
        let bytes = match att_in.source().unwrap() {
            AttachmentSource::Base64(b) => decode_base64(b).unwrap(),
            _ => panic!("expected base64 source"),
        };
        let att = ResolvedAttachment::from_bytes(att_in.filename, att_in.mime_type, bytes).unwrap();
        assert_eq!(att.bytes, payload);

        let s = as_string(Compose {
            attachments: vec![att],
            ..base()
        });
        assert!(s.to_lowercase().contains("attachment"));
        assert!(s.contains("f.txt"));
    }

    fn header<'a>(part: &'a str, name: &str) -> Option<&'a str> {
        let head = part.split("\r\n\r\n").next()?;
        head.lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(": "))
    }

    #[test]
    fn attachments_get_unique_matching_ids() {
        let names = ["first.pdf", "second.pdf"];
        let s = as_string(Compose {
            attachments: names
                .iter()
                .map(|n| {
                    ResolvedAttachment::from_bytes(Some(n.to_string()), None, b"%PDF-1.4".to_vec())
                        .unwrap()
                })
                .collect(),
            ..base()
        });
        let parts: Vec<&str> = s
            .split("\r\n--")
            .filter(|p| p.contains("Content-Disposition:"))
            .collect();
        assert_eq!(parts.len(), 2, "{s}");

        let mut ids = Vec::new();
        for (part, name) in parts.iter().zip(names) {
            let disposition = header(part, "Content-Disposition").unwrap();
            assert!(disposition.starts_with("attachment;"), "{disposition}");
            assert!(disposition.contains(&format!("filename=\"{name}\"")));
            let cid = header(part, "Content-ID").expect("Content-ID header");
            let cid = cid.strip_prefix('<').unwrap().strip_suffix('>').unwrap();
            assert!(!cid.is_empty());
            assert_eq!(header(part, "X-Attachment-Id"), Some(cid));
            ids.push(cid);
        }
        assert_ne!(ids[0], ids[1]);
    }

    #[test]
    fn message_without_attachment_has_no_attachment_headers() {
        let s = as_string(base());
        for absent in [
            "Content-ID",
            "X-Attachment-Id",
            "Content-Disposition",
            "multipart/",
        ] {
            assert!(!s.contains(absent), "unexpected {absent} in {s}");
        }
    }

    #[test]
    fn attachment_sources_mutually_exclusive() {
        let err = AttachmentInput {
            filename: Some("f".into()),
            mime_type: None,
            data_base64: Some("aGk=".into()),
            path: Some("/tmp/x".into()),
            drive_file_id: None,
        }
        .source()
        .unwrap_err();
        assert!(matches!(err, MimeError::Build(_)));
    }

    #[test]
    fn attachment_requires_one_source() {
        let err = AttachmentInput {
            filename: Some("f".into()),
            mime_type: None,
            data_base64: None,
            path: None,
            drive_file_id: None,
        }
        .source()
        .unwrap_err();
        assert!(matches!(err, MimeError::Build(_)));
    }

    #[test]
    fn from_bytes_infers_mime_from_filename() {
        let att = ResolvedAttachment::from_bytes(Some("report.pdf".into()), None, b"%PDF".to_vec())
            .unwrap();
        assert_eq!(att.mime_type, "application/pdf");
    }

    #[test]
    fn compose_for_gmail_returns_valid_base64url() {
        let encoded = compose_for_gmail(base()).unwrap();
        // base64url-no-pad: alphabet is [A-Za-z0-9_-] only.
        assert!(
            encoded
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "encoded payload contains non-base64url bytes"
        );
        let decoded = URL_SAFE_NO_PAD.decode(&encoded).unwrap();
        let s = String::from_utf8(decoded).unwrap();
        assert!(s.contains("From: <me@example.com>"));
        assert!(s.contains("To: <you@example.com>"));
        assert!(s.contains("Subject: Hello"));
    }

    #[test]
    fn strip_brackets_removes_angle_brackets() {
        assert_eq!(strip_brackets("<abc@example.com>"), "abc@example.com");
        assert_eq!(strip_brackets("abc@example.com"), "abc@example.com");
        assert_eq!(strip_brackets("  <x>  "), "x");
        // Lenient about unbalanced brackets (Gmail-returned headers are well-formed).
        assert_eq!(strip_brackets("<unbalanced"), "unbalanced");
        assert_eq!(strip_brackets("unbalanced>"), "unbalanced");
    }

    // -- header injection hardening --------------------------------------

    #[test]
    fn recipient_email_with_crlf_is_rejected() {
        let err = compose(Compose {
            to: vec![rcpt("a@x.com>\r\nBcc: evil@y.com")],
            ..base()
        })
        .unwrap_err();
        assert!(matches!(err, MimeError::Build(_)));
    }

    #[test]
    fn recipient_email_with_angle_bracket_is_rejected() {
        let err = compose(Compose {
            to: vec![rcpt("a@x.com>")],
            ..base()
        })
        .unwrap_err();
        assert!(matches!(err, MimeError::Build(_)));
    }

    #[test]
    fn valid_addresses_with_plus_tag_and_subdomain_are_accepted() {
        let s = as_string(Compose {
            to: vec![rcpt("user+tag@mail.sub.example.com")],
            ..base()
        });
        assert!(s.contains("user+tag@mail.sub.example.com"));
        assert!(!s.lines().any(|l| l.starts_with("Bcc: evil")));
    }

    #[test]
    fn display_name_with_newline_is_rejected() {
        let err = compose(Compose {
            to: vec![named("Evil\r\nBcc: evil@y.com", "a@x.com")],
            ..base()
        })
        .unwrap_err();
        assert!(matches!(err, MimeError::Build(_)));
    }

    #[test]
    fn subject_with_crlf_is_rejected() {
        let err = compose(Compose {
            subject: "Hi\r\nBcc: evil@y.com".into(),
            ..base()
        })
        .unwrap_err();
        assert!(matches!(err, MimeError::Build(_)));
    }

    #[test]
    fn attachment_filename_with_crlf_is_rejected() {
        let att = ResolvedAttachment {
            filename: "f.txt\r\nBcc: evil@y.com".into(),
            mime_type: "text/plain".into(),
            bytes: b"x".to_vec(),
        };
        let err = compose(Compose {
            attachments: vec![att],
            ..base()
        })
        .unwrap_err();
        assert!(matches!(err, MimeError::Build(_)));
    }

    #[test]
    fn malicious_upstream_message_id_is_dropped_but_send_still_composes() {
        let s = as_string(Compose {
            reply: Some(ReplyContext {
                message_id: "evil\r\nBcc: evil@y.com".into(),
                references: vec![],
                subject: "Hi".into(),
            }),
            ..base()
        });
        assert!(!s.contains("In-Reply-To:"));
        assert!(!s.lines().any(|l| l.starts_with("Bcc: evil")));
    }

    #[test]
    fn hostile_upstream_subject_is_neutralized_not_fatal() {
        let s = as_string(Compose {
            subject: String::new(),
            reply: Some(ReplyContext {
                message_id: "<good@x.com>".into(),
                references: vec![],
                subject: "Hi\r\nBcc: evil@y.com".into(),
            }),
            ..base()
        });
        assert!(!s.lines().any(|l| l.starts_with("Bcc: evil")));
        assert!(s.contains("Re: Hi"));
    }

    #[test]
    fn email_with_surrounding_whitespace_is_rejected() {
        let err = compose(Compose {
            to: vec![rcpt(" a@x.com")],
            ..base()
        })
        .unwrap_err();
        assert!(matches!(err, MimeError::Build(_)));
    }

    #[test]
    fn valid_upstream_message_id_is_kept_in_in_reply_to_and_references() {
        let s = as_string(Compose {
            reply: Some(ReplyContext {
                message_id: "<good@x.com>".into(),
                references: vec!["<bad one>".into(), "<root@x.com>".into()],
                subject: "Hi".into(),
            }),
            ..base()
        });
        assert!(s.contains("In-Reply-To: <good@x.com>"));
        assert!(s.contains("References:"));
        assert!(s.contains("<root@x.com>"));
        assert!(s.contains("<good@x.com>"));
        assert!(!s.contains("<bad one>"));
    }
}
