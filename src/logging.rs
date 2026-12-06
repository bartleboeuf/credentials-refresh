//! Logging with centralized secret redaction.
//!
//! All logs go through this module. The redaction layer replaces values that
//! look like AWS credentials, bearer tokens, or known secret fields.

use std::fmt;
use std::ops::RangeInclusive;

use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

const REDACTED: &str = "***redacted***";
const SENSITIVE_KEYS: &[&str] = &[
    "access_key",
    "secret_access_key",
    "session_token",
    "access_token",
    "refresh_token",
    "client_secret",
    "authorization",
    "device_code",
    "token",
    "password",
];

/// Initialize JSON logging. Never logs raw field values for sensitive keys.
pub fn init(level: &str) {
    let filter = EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_level(true)
        .event_format(RedactingFormat)
        .try_init();
}

struct RedactingFormat;

impl<S, N> FormatEvent<S, N> for RedactingFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let metadata = event.metadata();
        let mut visitor = RedactingVisitor::default();
        event.record(&mut visitor);

        write!(
            writer,
            "{{\"level\":\"{}\",\"target\":\"{}\",\"message\":\"{}\"",
            metadata.level(),
            metadata.target(),
            escape_json(&visitor.message)
        )?;

        for (key, value) in visitor.fields {
            write!(
                writer,
                ",\"{}\":\"{}\"",
                escape_json(&key),
                escape_json(&value)
            )?;
        }
        writeln!(writer, "}}")
    }
}

#[derive(Default)]
struct RedactingVisitor {
    message: String,
    fields: Vec<(String, String)>,
}

impl Visit for RedactingVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let key = field.name();
        let rendered = format!("{value:?}");
        if key == "message" {
            self.message = redact_value(key, &rendered);
            return;
        }
        self.fields
            .push((key.to_owned(), redact_value(key, &rendered)));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        let key = field.name();
        if key == "message" {
            self.message = redact_value(key, value);
            return;
        }
        self.fields.push((key.to_owned(), redact_value(key, value)));
    }
}

fn redact_value(key: &str, value: &str) -> String {
    let normalized: String = key
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .flat_map(char::to_lowercase)
        .collect();
    if SENSITIVE_KEYS
        .iter()
        .map(|k| k.replace('_', ""))
        .any(|k| normalized.contains(&k))
    {
        return REDACTED.to_owned();
    }
    redact_inline(value)
}

/// Every Unicode general-category Cf code point except ZWNJ U+200C and ZWJ
/// U+200D, which shape emoji and Indic text and must reach the terminal.
const FORMAT_CHARS: &[RangeInclusive<u32>] = &[
    0xAD..=0xAD,
    0x600..=0x605,
    0x61C..=0x61C,
    0x6DD..=0x6DD,
    0x70F..=0x70F,
    0x890..=0x891,
    0x8E2..=0x8E2,
    0x180E..=0x180E,
    0x200B..=0x200B,
    0x200E..=0x200F,
    0x202A..=0x202E,
    0x2060..=0x2064,
    0x2066..=0x206F,
    0xFEFF..=0xFEFF,
    0xFFF9..=0xFFFB,
    0x110BD..=0x110BD,
    0x110CD..=0x110CD,
    0x13430..=0x1343F,
    0x1BCA0..=0x1BCA3,
    0x1D173..=0x1D17A,
    0xE0001..=0xE0001,
    0xE0020..=0xE007F,
];

/// True for format characters that hide or reorder text (bidi overrides,
/// zero-width spaces). ZWJ and ZWNJ are excluded so emoji and Indic text pass.
#[must_use]
fn is_invisible_format(cp: u32) -> bool {
    FORMAT_CHARS.iter().any(|range| range.contains(&cp))
}

fn redact_inline(value: &str) -> String {
    // Defensive redaction for values that embed secrets in free-form text.
    let mut out = redact_span(value, "Bearer ", true);
    for marker in ["ASIA", "AKIA", "x-amz-sso_bearer_token"] {
        out = redact_span(&out, marker, false);
    }
    out
}

/// Replace the first span starting at `marker` with a redaction marker.
///
/// `skip_token` also removes the credential that follows a `Bearer ` scheme.
/// Boundary search operates on char indices, so a match is always a valid
/// UTF-8 boundary and never panics.
fn redact_span(value: &str, marker: &str, skip_token: bool) -> String {
    let Some(start) = value.find(marker) else {
        return value.to_owned();
    };
    let is_boundary = |c: char| c.is_whitespace() || c == '"' || c == ',';
    let end = value
        .get(start..)
        .and_then(|tail| tail.find(is_boundary))
        .map_or(value.len(), |offset| start.saturating_add(offset));

    let mut out = value.to_owned();
    out.replace_range(start..end, REDACTED);
    if !skip_token {
        return out;
    }

    let after = start.saturating_add(REDACTED.len());
    let Some(tail) = out.get(after..) else {
        return out;
    };
    let token_start = tail
        .find(|c: char| !c.is_whitespace())
        .map_or(out.len(), |offset| after.saturating_add(offset));
    if let Some(rest) = out.get(token_start..) {
        let token_end = rest
            .find(is_boundary)
            .map_or(out.len(), |offset| token_start.saturating_add(offset));
        out.replace_range(token_start..token_end, "");
    }
    out
}

/// Escape a string for use inside a JSON string value.
///
/// Control characters and invisible format characters are replaced with
/// escape sequences or U+FFFD so untrusted input cannot forge log lines,
/// inject terminal escapes, or hide text with bidi/zero-width controls.
fn escape_json(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        let cp = c as u32;
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ if cp < 0x20 || cp == 0x7F || (0x80..=0x9F).contains(&cp) => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{cp:04X}");
            }
            _ if c == '\u{2028}' || c == '\u{2029}' || is_invisible_format(cp) => {
                out.push('\u{FFFD}');
            }
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_fields_are_redacted() {
        assert_eq!(redact_value("access_token", "abc"), REDACTED);
        assert_eq!(redact_value("ClientSecret", "abc"), REDACTED);
        assert_eq!(redact_value("authorization", "Bearer xyz"), REDACTED);
    }

    #[test]
    fn benign_fields_are_kept() {
        assert_eq!(redact_value("account_id", "123456789012"), "123456789012");
    }

    #[test]
    fn inline_bearer_is_redacted() {
        let rendered = redact_inline("failed with Bearer abc.def.ghi");
        assert!(!rendered.contains("abc.def.ghi"));
    }

    #[test]
    fn aws_keys_in_free_text_are_redacted() {
        assert_eq!(
            redact_inline("id ASIAEXAMPLEKEY here"),
            "id ***redacted*** here"
        );
        assert!(!redact_inline("x=AKIAEXAMPLEKEY").contains("AKIAEXAMPLEKEY"));
    }

    #[test]
    fn escaped_json_neutralizes_control_and_invisible_characters() {
        let escaped = escape_json("a\nb\tc\u{0007}\u{0085}\u{202E}\u{200B}d");
        assert!(!escaped.contains('\n'));
        assert!(!escaped.contains('\t'));
        assert!(!escaped.contains('\u{7}'));
        assert!(!escaped.contains('\u{85}'));
        assert!(!escaped.contains('\u{202E}'));
        assert!(!escaped.contains('\u{200B}'));
        assert!(escaped.contains("\\u0007") || escaped.contains('\u{FFFD}'));
    }

    #[test]
    fn escaped_json_preserves_emoji_and_indic_joiners() {
        let value = "\u{1F469}\u{200D}\u{1F4BB}";
        assert_eq!(escape_json(value), value);
    }

    proptest::proptest! {
        #[test]
        fn escape_json_never_panics(input in ".{0,256}") {
            let _ = escape_json(&input);
        }

        #[test]
        fn escape_json_removes_raw_control_characters(input in "[\\u{0}-\\u{1F}]{0,64}") {
            let escaped = escape_json(&input);
            for c in escaped.chars() {
                let cp = c as u32;
                assert!(cp >= 0x20, "raw control character survived: {c:?}");
            }
        }

        #[test]
        fn redaction_never_panics(input in ".{0,256}") {
            let _ = redact_value("some_field", &input);
        }
    }
}
