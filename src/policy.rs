//! Pure request-shape policy: the budget and PIN-format rules shared by the
//! share and request entry points. Both are checked as the very first thing
//! `SelfHosted::share`/`share_full` and `SelfHosted::create_request` do —
//! before any DynamoDB or S3 call — so a bad caller input never costs a
//! network round trip. No I/O, no AWS: pure functions over already-resolved
//! values, unit-testable on their own (see [`crate::backend::self_hosted`]
//! for how they're wired in).

use crate::error::{Error, Result};

/// The only upload budget `dove request` supports today. The object/state
/// model (one `req/<id>` key, one `/done` confirmation) completes after a
/// single file; a multi-file design is explicitly deferred (see
/// `docs/BUILD_LIST.md`, CORE-001/CORE-008 and `docs/REQUEST.md`).
pub const REQUEST_UPLOADS: u32 = 1;

/// Reject any request upload budget other than [`REQUEST_UPLOADS`].
pub fn validate_uploads(uploads: u32) -> Result<()> {
    if uploads != REQUEST_UPLOADS {
        return Err(Error::Config(format!(
            "dove request only supports a budget of {REQUEST_UPLOADS} upload today (got \
             {uploads}) — a multi-file design is deferred"
        )));
    }
    Ok(())
}

/// Accept a PIN only if it's 4-6 ASCII digits — the exact shape the browser
/// pages (`share.html`/`request.html`) enforce with `pattern="[0-9]{4,6}"`,
/// so a PIN a Rust caller mints and a PIN typed into the browser always agree
/// on what's valid. `None` (no PIN) is always accepted; only a `Some` with
/// the wrong shape is rejected. The PIN's value is never echoed back in the
/// error — only its shape is discussed.
pub fn validate_pin(pin: Option<&str>) -> Result<()> {
    match pin {
        None => Ok(()),
        Some(p) if is_valid_pin_shape(p) => Ok(()),
        Some(_) => Err(Error::Config(
            "PIN must be 4-6 digits (0-9) — that's the only shape dove's browser pages accept"
                .into(),
        )),
    }
}

fn is_valid_pin_shape(p: &str) -> bool {
    (4..=6).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_uploads_accepts_one() {
        assert!(validate_uploads(1).is_ok());
    }

    #[test]
    fn validate_uploads_rejects_anything_else() {
        for bad in [0u32, 2, 3, 100] {
            let err = validate_uploads(bad).unwrap_err();
            assert!(matches!(err, Error::Config(_)), "{bad}: {err:?}");
        }
    }

    #[test]
    fn validate_pin_accepts_none() {
        assert!(validate_pin(None).is_ok());
    }

    #[test]
    fn validate_pin_accepts_four_to_six_digits() {
        assert!(validate_pin(Some("1234")).is_ok());
        assert!(validate_pin(Some("12345")).is_ok());
        assert!(validate_pin(Some("123456")).is_ok());
    }

    #[test]
    fn validate_pin_rejects_too_short() {
        let err = validate_pin(Some("123")).unwrap_err();
        assert!(matches!(err, Error::Config(_)));
    }

    #[test]
    fn validate_pin_rejects_too_long() {
        let err = validate_pin(Some("1234567")).unwrap_err();
        assert!(matches!(err, Error::Config(_)));
    }

    #[test]
    fn validate_pin_rejects_non_digits() {
        let err = validate_pin(Some("12a4")).unwrap_err();
        assert!(matches!(err, Error::Config(_)));
    }

    #[test]
    fn validate_pin_rejects_empty_string() {
        // An empty string is `Some("")`, not `None` — a caller that means "no
        // PIN" must pass `None`, not an empty string.
        let err = validate_pin(Some("")).unwrap_err();
        assert!(matches!(err, Error::Config(_)));
    }

    #[test]
    fn validate_pin_error_never_echoes_the_pin_value() {
        let err = validate_pin(Some("hunter2")).unwrap_err();
        assert!(!err.to_string().contains("hunter2"));
    }
}
