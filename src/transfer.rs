//! The transfer seam: the operations every backend (self-hosted S3 today, a
//! future hosted cloud backend later) must implement. The CLI and the Dove
//! desktop app drive shares through this trait instead of talking to S3
//! directly, so a new backend plugs in without either caller changing.

use crate::error::Result;
use crate::progress::Progress;
use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

/// A named source of bytes to share: a required recipient-facing display
/// name, plus either a local path (today's only producer) or a caller-driven
/// stream. No I/O happens in this type — it's a description of where the
/// bytes will come from, resolved by the backend that consumes it.
pub struct NamedInput {
    pub filename: String,
    pub body: InputBody,
}

/// Where a [`NamedInput`]'s bytes come from.
pub enum InputBody {
    /// A local file on disk — today's only input kind, preserved byte-for-byte.
    Path(PathBuf),
    /// A caller-supplied stream. `len` is the byte count if known up front
    /// (`None` means unknown until EOF — e.g. piped stdin). `+ Send` lets a
    /// background-thread producer (the desktop app is the first real one)
    /// hand a reader across a command boundary without a later breaking
    /// change; the pipeline itself stays sync/single-threaded.
    Reader {
        reader: Box<dyn Read + Send>,
        /// Currently informational / reserved: the upload total is always
        /// re-derived from the staged temp file's real on-disk size (so
        /// progress stays honest for an unknown-length stream), and the
        /// encrypt/stage read phase reports a step, not a byte percentage.
        /// Kept in the public API for a future stage-progress consumer and so
        /// a producer that knows its size can record it without a breaking
        /// change.
        len: Option<u64>,
    },
}

impl NamedInput {
    /// Build from a local path. The filename is the path's final component,
    /// requiring valid Unicode — this mirrors the historical `to_str()` check
    /// exactly: a path with no file-name component (e.g. `/`, `..`) OR a
    /// non-UTF-8 name both yield an empty filename, which callers reject the
    /// same way they rejected the old `None` ("has no usable filename"). We do
    /// NOT lossily convert: a mangled recipient-facing name is worse than a
    /// clean rejection, and it would silently change behavior for names the
    /// old path input refused.
    pub fn from_path(p: impl Into<PathBuf>) -> Self {
        let path = p.into();
        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(|s| s.to_string())
            .unwrap_or_default();
        Self {
            filename,
            body: InputBody::Path(path),
        }
    }

    /// Build from a stream: a required display name, a reader, and its
    /// length if known up front (`None` = unknown until EOF).
    pub fn stream(filename: String, reader: Box<dyn Read + Send>, len: Option<u64>) -> Self {
        Self {
            filename,
            body: InputBody::Reader { reader, len },
        }
    }
}

/// What to share: a named input plus the policy for the resulting link.
pub struct ShareRequest {
    pub input: NamedInput,
    pub expires: Duration,
    pub encrypt: bool,
    pub downloads: Option<u32>,
    pub pin: Option<String>,
    pub from: Option<String>,
    pub message: Option<String>,
}

/// The result of a successful share: the link to hand out, plus what got recorded.
pub struct Share {
    pub id: String,
    pub link: String,
    pub size: u64,
    pub expires_at: u64,
}

/// What to fetch: a share link (and, if the gate demands one, a pin).
pub struct GetRequest {
    pub url: String,
    pub out: Option<PathBuf>,
    pub pin: Option<String>,
}

/// The result of a successful fetch: where the file landed, and the trust
/// metadata the sender attached (if any) — their name and a short message,
/// decrypted from the gate's `/meta` blob with the fragment secret.
pub struct Fetched {
    pub path: PathBuf,
    pub from: Option<String>,
    pub message: Option<String>,
}

/// One entry in `dove ls` — enough to identify and describe a live share
/// without re-fetching its contents.
pub struct ShareInfo {
    pub id: String,
    pub filename: Option<String>,
    pub expires_at: u64,
}

/// Backend health/config summary for `dove status` — an ordered list of
/// label/value pairs so callers can render it without knowing the backend kind.
pub struct BackendStatus {
    pub summary: Vec<(String, String)>,
}

/// The seam every backend implements: share a file, fetch one, list and
/// revoke what this machine has shared, and report backend status. No
/// terminal I/O here — progress is reported through `&dyn Progress`, and
/// results are returned for the caller to render.
pub trait Transfer {
    fn share(&self, req: ShareRequest, progress: &dyn Progress) -> Result<Share>;
    fn get(&self, req: GetRequest, progress: &dyn Progress) -> Result<Fetched>;
    fn list(&self) -> Result<Vec<ShareInfo>>;
    fn revoke(&self, id: &str) -> Result<()>;
    fn status(&self) -> Result<BackendStatus>;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CORE-005 pt1: `from_path`'s filename must match what
    /// `SelfHosted::share` derived from `req.path.file_name()` before this
    /// abstraction existed — that parity, plus the pre-existing path-based
    /// share tests passing unchanged through the new shim, is the proof this
    /// task doesn't regress path inputs.
    #[test]
    fn from_path_filename_is_the_final_path_component() {
        let input = NamedInput::from_path("/a/b/c.txt");
        assert_eq!(input.filename, "c.txt");
        match input.body {
            InputBody::Path(p) => assert_eq!(p, PathBuf::from("/a/b/c.txt")),
            InputBody::Reader { .. } => panic!("expected a Path body"),
        }
    }

    /// `Path::file_name()` returns `None` for a path with no final component
    /// (e.g. one ending in `..`) — historically the exact condition
    /// `SelfHosted::share` rejected with "has no usable filename". `from_path`
    /// has no `Result` to fail with, so it mirrors that miss as an empty
    /// filename instead; the caller still rejects it, one layer up.
    #[test]
    fn from_path_with_no_file_name_component_yields_an_empty_filename() {
        let input = NamedInput::from_path("..");
        assert_eq!(input.filename, "");
        assert!(matches!(input.body, InputBody::Path(_)));
    }

    /// A non-UTF-8 file name must yield an empty filename (→ rejected one layer
    /// up), matching the historical `file_name().and_then(to_str())` check that
    /// returned `None` for such names. We deliberately do NOT lossily accept a
    /// mangled name: that would silently share files the old path input refused.
    #[cfg(unix)]
    #[test]
    fn from_path_with_non_utf8_file_name_yields_an_empty_filename() {
        use std::os::unix::ffi::OsStrExt;
        let os = std::ffi::OsStr::from_bytes(b"bad\xffname.txt");
        let input = NamedInput::from_path(PathBuf::from(os));
        assert_eq!(
            input.filename, "",
            "non-UTF-8 names must not be lossily accepted"
        );
        assert!(matches!(input.body, InputBody::Path(_)));
    }

    #[test]
    fn stream_carries_the_given_filename_and_known_length() {
        let reader: Box<dyn Read + Send> = Box::new(std::io::empty());
        let input = NamedInput::stream("report.pdf".to_string(), reader, Some(42));
        assert_eq!(input.filename, "report.pdf");
        match input.body {
            InputBody::Reader { len, .. } => assert_eq!(len, Some(42)),
            InputBody::Path(_) => panic!("expected a Reader body"),
        }
    }

    #[test]
    fn stream_with_unknown_length_carries_none() {
        let reader: Box<dyn Read + Send> = Box::new(std::io::empty());
        let input = NamedInput::stream("stdin".to_string(), reader, None);
        match input.body {
            InputBody::Reader { len, .. } => assert_eq!(len, None),
            InputBody::Path(_) => panic!("expected a Reader body"),
        }
    }
}
