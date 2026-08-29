//! Status types for a `dove request` — the PIN-gated ask for someone else to
//! upload a file to you. `share` run backwards: the link's creator is the
//! eventual receiver. `dove-core` reports these; the CLI and the desktop app
//! render them without needing to know how the gate encodes state on the wire.
//! See [`docs/REQUEST.md`](../docs/REQUEST.md) for the full design.

/// Where a request stands: nobody's uploaded yet, something arrived, or the
/// one attempt the gate allowed came back bad.
#[derive(Debug, Clone)]
pub enum RequestStatus {
    Waiting,
    Received { name: String, size: u64 },
    Failed { reason: String },
}

/// One request, enough to identify, describe, and show the state of — what
/// `dove requests` lists and `dove requests get` looks up.
#[derive(Debug, Clone)]
pub struct RequestInfo {
    pub id: String,
    pub description: String,
    pub status: RequestStatus,
}

/// The result of creating a request: the id (for the local ledger) and the
/// link to hand to whoever you're asking to upload.
#[derive(Debug, Clone)]
pub struct NewRequest {
    pub id: String,
    pub link: String,
}
