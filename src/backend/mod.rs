//! Backend implementations of the [`crate::transfer::Transfer`] seam.

pub mod self_hosted;
pub use self_hosted::{GateState, SelfHosted};
