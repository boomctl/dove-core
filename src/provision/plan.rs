//! Typed, read-only descriptions of what provisioning or teardown will do to
//! the operator's AWS account — computed with no AWS calls of its own (CORE-004
//! pt1: types + fingerprint only; `plan_provision`/`apply_provision`/
//! `plan_destroy`/`apply_destroy` are later tasks in the same build-list item).
//!
//! A `ProvisionPlan`/`DestroyPlan` is meant to be shown to the operator and
//! confirmed before anything mutates. The `fingerprint` pins a plan to the
//! target it was resolved against *and* the change set it intends, so an
//! `apply_*` can re-resolve a fresh plan and refuse if either drifted between
//! "you confirmed this" and "we're about to run it" — see `CORE-004-design.md`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Which tier a plan provisions: `Simple` (bucket + scoped IAM user) or `Full`
/// (adds the gate: DynamoDB, Lambda, API Gateway, CloudFront, breaker).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tier {
    Simple,
    Full,
}

impl Tier {
    /// The stable string folded into the fingerprint. Deliberately not derived
    /// from `Debug` — renaming a variant must not silently reshuffle every
    /// fingerprint already handed to an operator.
    fn tag(self) -> &'static str {
        match self {
            Tier::Simple => "simple",
            Tier::Full => "full",
        }
    }
}

/// What a `ResourceAction` does to its target. `Reuse` means the resource
/// already exists and already matches the intended configuration, so nothing
/// changes. `Delete` only ever appears in a `DestroyPlan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verb {
    Create,
    Update,
    Reuse,
    Delete,
}

impl Verb {
    /// The stable string folded into the fingerprint (see `Tier::tag`).
    fn tag(self) -> &'static str {
        match self {
            Verb::Create => "create",
            Verb::Update => "update",
            Verb::Reuse => "reuse",
            Verb::Delete => "delete",
        }
    }
}

/// One mutation (or no-op reuse) a plan performs against a single AWS
/// resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceAction {
    /// "s3", "iam", "dynamodb", "lambda", "apigw", "cloudfront", "sns",
    /// "cloudwatch", "acm".
    pub service: String,
    /// The concrete name/arn/id the operation targets.
    pub id: String,
    pub verb: Verb,
    /// Human-readable line describing what changes.
    pub detail: String,
    /// True for a mutation to a live, shared resource that can't be undone
    /// (e.g. updating the CloudFront distribution already serving traffic).
    pub irreversible: bool,
}

/// A read-only, confirmable description of what `apply_provision` will do.
/// Produced by `plan_provision` with no mutating AWS calls; `apply_provision`
/// re-resolves a fresh plan and refuses (`Error::Config`) if `account`,
/// `region`, `bucket`, or `fingerprint` differ from what was confirmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionPlan {
    /// Resolved via `sts get-caller-identity`.
    pub account: String,
    pub region: String,
    pub tier: Tier,
    pub bucket: String,
    pub actions: Vec<ResourceAction>,
    /// Existing data/secrets `apply` will not touch.
    pub retained: Vec<String>,
    /// e.g. "updates the live CloudFront distribution serving <domain>".
    pub risks: Vec<String>,
    pub fingerprint: String,
}

/// A read-only, confirmable description of what `apply_destroy` will delete.
/// Same drift-refusal contract as `ProvisionPlan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestroyPlan {
    pub account: String,
    pub region: String,
    pub bucket: String,
    /// Each entry here has `verb == Verb::Delete`.
    pub deletes: Vec<ResourceAction>,
    /// e.g. a non-empty bucket, or a gate secret needed by outstanding shares.
    pub retained: Vec<String>,
    pub risks: Vec<String>,
    pub fingerprint: String,
}

/// The fingerprint that pins a plan to the target it was resolved against and
/// the change set it intends:
/// `hex(SHA-256(account ‖ region ‖ tier ‖ bucket ‖ for each action, sorted by
/// id: id ‖ verb))`.
///
/// Sorting by `id` first makes the result independent of the order actions
/// were pushed in — a resolver that walks resources in a different sequence
/// (or a different tier's action count) still fingerprints the same intended
/// change set identically. Not a security boundary (see module docs) — a
/// guard so `apply` on a stale or mismatched plan fails closed instead of
/// mutating a target other than the one that was confirmed.
pub fn fingerprint(
    account: &str,
    region: &str,
    tier: Tier,
    bucket: &str,
    actions: &[ResourceAction],
) -> String {
    let mut sorted: Vec<&ResourceAction> = actions.iter().collect();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));

    let mut h = Sha256::new();
    h.update(account.as_bytes());
    h.update(region.as_bytes());
    h.update(tier.tag().as_bytes());
    h.update(bucket.as_bytes());
    for action in sorted {
        h.update(action.id.as_bytes());
        h.update(action.verb.tag().as_bytes());
    }
    hex_lower(&h.finalize())
}

/// Lowercase hex encoding. Mirrors `crypto::hex_lower` (kept private to that
/// module) rather than adding a hex crate or widening its visibility for this
/// one extra caller.
fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((b & 0xf) as u32, 16).unwrap());
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action(service: &str, id: &str, verb: Verb) -> ResourceAction {
        ResourceAction {
            service: service.to_string(),
            id: id.to_string(),
            verb,
            detail: format!("{service} {id}"),
            irreversible: false,
        }
    }

    fn sample_actions() -> Vec<ResourceAction> {
        vec![
            action("s3", "dove-shares-example", Verb::Create),
            action("iam", "dove-shares-example-user", Verb::Reuse),
            action("dynamodb", "dove-shares-example-table", Verb::Update),
        ]
    }

    #[test]
    fn fingerprint_is_64_lowercase_hex_chars() {
        let fp = fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Simple,
            "dove-shares-example",
            &[],
        );
        assert_eq!(fp.len(), 64);
        assert!(fp
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()));
    }

    #[test]
    fn fingerprint_is_stable_for_the_same_inputs() {
        let actions = sample_actions();
        let a = fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Full,
            "dove-shares-example",
            &actions,
        );
        let b = fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Full,
            "dove-shares-example",
            &actions,
        );
        assert_eq!(a, b);
    }

    #[test]
    fn fingerprint_is_independent_of_action_order() {
        let mut actions = sample_actions();
        let original = fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Full,
            "dove-shares-example",
            &actions,
        );
        actions.reverse();
        let reversed = fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Full,
            "dove-shares-example",
            &actions,
        );
        assert_eq!(original, reversed);

        // Also stable under an arbitrary (non-reversal) shuffle.
        let shuffled = vec![actions[1].clone(), actions[2].clone(), actions[0].clone()];
        let shuffled_fp = fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Full,
            "dove-shares-example",
            &shuffled,
        );
        assert_eq!(original, shuffled_fp);
    }

    #[test]
    fn fingerprint_flips_on_account_drift() {
        let actions = sample_actions();
        let a = fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Full,
            "dove-shares-example",
            &actions,
        );
        let b = fingerprint(
            "999999999999",
            "us-east-1",
            Tier::Full,
            "dove-shares-example",
            &actions,
        );
        assert_ne!(a, b);
    }

    #[test]
    fn fingerprint_flips_on_region_drift() {
        let actions = sample_actions();
        let a = fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Full,
            "dove-shares-example",
            &actions,
        );
        let b = fingerprint(
            "123456789012",
            "us-west-2",
            Tier::Full,
            "dove-shares-example",
            &actions,
        );
        assert_ne!(a, b);
    }

    #[test]
    fn fingerprint_flips_on_tier_drift() {
        let actions = sample_actions();
        let a = fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Simple,
            "dove-shares-example",
            &actions,
        );
        let b = fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Full,
            "dove-shares-example",
            &actions,
        );
        assert_ne!(a, b);
    }

    #[test]
    fn fingerprint_flips_on_bucket_drift() {
        let actions = sample_actions();
        let a = fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Full,
            "dove-shares-example",
            &actions,
        );
        let b = fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Full,
            "dove-shares-other",
            &actions,
        );
        assert_ne!(a, b);
    }

    #[test]
    fn fingerprint_flips_on_action_id_drift() {
        let mut actions = sample_actions();
        let a = fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Full,
            "dove-shares-example",
            &actions,
        );
        actions[0].id = "dove-shares-different".to_string();
        let b = fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Full,
            "dove-shares-example",
            &actions,
        );
        assert_ne!(a, b);
    }

    #[test]
    fn fingerprint_flips_on_action_verb_drift() {
        let mut actions = sample_actions();
        let a = fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Full,
            "dove-shares-example",
            &actions,
        );
        actions[1].verb = Verb::Create; // was Reuse
        let b = fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Full,
            "dove-shares-example",
            &actions,
        );
        assert_ne!(a, b);
    }

    #[test]
    fn fingerprint_flips_when_an_action_is_added_or_removed() {
        let actions = sample_actions();
        let with_all = fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Full,
            "dove-shares-example",
            &actions,
        );
        let with_fewer = fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Full,
            "dove-shares-example",
            &actions[..2],
        );
        assert_ne!(with_all, with_fewer);
    }

    #[test]
    fn hex_lower_matches_known_sha256_vector() {
        // sha256("") — a known vector, to catch any encoding regression
        // independent of the fingerprint's own field layout.
        let h = Sha256::digest(b"");
        assert_eq!(
            hex_lower(&h),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
