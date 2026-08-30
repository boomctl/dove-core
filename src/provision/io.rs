//! The shared read-only AWS call funnel for the plan/apply split's two
//! read-only resolvers, `resolve::plan_provision` and `destroy::plan_destroy`
//! (CORE-004 pt6 — see `CORE-004-design.md`, "Plan / apply split"). The
//! CORE-004.4 review found `destroy.rs` had grown its own ~250-line copy of
//! `resolve.rs`'s read layer, right down to a second `READ_ONLY_CALLS`
//! allowlist that had to be kept in sync by hand — a discipline-drift hazard
//! this module removes by construction: there is now exactly one allowlist,
//! one enforcement point, and one copy of every helper both resolvers share.
//!
//! - [`READ_ONLY_CALLS`] — the union of every `(service, verb)` pair either
//!   resolver issues. Every entry is a `get-`/`describe-`/`list-`/`head-`/
//!   `scan` verb (asserted by this module's own test); see that test's
//!   comment for the resulting enforcement change now that it's one shared,
//!   unioned table instead of two independently-scoped ones.
//! - [`read_call`] — the enforcement point: refuses (`Err`, in every build —
//!   not just debug) a call whose `(service, verb)` isn't in
//!   [`READ_ONLY_CALLS`] before shelling out.
//! - [`aws`] — the raw `aws` CLI shell-out, with no allowlist check at all.
//!   Both resolvers' `read_call` route through it; `destroy.rs`'s *mutating*
//!   `apply_destroy` layer also calls it directly (legitimately — those calls
//!   are deletes, never read-only), which is why `aws` itself carries no
//!   enforcement.
//! - [`read_json_or_absent`] — the common "absent vs error vs present" shape
//!   most `read_*` helpers below are built from.
//! - the `read_*` helpers themselves — one per resource that both
//!   `plan_provision` and `plan_destroy` need to look up. Helpers used by
//!   only one of the two callers (e.g. `resolve.rs`'s CORS/lifecycle/policy
//!   reads, or `destroy.rs`'s outstanding-items scan) stay local to that
//!   file, calling [`read_call`]/[`read_json_or_absent`] from here rather
//!   than duplicating them.

use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::process::Command;

/// The union of every `(service, verb)` pair `plan_provision` and
/// `plan_destroy` (transitively) issue via [`read_call`]. `read_call` refuses,
/// in every build profile, any call it's given that doesn't match one of
/// these pairs, and this module's `read_only_calls_are_all_read_verbs` test
/// asserts every verb in this table is itself get-/describe-/list-/head-/scan
/// — together, a call added here that isn't actually read-only fails both the
/// check at the call site and this table's own test.
pub(crate) const READ_ONLY_CALLS: &[(&str, &str)] = &[
    ("s3api", "head-bucket"),
    ("s3api", "get-public-access-block"),
    ("s3api", "get-bucket-lifecycle-configuration"),
    ("s3api", "get-bucket-cors"),
    ("s3api", "list-objects-v2"),
    ("iam", "get-user"),
    ("iam", "get-user-policy"),
    ("iam", "get-role"),
    ("iam", "get-role-policy"),
    ("dynamodb", "describe-table"),
    ("dynamodb", "describe-time-to-live"),
    ("dynamodb", "scan"),
    ("ssm", "get-parameter"),
    ("lambda", "get-function"),
    ("apigatewayv2", "get-apis"),
    ("apigatewayv2", "get-stage"),
    ("cloudfront", "describe-function"),
    ("cloudfront", "get-distribution-config"),
    ("sns", "get-topic-attributes"),
    ("cloudwatch", "describe-alarms"),
];

/// Run an AWS CLI call, but only after checking it's on the read-only
/// allowlist above. `sts get-caller-identity` (via `super::caller_identity`)
/// is the one exception — it's an existing, already-audited read-only helper
/// reused as-is rather than re-routed through this gate.
///
/// This is a release guarantee, not a debug-only check: acceptance criterion
/// #1 ("planning issues only read verbs") must hold in a release build, where
/// `debug_assert!` compiles out to nothing. Mirrors `resolve.rs`'s
/// `assert_unique_action_ids`, which uses a runtime `bail!` for the same
/// reason on a lesser invariant.
pub(crate) fn read_call(profile: Option<&str>, args: &[&str]) -> Result<std::process::Output> {
    let service = args.first().copied().unwrap_or("");
    let verb = args.get(1).copied().unwrap_or("");
    if !READ_ONLY_CALLS
        .iter()
        .any(|(s, v)| *s == service && *v == verb)
    {
        bail!(
            "only read verbs may reach read_call: {service} {verb} — only the \
             get-/describe-/list-/head-/scan verbs enumerated in READ_ONLY_CALLS may be issued \
             from a read-only resolver"
        );
    }
    aws(profile, args)
}

/// Run a read-only call expected to return JSON. `Ok(None)` when the resource
/// doesn't exist (stderr matches one of `absent_markers`); `Err` on any other
/// failure (permissions, network, …) so planning fails closed rather than
/// silently reporting "Create"/"nothing to delete" for a resource it merely
/// couldn't read.
pub(crate) fn read_json_or_absent(
    profile: Option<&str>,
    args: &[&str],
    absent_markers: &[&str],
) -> Result<Option<Value>> {
    let out = read_call(profile, args)?;
    if out.status.success() {
        let v: Value = serde_json::from_slice(&out.stdout)
            .with_context(|| format!("parsing aws {} output", args.join(" ")))?;
        return Ok(Some(v));
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if absent_markers.iter().any(|m| stderr.contains(m)) {
        return Ok(None);
    }
    bail!("aws {} failed: {}", args.join(" "), stderr.trim())
}

pub(crate) fn read_head_bucket(profile: Option<&str>, bucket: &str) -> Result<bool> {
    let out = read_call(
        profile,
        &[
            "s3api",
            "head-bucket",
            "--bucket",
            bucket,
            "--output",
            "json",
        ],
    )?;
    if out.status.success() {
        return Ok(true);
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.contains("404") || stderr.contains("Not Found") || stderr.contains("NoSuchBucket") {
        return Ok(false);
    }
    // Anything else (403 on a bucket owned by someone else, network failure,
    // …) is a real error — planning must not guess "Create"/"nothing to
    // delete" here.
    bail!("aws s3api head-bucket failed: {}", stderr.trim())
}

/// Whether the bucket already holds any objects. `fail_closed` reconciles a
/// real behavioral divergence between the two former copies of this helper:
/// - `resolve::plan_provision` calls this with `fail_closed = false` — there,
///   the answer is purely informational (it only populates `retained`), so a
///   listing failure is tolerated as "no objects" rather than failing the
///   whole plan (see `resolve.rs`'s module doc, "known simplifications").
/// - `destroy::plan_destroy`/`apply_destroy` call this with
///   `fail_closed = true` — there, the answer gates whether a delete is safe
///   (`derive_bucket_disposition`), so a listing failure must surface as a
///   hard planning error instead: silently treating an unreadable bucket as
///   "empty" could let a possibly-non-empty bucket slip past the retention
///   check and get deleted.
pub(crate) fn read_bucket_has_objects(
    profile: Option<&str>,
    bucket: &str,
    fail_closed: bool,
) -> Result<bool> {
    let out = read_call(
        profile,
        &[
            "s3api",
            "list-objects-v2",
            "--bucket",
            bucket,
            "--max-items",
            "1",
            "--output",
            "json",
        ],
    )?;
    if !out.status.success() {
        if fail_closed {
            bail!(
                "aws s3api list-objects-v2 failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        return Ok(false);
    }
    let v: Value = if fail_closed {
        serde_json::from_slice(&out.stdout).context("parsing list-objects-v2 output")?
    } else {
        serde_json::from_slice(&out.stdout).unwrap_or(Value::Null)
    };
    Ok(v.get("Contents")
        .and_then(|c| c.as_array())
        .map(|a| !a.is_empty())
        .unwrap_or(false))
}

pub(crate) fn read_iam_user(profile: Option<&str>, user: &str) -> Result<bool> {
    let v = read_json_or_absent(
        profile,
        &["iam", "get-user", "--user-name", user, "--output", "json"],
        &["NoSuchEntity"],
    )?;
    Ok(v.is_some())
}

pub(crate) fn read_iam_role(profile: Option<&str>, role: &str) -> Result<Option<Value>> {
    read_json_or_absent(
        profile,
        &["iam", "get-role", "--role-name", role, "--output", "json"],
        &["NoSuchEntity"],
    )
}

pub(crate) fn read_dynamo_table(profile: Option<&str>, table: &str) -> Result<Option<Value>> {
    read_json_or_absent(
        profile,
        &[
            "dynamodb",
            "describe-table",
            "--table-name",
            table,
            "--output",
            "json",
        ],
        &["ResourceNotFoundException"],
    )
}

pub(crate) fn read_ssm_parameter(profile: Option<&str>, name: &str) -> Result<bool> {
    // Deliberately no `--with-decryption` — existence is all either resolver
    // needs, and skipping it means planning never requires `kms:Decrypt`.
    let v = read_json_or_absent(
        profile,
        &["ssm", "get-parameter", "--name", name, "--output", "json"],
        &["ParameterNotFound"],
    )?;
    Ok(v.is_some())
}

pub(crate) fn read_lambda_function(profile: Option<&str>, name: &str) -> Result<Option<Value>> {
    read_json_or_absent(
        profile,
        &[
            "lambda",
            "get-function",
            "--function-name",
            name,
            "--output",
            "json",
        ],
        &["ResourceNotFoundException"],
    )
}

pub(crate) fn read_apigw_api_id(profile: Option<&str>, name: &str) -> Result<Option<String>> {
    let out = read_call(profile, &["apigatewayv2", "get-apis", "--output", "json"])?;
    if !out.status.success() {
        bail!(
            "aws apigatewayv2 get-apis failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(super::apigw::api_id_by_name(&out.stdout, name))
}

pub(crate) fn read_cloudfront_distribution_config(
    profile: Option<&str>,
    id: &str,
) -> Result<Option<Value>> {
    let v = read_json_or_absent(
        profile,
        &[
            "cloudfront",
            "get-distribution-config",
            "--id",
            id,
            "--output",
            "json",
        ],
        &["NoSuchDistribution"],
    )?;
    Ok(v.and_then(|j| j.get("DistributionConfig").cloned()))
}

pub(crate) fn read_sns_topic(profile: Option<&str>, arn: &str) -> Result<bool> {
    let v = read_json_or_absent(
        profile,
        &[
            "sns",
            "get-topic-attributes",
            "--topic-arn",
            arn,
            "--output",
            "json",
        ],
        &["NotFound"],
    )?;
    Ok(v.is_some())
}

pub(crate) fn read_cloudwatch_alarm(profile: Option<&str>, name: &str) -> Result<Option<Value>> {
    let out = read_call(
        profile,
        &[
            "cloudwatch",
            "describe-alarms",
            "--alarm-names",
            name,
            "--output",
            "json",
        ],
    )?;
    if !out.status.success() {
        bail!(
            "aws cloudwatch describe-alarms failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let v: Value = serde_json::from_slice(&out.stdout).context("parsing describe-alarms output")?;
    Ok(v.get("MetricAlarms")
        .and_then(|a| a.as_array())
        .and_then(|arr| arr.first().cloned()))
}

/// The raw `aws` CLI shell-out — no allowlist check. Both resolvers'
/// [`read_call`] route through this; `destroy.rs`'s mutating `apply_destroy`
/// layer also calls it directly for its (legitimately non-read-only)
/// deletes.
pub(crate) fn aws(profile: Option<&str>, args: &[&str]) -> Result<std::process::Output> {
    let mut cmd = Command::new("aws");
    if let Some(p) = profile {
        cmd.args(["--profile", p]);
    }
    cmd.args(args)
        .output()
        .with_context(|| format!("running aws {}", args.join(" ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── the read-only allowlist itself ────────────────────────────────────

    #[test]
    fn read_only_calls_are_all_read_verbs() {
        // CORE-004 pt6 consolidated `resolve.rs`'s and `destroy.rs`'s
        // formerly-separate `READ_ONLY_CALLS` tables into this one union.
        // Note the resulting enforcement change: because `read_call` (shared
        // by both `plan_provision` and `plan_destroy`) now checks against a
        // single unioned table, either resolver may issue any entry in it —
        // e.g. `plan_destroy` could in principle now call
        // `s3api get-bucket-cors`, which only `plan_provision` has ever
        // actually needed. That widening is acceptable: the security
        // property this allowlist exists to enforce is "only read verbs are
        // ever issued from a read-only resolver, never a mutation" — not
        // "caller X may only issue exactly the verbs X happens to need today"
        // — and this test proves every entry, from either caller, is one of
        // get-/describe-/list-/head-/scan, so the property holds regardless
        // of which caller ends up issuing which entry.
        for (service, verb) in READ_ONLY_CALLS {
            assert!(
                verb.starts_with("get-")
                    || verb.starts_with("describe-")
                    || verb.starts_with("list-")
                    || verb.starts_with("head-")
                    || *verb == "scan",
                "{service} {verb} is not a read-only verb"
            );
        }
    }

    // ── read_call's guard is a release guarantee, not a debug-only check ────

    #[test]
    fn read_call_refuses_a_non_listed_verb_with_an_error_not_a_panic() {
        // A mutating verb reaching `read_call` must be refused via `Err` in
        // every build profile — `debug_assert!` would compile out in release,
        // silently letting it through to `aws(..)`. This never reaches the
        // real `aws` CLI: the check happens before the shell-out.
        let err = read_call(None, &["s3api", "delete-bucket", "--bucket", "x"])
            .expect_err("a delete verb is not on READ_ONLY_CALLS and must be refused");
        let msg = err.to_string();
        assert!(msg.contains("s3api"));
        assert!(msg.contains("delete-bucket"));
    }
}
