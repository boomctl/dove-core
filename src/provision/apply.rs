//! `apply_provision` — the mutating half of the plan/apply split (CORE-004 pt3;
//! see `CORE-004-design.md`, "Plan / apply split"). Given a `ProvisionPlan` the
//! caller already confirmed (from `plan_provision`), this:
//!
//! 1. **Re-resolves** a fresh plan against the account right now (another
//!    read-only `plan_provision` call — no mutations yet).
//! 2. **Refuses** (acceptance #2: "Apply refuses identity/region/config/
//!    plan-fingerprint drift") if the confirmed target drifted from the fresh
//!    one — the account, region, bucket, or fingerprint (which folds in every
//!    resource's intended Create/Update/Reuse verb) differs.
//! 3. Otherwise runs the same idempotent mutation body `provision_full`/
//!    `provision_simple` always ran (acceptance #3: create-or-reuse, safe to
//!    re-run) — moved here verbatim, not rewritten to drive off `plan.actions`.
//!    The plan is for display/confirmation and the drift check; the actual
//!    mutations stay exactly what they were pre-split.
//!
//! The re-resolve is impure (shells out to `aws` via `plan_provision`); the
//! drift comparison itself (`check_no_drift`) is factored out as a pure
//! function so the refusal logic is unit-testable with two in-memory
//! `ProvisionPlan`s and no live AWS — mirroring the read/decide split
//! `resolve.rs` uses for planning.
//!
//! `provision_full`/`provision_simple` (in `provision::mod`) are now thin
//! wrappers: build a plan, then call `apply_provision`. Their public
//! signatures are unchanged, and the no-drift path's AWS mutations, call
//! order, and resulting `SelfHostedConfig` are byte-identical to before the
//! split (this file is a cut of their prior bodies, not a rewrite).

use super::plan::{ProvisionPlan, Tier};
use super::{plan_provision, ProvisionArgs};
use crate::config::SelfHostedConfig;
use crate::progress::Progress;
use anyhow::{bail, Context, Result};

/// Re-resolve a fresh plan against the account right now, refuse if the
/// confirmed target drifted, then run `plan.tier`'s idempotent mutation body.
///
/// `args`, `profile`, and `existing` must be the same inputs the caller used
/// to build `plan` via `plan_provision` — apply re-resolves by asking the
/// same question of the account again, so a refusal means the *account's
/// state* (or the plan handed back) changed, not that the caller changed
/// which question they're asking.
pub fn apply_provision(
    plan: &ProvisionPlan,
    args: &ProvisionArgs,
    profile: Option<String>,
    existing: Option<SelfHostedConfig>,
    progress: &dyn Progress,
) -> Result<SelfHostedConfig> {
    let fresh = plan_provision(args, plan.tier, profile.as_deref(), existing.as_ref())
        .context("re-resolving the plan before apply")?;
    check_no_drift(plan, &fresh)?;

    match plan.tier {
        Tier::Simple => apply_simple(args, profile, progress),
        Tier::Full => apply_full(args, profile, existing, progress),
    }
}

/// PURE — compares a confirmed plan against a freshly-resolved one and
/// refuses (naming the drifted field) if the confirmed target changed: the
/// account, region, bucket, or fingerprint. No AWS calls, so this refusal
/// logic is unit-testable with two in-memory `ProvisionPlan`s. Checked in
/// this order so the error names the most fundamental drift first (a
/// different account makes the region/bucket/fingerprint comparison beside
/// the point).
fn check_no_drift(confirmed: &ProvisionPlan, fresh: &ProvisionPlan) -> Result<()> {
    if confirmed.account != fresh.account {
        bail!(
            "apply refused: the AWS account drifted since this plan was confirmed \
             (confirmed {}, now {}) — re-plan and confirm against the current target",
            confirmed.account,
            fresh.account
        );
    }
    if confirmed.region != fresh.region {
        bail!(
            "apply refused: the region drifted since this plan was confirmed \
             (confirmed {}, now {}) — re-plan and confirm against the current target",
            confirmed.region,
            fresh.region
        );
    }
    if confirmed.bucket != fresh.bucket {
        bail!(
            "apply refused: the target bucket drifted since this plan was confirmed \
             (confirmed {}, now {}) — re-plan and confirm against the current target",
            confirmed.bucket,
            fresh.bucket
        );
    }
    if confirmed.fingerprint != fresh.fingerprint {
        bail!(
            "apply refused: the plan's fingerprint drifted since it was confirmed — \
             the account's current state (or the intended change set) changed between \
             plan and apply; re-plan and confirm again"
        );
    }
    Ok(())
}

/// The simple tier's mutation body — moved verbatim from `provision_simple`.
fn apply_simple(
    args: &ProvisionArgs,
    profile: Option<String>,
    progress: &dyn Progress,
) -> Result<SelfHostedConfig> {
    let (_account, bucket) = super::base_provision(args, profile.as_deref(), progress)?;
    Ok(SelfHostedConfig {
        bucket,
        region: args.region.clone(),
        profile,
        endpoint: None,
        table: None,
        gate_url: None,
        distribution_id: None,
    })
}

/// The full tier's mutation body — moved verbatim from `provision_full`.
fn apply_full(
    args: &ProvisionArgs,
    profile: Option<String>,
    existing: Option<SelfHostedConfig>,
    progress: &dyn Progress,
) -> Result<SelfHostedConfig> {
    let (account, bucket) = super::base_provision(args, profile.as_deref(), progress)?;

    let prior_gate_url = existing.as_ref().and_then(|c| c.gate_url.clone());
    let existing_dist = existing.and_then(|c| c.distribution_id);

    let infra = super::build_full_infra(
        profile.as_deref(),
        &account,
        &bucket,
        &args.region,
        existing_dist.as_deref(),
        progress,
    )?;

    // Upgrade the scoped signing user so `dove share` can register a share's
    // policy row in DynamoDB with its own key — no operator credentials at share
    // time. Provisioning is the only step that still needs the operator profile.
    progress.step("scoped key · gate write");
    let scoped = super::share_policy_full(&bucket, &args.region, &account, &infra.table);
    super::aws_ok(
        profile.as_deref(),
        &[
            "iam",
            "put-user-policy",
            "--user-name",
            &bucket,
            "--policy-name",
            "dove-share",
            "--policy-document",
            &scoped,
        ],
        &[],
    )?;
    progress.done("scoped key · gate write");

    // If a custom domain was already added (`dove domain add`), keep it — don't
    // revert to the *.cloudfront.net URL on a re-provision.
    let gate_url = match prior_gate_url {
        Some(existing) if !existing.contains(".cloudfront.net") => existing,
        _ => infra.gate_url,
    };

    Ok(SelfHostedConfig {
        bucket,
        region: args.region.clone(),
        profile,
        endpoint: None,
        table: Some(infra.table),
        gate_url: Some(gate_url),
        distribution_id: infra.distribution_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provision::plan::{ResourceAction, Verb};

    fn sample_action() -> ResourceAction {
        ResourceAction {
            service: "s3".to_string(),
            id: "s3://dove-shares-123456789012".to_string(),
            verb: Verb::Create,
            detail: "create bucket".to_string(),
            irreversible: false,
        }
    }

    fn sample_plan() -> ProvisionPlan {
        let actions = vec![sample_action()];
        let fp = super::super::plan::fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Simple,
            "dove-shares-123456789012",
            &actions,
        );
        ProvisionPlan {
            account: "123456789012".to_string(),
            region: "us-east-1".to_string(),
            tier: Tier::Simple,
            bucket: "dove-shares-123456789012".to_string(),
            actions,
            retained: vec![],
            risks: vec![],
            fingerprint: fp,
        }
    }

    #[test]
    fn identical_plans_pass() {
        let confirmed = sample_plan();
        let fresh = sample_plan();
        assert!(check_no_drift(&confirmed, &fresh).is_ok());
    }

    #[test]
    fn account_drift_is_refused_and_named() {
        let confirmed = sample_plan();
        let mut fresh = sample_plan();
        fresh.account = "999999999999".to_string();
        let err = check_no_drift(&confirmed, &fresh).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("account"));
        assert!(msg.contains("123456789012"));
        assert!(msg.contains("999999999999"));
    }

    #[test]
    fn region_drift_is_refused_and_named() {
        let confirmed = sample_plan();
        let mut fresh = sample_plan();
        fresh.region = "us-west-2".to_string();
        let err = check_no_drift(&confirmed, &fresh).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("region"));
        assert!(msg.contains("us-east-1"));
        assert!(msg.contains("us-west-2"));
    }

    #[test]
    fn bucket_drift_is_refused_and_named() {
        let confirmed = sample_plan();
        let mut fresh = sample_plan();
        fresh.bucket = "dove-shares-other".to_string();
        let err = check_no_drift(&confirmed, &fresh).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("bucket"));
        assert!(msg.contains("dove-shares-other"));
    }

    #[test]
    fn fingerprint_drift_alone_is_refused() {
        // Same account/region/bucket, but the action set (hence fingerprint)
        // differs — e.g. a resource flipped from Reuse to Update between plan
        // and apply because something changed the account underneath.
        let confirmed = sample_plan();
        let mut fresh = sample_plan();
        fresh.actions[0].verb = Verb::Update;
        fresh.fingerprint = super::super::plan::fingerprint(
            &fresh.account,
            &fresh.region,
            fresh.tier,
            &fresh.bucket,
            &fresh.actions,
        );
        assert_ne!(confirmed.fingerprint, fresh.fingerprint);
        let err = check_no_drift(&confirmed, &fresh).unwrap_err();
        assert!(err.to_string().contains("fingerprint"));
    }

    #[test]
    fn account_drift_is_reported_before_other_fields() {
        // When multiple fields drift at once, the account mismatch (the most
        // fundamental one) is what the caller sees, not a downstream field.
        let confirmed = sample_plan();
        let mut fresh = sample_plan();
        fresh.account = "999999999999".to_string();
        fresh.region = "us-west-2".to_string();
        fresh.bucket = "dove-shares-other".to_string();
        let err = check_no_drift(&confirmed, &fresh).unwrap_err();
        assert!(err.to_string().contains("account"));
    }
}
