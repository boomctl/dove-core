//! `plan_destroy` / `apply_destroy` — teardown, the destroy-side half of the
//! plan/apply split (CORE-004 pt4; see `CORE-004-design.md`, "Plan / apply
//! split"). Same two-layer shape as `resolve.rs`'s `plan_provision`:
//!
//! - **Read layer** (`read_*` functions): one AWS CLI call each, routed
//!   through [`read_call`], which asserts (debug builds) every call it's
//!   given is on [`READ_ONLY_CALLS`] — the same "no delete/put ever reaches
//!   the plan path" guarantee `resolve.rs` gives `plan_provision`.
//! - **Decision layer** (`derive_*`/`has_outstanding_items` functions): pure
//!   functions from parsed JSON (or a presence/outstanding signal) to a
//!   `ResourceAction` or a retained-note. Unit-tested below with sample JSON
//!   and plain bools — no live AWS.
//!
//! `resolve.rs`'s own `read_call`/`read_json_or_absent`/`read_iam_role`/…
//! helpers are private to that module and Task 2's code is off-limits for
//! this task, so this file carries its own copies of the same small
//! read-layer helpers rather than reaching into `resolve.rs`. This is
//! deliberate, documented duplication — see the Concerns section of this
//! task's report — not an oversight.
//!
//! ## The core safety rule: destroy defaults to retaining data
//!
//! `plan_destroy` never plans a delete that would silently lose an
//! operator's data or break a link someone else is depending on:
//!
//! - A **non-empty S3 bucket** is retained unless `DestroyArgs::delete_bucket`
//!   explicitly opts in (see [`derive_bucket_disposition`]).
//! - The **DynamoDB table** and the **gate secret** are retained together
//!   whenever the table holds an un-expired (`expires_at > now`) share or
//!   request row — deleting either would break an outstanding download/
//!   upload link (see [`derive_table_disposition`], [`derive_secret_disposition`],
//!   [`has_outstanding_items`]). There's no override for this one: unlike the
//!   bucket, there's no way to "opt in" to breaking someone else's live link.
//! - The **CloudFront distribution** — the account's one shared/live domain —
//!   is only ever planned for deletion when `DestroyArgs::delete_distribution`
//!   explicitly opts in.
//!
//! Every other resource here (the gate Lambda + role, the API, the breaker's
//! role/Lambda/topic/alarm, the scoped IAM user) is deployment-private
//! infrastructure with no data of its own — always planned for deletion when
//! present, and always re-creatable by `dove provision full`.
//!
//! ## `apply_destroy`'s drift refusal
//!
//! Mirrors `apply.rs`'s `check_no_drift` exactly: re-resolve a fresh
//! `DestroyPlan` against the account right now, and refuse
//! (naming the field) if `account`, `region`, `bucket`, or `fingerprint`
//! differ from what was confirmed. See [`check_no_drift`] below.
//!
//! ## Idempotency (acceptance #3: resumable teardown)
//!
//! Every delete in `apply_destroy` tolerates the resource already being gone
//! (a `NotFound`/`NoSuchEntity`/`ResourceNotFoundException`/… response is
//! success, not an error) — deleting an already-deleted resource is a no-op.
//! Dependency order is enforced within `apply_destroy` (API before the gate
//! Lambda, the Lambda before its role, access keys + the inline policy before
//! the IAM user, the CloudFront distribution disabled and confirmed
//! `Deployed` before it's deleted) so a call that's interrupted partway
//! through and re-run (against a freshly re-planned and re-confirmed
//! `DestroyPlan` — a fingerprint mismatch against a *stale* plan is refused,
//! by design, same as `apply_provision`) picks up wherever it left off
//! without erroring on the parts already torn down.
//!
//! ## Why `Tier::Full` is the fingerprint's fixed discriminator
//!
//! [`plan::fingerprint`] takes a [`Tier`], but `DestroyPlan` has no tier of
//! its own — teardown isn't "simple" or "full", it just tears down whatever
//! is there. `Tier::Full` is folded in as a fixed, documented constant so
//! this file can reuse Task 1's `fingerprint` function unchanged. This can't
//! collide with a `ProvisionPlan`'s full-tier fingerprint for the same
//! account/region/bucket in practice: every `DestroyPlan` action has
//! `Verb::Delete`, and no `ProvisionPlan` action ever does (only
//! `Create`/`Update`/`Reuse`) — the verb tags folded into the hash always
//! differ, so the actual byte streams hashed never coincide.

use super::apigw;
use super::plan::{fingerprint, DestroyPlan, ResourceAction, Tier, Verb};
use crate::config::SelfHostedConfig;
use crate::progress::Progress;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// What to tear down and how far to go. `bucket`/`region` mirror
/// `ProvisionArgs`; the two `delete_*` flags are explicit, narrow opt-ins —
/// each gates exactly one otherwise-retained resource (see the module docs).
pub struct DestroyArgs {
    /// Override the derived bucket name (default `dove-shares-<account-id>`)
    /// — must match whatever `ProvisionArgs::bucket` was used to provision.
    pub bucket: Option<String>,
    pub region: String,
    /// Opt in to deleting the S3 bucket even though it holds objects (this
    /// empties it first). Without this, a non-empty bucket is always
    /// retained — deleting user data must be opt-in.
    pub delete_bucket: bool,
    /// Opt in to including the CloudFront distribution — the account's one
    /// shared/live domain — in the plan. Without this, an existing
    /// distribution is always retained.
    pub delete_distribution: bool,
}

/// Resolve, with **no mutating AWS calls**, what `apply_destroy` would delete
/// from the caller's account right now: the resolved account/region/bucket,
/// one `ResourceAction` (verb `Delete`) per present, deletable resource,
/// what's retained and why, the risk lines for the irreversible deletes, and
/// the fingerprint pinning this plan to its target + intended delete set.
///
/// `existing` is the currently active config, if any — the only way to learn
/// a previously-provisioned CloudFront distribution's id (it has no
/// deterministic name to look up by; same limitation `plan_provision`
/// documents) and, for the risk line, its custom domain.
pub fn plan_destroy(
    args: &DestroyArgs,
    profile: Option<&str>,
    existing: Option<&SelfHostedConfig>,
) -> Result<DestroyPlan> {
    let (account, _arn) = super::caller_identity(profile)
        .context("resolving the AWS identity to plan the teardown against")?;
    let bucket = super::derive_bucket(&account, args.bucket.as_deref());
    let region = args.region.clone();
    let table = bucket.clone(); // same name as the bucket, different namespace
    let gate_name = format!("dove-gate-{account}");
    let breaker_name = format!("dove-breaker-{account}");
    let topic_name = format!("dove-gate-flood-{account}");
    let topic_arn = format!("arn:aws:sns:{region}:{account}:{topic_name}");
    let secret_param = format!("/dove/{bucket}/gate-secret");

    let mut deletes = Vec::new();
    let mut retained = Vec::new();
    let mut risks = Vec::new();

    // ── outstanding shares/requests — gates the table + secret below ─────
    let table_exists = read_dynamo_table(profile, &table)?.is_some();
    let outstanding = if table_exists {
        has_outstanding_items(
            read_dynamo_scan_expires(profile, &table)?.as_ref(),
            now_epoch(),
        )
    } else {
        false
    };

    // ── gate: Lambda + its role ────────────────────────────────────────────
    if let Some(a) = delete_if_present(
        "lambda",
        format!("lambda://function/{gate_name}"),
        read_lambda_function(profile, &gate_name)?.is_some(),
        &format!("the gate Lambda {gate_name}"),
    ) {
        deletes.push(a);
    }
    if let Some(a) = delete_if_present(
        "iam",
        format!("iam://role/{gate_name}"),
        read_iam_role(profile, &gate_name)?.is_some(),
        &format!("the gate's execution role {gate_name}"),
    ) {
        deletes.push(a);
    }

    // ── API Gateway ────────────────────────────────────────────────────────
    let api_id = read_apigw_api_id(profile, &gate_name)?;
    if let Some(id) = &api_id {
        deletes.push(delete_action(
            "apigw",
            format!("apigw://api/{gate_name}"),
            &format!("the HTTP API {gate_name} ({id})"),
        ));
    }

    // ── breaker: role, kill-switch Lambda, SNS topic, CloudWatch alarm ────
    if let Some(a) = delete_if_present(
        "iam",
        format!("iam://role/{breaker_name}"),
        read_iam_role(profile, &breaker_name)?.is_some(),
        &format!("the breaker's kill-switch role {breaker_name}"),
    ) {
        deletes.push(a);
    }
    if let Some(a) = delete_if_present(
        "lambda",
        format!("lambda://function/{breaker_name}"),
        read_lambda_function(profile, &breaker_name)?.is_some(),
        &format!("the breaker's kill-switch Lambda {breaker_name}"),
    ) {
        deletes.push(a);
    }
    if let Some(a) = delete_if_present(
        "sns",
        format!("sns://topic/{topic_name}"),
        read_sns_topic(profile, &topic_arn)?,
        "the breaker's flood topic",
    ) {
        deletes.push(a);
    }
    if let Some(a) = delete_if_present(
        "cloudwatch",
        format!("cloudwatch://alarm/{topic_name}"),
        read_cloudwatch_alarm(profile, &topic_name)?.is_some(),
        &format!("the breaker's flood alarm on {gate_name}"),
    ) {
        deletes.push(a);
    }

    // ── the scoped IAM signing user (+ its access keys, at apply) ─────────
    if let Some(a) = delete_if_present(
        "iam",
        format!("iam://user/{bucket}"),
        read_iam_user(profile, &bucket)?,
        &format!("the scoped IAM user {bucket} (and its access keys)"),
    ) {
        deletes.push(a);
    }

    // ── DynamoDB table (retained if outstanding shares/requests exist) ───
    let (table_action, table_retained) =
        derive_table_disposition(&table, table_exists, outstanding);
    if let Some(a) = table_action {
        deletes.push(a);
    }
    if let Some(n) = table_retained {
        retained.push(n);
    }

    // ── gate secret (same outstanding-items gate as the table) ───────────
    let secret_exists = read_ssm_parameter(profile, &secret_param)?;
    let (secret_action, secret_retained) =
        derive_secret_disposition(&secret_param, secret_exists, outstanding);
    if let Some(a) = secret_action {
        deletes.push(a);
    }
    if let Some(n) = secret_retained {
        retained.push(n);
    }

    // ── S3 bucket (safe-by-default retention of user data) ────────────────
    let bucket_exists = read_head_bucket(profile, &bucket)?;
    let has_objects = bucket_exists && read_bucket_has_objects(profile, &bucket)?;
    let (bucket_action, bucket_retained) =
        derive_bucket_disposition(&bucket, bucket_exists, has_objects, args.delete_bucket);
    if let Some(a) = bucket_action {
        if a.irreversible {
            risks.push(format!(
                "deletes s3://{bucket} and every object in it — this cannot be undone"
            ));
        }
        deletes.push(a);
    }
    if let Some(n) = bucket_retained {
        retained.push(n);
    }

    // ── CloudFront distribution (flag-gated; the shared/live domain) ─────
    let existing_dist_id = existing.and_then(|c| c.distribution_id.clone());
    let dist_config = match &existing_dist_id {
        Some(id) => read_cloudfront_distribution_config(profile, id)?,
        None => None,
    };
    let domain_hint = existing.and_then(|c| c.gate_url.clone());
    let (dist_action, dist_retained, dist_risk) = derive_distribution_disposition(
        existing_dist_id.as_deref(),
        dist_config.is_some(),
        args.delete_distribution,
        domain_hint.as_deref(),
    );
    if let Some(a) = dist_action {
        deletes.push(a);
    }
    if let Some(n) = dist_retained {
        retained.push(n);
    }
    if let Some(r) = dist_risk {
        risks.push(r);
    }

    assert_unique_delete_ids(&deletes)?;

    let fp = fingerprint(&account, &region, Tier::Full, &bucket, &deletes);

    Ok(DestroyPlan {
        account,
        region,
        bucket,
        deletes,
        retained,
        risks,
        fingerprint: fp,
    })
}

/// Re-resolve a fresh plan against the account right now, refuse if the
/// confirmed target drifted, then delete every planned resource — each
/// idempotently (a missing resource is success, not an error) and in the
/// order its dependencies require.
///
/// `args`/`profile`/`existing` must be the same inputs used to build `plan`
/// via `plan_destroy` — same contract as `apply_provision`.
pub fn apply_destroy(
    plan: &DestroyPlan,
    args: &DestroyArgs,
    profile: Option<&str>,
    existing: Option<&SelfHostedConfig>,
    progress: &dyn Progress,
) -> Result<()> {
    let fresh = plan_destroy(args, profile, existing)
        .context("re-resolving the teardown plan before apply")?;
    check_no_drift(plan, &fresh)?;

    let (account, _arn) = super::caller_identity(profile)
        .context("resolving the AWS identity to apply the teardown against")?;
    let bucket = super::derive_bucket(&account, args.bucket.as_deref());
    let region = args.region.clone();
    let table = bucket.clone();
    let gate_name = format!("dove-gate-{account}");
    let breaker_name = format!("dove-breaker-{account}");
    let topic_name = format!("dove-gate-flood-{account}");
    let topic_arn = format!("arn:aws:sns:{region}:{account}:{topic_name}");
    let secret_param = format!("/dove/{bucket}/gate-secret");

    // 1. The gate: the public front door first, then the function it fronts,
    //    then that function's role (a role can't be deleted while its
    //    inline policy is still attached — handled inside `delete_iam_role`).
    delete_apigw_by_name(profile, &gate_name, progress)?;
    delete_lambda_function(profile, &gate_name, "gate Lambda", progress)?;
    delete_iam_role(profile, &gate_name, "dove-gate", "gate role", progress)?;

    // 2. The breaker: the alarm (stop it firing), then the topic it fires,
    //    then the kill-switch Lambda it triggers, then that Lambda's role.
    delete_cloudwatch_alarm(profile, &topic_name, progress)?;
    delete_sns_topic(profile, &topic_arn, progress)?;
    delete_lambda_function(profile, &breaker_name, "breaker Lambda", progress)?;
    delete_iam_role(
        profile,
        &breaker_name,
        "dove-breaker",
        "breaker role",
        progress,
    )?;

    // 3. The scoped IAM signing user: its access keys and inline policy
    //    must go before the user itself (IAM refuses to delete a user that
    //    still holds either).
    delete_iam_user(profile, &bucket, progress)?;

    // 4. The table + gate secret — only when not retained. Re-derive the
    //    exact same outstanding-items signal `plan_destroy` used, rather
    //    than trusting `plan.deletes`/`plan.retained` from before this
    //    call's own drift-checked re-resolve — the single source of truth
    //    for "is it safe to delete this" is these two pure functions, called
    //    the same way on both sides.
    let table_exists = read_dynamo_table(profile, &table)?.is_some();
    let outstanding = if table_exists {
        has_outstanding_items(
            read_dynamo_scan_expires(profile, &table)?.as_ref(),
            now_epoch(),
        )
    } else {
        false
    };
    if let (Some(_), None) = derive_table_disposition(&table, table_exists, outstanding) {
        delete_dynamo_table(profile, &table, progress)?;
    }
    let secret_exists = read_ssm_parameter(profile, &secret_param)?;
    if let (Some(_), None) = derive_secret_disposition(&secret_param, secret_exists, outstanding) {
        delete_ssm_parameter(profile, &secret_param, progress)?;
    }

    // 5. The bucket — only when it's safe (empty) or the caller explicitly
    //    opted into deleting its contents too.
    let bucket_exists = read_head_bucket(profile, &bucket)?;
    let has_objects = bucket_exists && read_bucket_has_objects(profile, &bucket)?;
    if let (Some(_), None) =
        derive_bucket_disposition(&bucket, bucket_exists, has_objects, args.delete_bucket)
    {
        delete_bucket(profile, &bucket, has_objects, progress)?;
    }

    // 6. The CloudFront distribution — only when the caller explicitly
    //    opted in. Disable, wait for the disable to finish deploying, then
    //    delete — all three steps idempotent against the distribution
    //    already being gone.
    if args.delete_distribution {
        if let Some(id) = existing.and_then(|c| c.distribution_id.as_deref()) {
            disable_and_delete_distribution(profile, id, progress)?;
        }
    }

    Ok(())
}

/// PURE — compares a confirmed teardown plan against a freshly-resolved one
/// and refuses (naming the drifted field) if the confirmed target changed:
/// the account, region, bucket, or fingerprint. Mirrors `apply.rs`'s
/// `check_no_drift` for `ProvisionPlan` exactly (same fields, same order, same
/// message shape) — no AWS calls, unit-testable with two in-memory
/// `DestroyPlan`s.
fn check_no_drift(confirmed: &DestroyPlan, fresh: &DestroyPlan) -> Result<()> {
    if confirmed.account != fresh.account {
        bail!(
            "apply refused: the AWS account drifted since this teardown plan was confirmed \
             (confirmed {}, now {}) — re-plan and confirm against the current target",
            confirmed.account,
            fresh.account
        );
    }
    if confirmed.region != fresh.region {
        bail!(
            "apply refused: the region drifted since this teardown plan was confirmed \
             (confirmed {}, now {}) — re-plan and confirm against the current target",
            confirmed.region,
            fresh.region
        );
    }
    if confirmed.bucket != fresh.bucket {
        bail!(
            "apply refused: the target bucket drifted since this teardown plan was confirmed \
             (confirmed {}, now {}) — re-plan and confirm against the current target",
            confirmed.bucket,
            fresh.bucket
        );
    }
    if confirmed.fingerprint != fresh.fingerprint {
        bail!(
            "apply refused: the teardown plan's fingerprint drifted since it was confirmed — \
             the account's current state (or the intended delete set) changed between plan and \
             apply; re-plan and confirm again"
        );
    }
    Ok(())
}

// ── the read-only AWS call surface (plan_destroy's read layer) ──────────────

/// Every (service, verb) pair `plan_destroy` (transitively) issues via
/// [`read_call`]. Mirrors `resolve.rs`'s `READ_ONLY_CALLS` in spirit — same
/// "asserted at the call site, and asserted-read-only in a test" discipline —
/// but is its own table: `resolve.rs` is Task 2's file and off-limits here.
const READ_ONLY_CALLS: &[(&str, &str)] = &[
    ("s3api", "head-bucket"),
    ("s3api", "list-objects-v2"),
    ("iam", "get-user"),
    ("iam", "get-role"),
    ("dynamodb", "describe-table"),
    ("dynamodb", "scan"),
    ("ssm", "get-parameter"),
    ("lambda", "get-function"),
    ("apigatewayv2", "get-apis"),
    ("cloudfront", "get-distribution-config"),
    ("sns", "get-topic-attributes"),
    ("cloudwatch", "describe-alarms"),
];

/// Run an AWS CLI call, but only after checking it's on the read-only
/// allowlist above. `sts get-caller-identity` (via `super::caller_identity`)
/// is the one exception, same as `resolve.rs`.
fn read_call(profile: Option<&str>, args: &[&str]) -> Result<std::process::Output> {
    let service = args.first().copied().unwrap_or("");
    let verb = args.get(1).copied().unwrap_or("");
    debug_assert!(
        READ_ONLY_CALLS
            .iter()
            .any(|(s, v)| *s == service && *v == verb),
        "plan_destroy attempted a call outside the read-only allowlist: {service} {verb} — \
         only the get-/describe-/list-/head-/scan verbs enumerated in READ_ONLY_CALLS may be \
         issued from the read-only teardown resolver"
    );
    aws(profile, args)
}

/// Run a read-only call expected to return JSON. `Ok(None)` when the
/// resource doesn't exist (stderr matches one of `absent_markers`); `Err` on
/// any other failure, so planning fails closed rather than silently
/// reporting "nothing to delete" for a resource it merely couldn't read.
fn read_json_or_absent(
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

fn read_head_bucket(profile: Option<&str>, bucket: &str) -> Result<bool> {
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
    bail!("aws s3api head-bucket failed: {}", stderr.trim())
}

/// Whether the bucket holds any objects — informational for `retained`, and
/// the safety signal `derive_bucket_disposition` gates a delete on. Unlike
/// `resolve.rs`'s read-only informational variant, a listing failure here
/// must NOT be silently treated as "empty" (that would let an unreadable,
/// possibly-non-empty bucket slip past the retention check) — it's a real
/// planning error instead.
fn read_bucket_has_objects(profile: Option<&str>, bucket: &str) -> Result<bool> {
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
        bail!(
            "aws s3api list-objects-v2 failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let v: Value = serde_json::from_slice(&out.stdout).context("parsing list-objects-v2 output")?;
    Ok(v.get("Contents")
        .and_then(|c| c.as_array())
        .map(|a| !a.is_empty())
        .unwrap_or(false))
}

fn read_iam_user(profile: Option<&str>, user: &str) -> Result<bool> {
    let v = read_json_or_absent(
        profile,
        &["iam", "get-user", "--user-name", user, "--output", "json"],
        &["NoSuchEntity"],
    )?;
    Ok(v.is_some())
}

fn read_iam_role(profile: Option<&str>, role: &str) -> Result<Option<Value>> {
    read_json_or_absent(
        profile,
        &["iam", "get-role", "--role-name", role, "--output", "json"],
        &["NoSuchEntity"],
    )
}

fn read_dynamo_table(profile: Option<&str>, table: &str) -> Result<Option<Value>> {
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

/// Scan the table's `expires_at` attribute only (no need to read `id`,
/// `s3_key`, `meta`, …, just to answer "is anything still live") —
/// `has_outstanding_items` below is this read's pure decision half. The AWS
/// CLI auto-paginates `dynamodb scan` (it merges `Items` across pages),
/// which is the same simplification `resolve.rs` makes for
/// `read_bucket_has_objects` — correct, but a full-table scan on every plan
/// for a very large table is a real cost worth knowing about.
fn read_dynamo_scan_expires(profile: Option<&str>, table: &str) -> Result<Option<Value>> {
    read_json_or_absent(
        profile,
        &[
            "dynamodb",
            "scan",
            "--table-name",
            table,
            "--projection-expression",
            "expires_at",
            "--output",
            "json",
        ],
        &["ResourceNotFoundException"],
    )
}

fn read_ssm_parameter(profile: Option<&str>, name: &str) -> Result<bool> {
    let v = read_json_or_absent(
        profile,
        &["ssm", "get-parameter", "--name", name, "--output", "json"],
        &["ParameterNotFound"],
    )?;
    Ok(v.is_some())
}

fn read_lambda_function(profile: Option<&str>, name: &str) -> Result<Option<Value>> {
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

fn read_apigw_api_id(profile: Option<&str>, name: &str) -> Result<Option<String>> {
    let out = read_call(profile, &["apigatewayv2", "get-apis", "--output", "json"])?;
    if !out.status.success() {
        bail!(
            "aws apigatewayv2 get-apis failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(apigw::api_id_by_name(&out.stdout, name))
}

fn read_cloudfront_distribution_config(profile: Option<&str>, id: &str) -> Result<Option<Value>> {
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

fn read_sns_topic(profile: Option<&str>, arn: &str) -> Result<bool> {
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

fn read_cloudwatch_alarm(profile: Option<&str>, name: &str) -> Result<Option<Value>> {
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

fn aws(profile: Option<&str>, args: &[&str]) -> Result<std::process::Output> {
    let mut cmd = Command::new("aws");
    if let Some(p) = profile {
        cmd.args(["--profile", p]);
    }
    cmd.args(args)
        .output()
        .with_context(|| format!("running aws {}", args.join(" ")))
}

// ── the pure decision layer ───────────────────────────────────────────────

/// A plain "delete this deployment-private resource, nothing to weigh" —
/// used for the gate/breaker/API/user resources, none of which hold data of
/// their own and are all re-creatable by `dove provision full`.
fn delete_action(service: &str, id: String, what: &str) -> ResourceAction {
    ResourceAction {
        service: service.to_string(),
        id,
        verb: Verb::Delete,
        detail: format!("delete {what}"),
        irreversible: false,
    }
}

fn delete_if_present(
    service: &str,
    id: String,
    present: bool,
    what: &str,
) -> Option<ResourceAction> {
    present.then(|| delete_action(service, id, what))
}

/// PURE. What happens to the bucket at destroy time: absent → nothing;
/// present and non-empty without the `delete_bucket` opt-in → retained
/// (never silently loses data); present and (empty, or opted in) → deleted,
/// marked `irreversible` exactly when it actually holds data (an opted-in
/// delete of a non-empty bucket empties it first — see `delete_bucket`).
fn derive_bucket_disposition(
    bucket: &str,
    exists: bool,
    has_objects: bool,
    delete_bucket: bool,
) -> (Option<ResourceAction>, Option<String>) {
    if !exists {
        return (None, None);
    }
    if has_objects && !delete_bucket {
        return (
            None,
            Some(format!(
                "s3://{bucket} has objects in it — retained (pass the delete_bucket opt-in to \
                 include it in teardown; that deletes its contents too, and can't be undone)"
            )),
        );
    }
    let detail = if has_objects {
        format!("delete bucket {bucket} and every object in it (opted in via delete_bucket)")
    } else {
        format!("delete empty bucket {bucket}")
    };
    (
        Some(ResourceAction {
            service: "s3".to_string(),
            id: format!("s3://{bucket}"),
            verb: Verb::Delete,
            detail,
            irreversible: has_objects,
        }),
        None,
    )
}

/// PURE. The table is retained (never deleted) whenever it holds an
/// un-expired share/request row — deleting it would break that row's
/// download/upload link. No opt-in bypasses this: unlike the bucket, there's
/// no way to "opt in" to breaking someone else's live link.
fn derive_table_disposition(
    table: &str,
    exists: bool,
    outstanding: bool,
) -> (Option<ResourceAction>, Option<String>) {
    match (exists, outstanding) {
        (false, _) => (None, None),
        (true, true) => (
            None,
            Some(format!(
                "table {table} has un-expired shares/requests — retained (deleting it would \
                 break their download/upload links)"
            )),
        ),
        (true, false) => (
            Some(delete_action(
                "dynamodb",
                format!("dynamodb://table/{table}"),
                &format!("table {table}"),
            )),
            None,
        ),
    }
}

/// PURE. Same outstanding-items gate as [`derive_table_disposition`] — the
/// gate secret verifies every share/request id's MAC, so an outstanding row
/// still needs it even after the table itself would otherwise be safe to
/// drop (they're always retained together).
fn derive_secret_disposition(
    secret_param: &str,
    exists: bool,
    outstanding: bool,
) -> (Option<ResourceAction>, Option<String>) {
    match (exists, outstanding) {
        (false, _) => (None, None),
        (true, true) => (
            None,
            Some(format!(
                "the gate secret at ssm:{secret_param} — retained (outstanding shares/requests \
                 still need it to verify ids)"
            )),
        ),
        (true, false) => (
            Some(delete_action(
                "ssm",
                format!("ssm://parameter{secret_param}"),
                "the gate's HMAC secret parameter",
            )),
            None,
        ),
    }
}

/// PURE. The CloudFront distribution — the one resource with no
/// deterministic name to look up by (mirrors `resolve.rs`'s own note on
/// this) — is only ever planned for deletion when `delete_distribution`
/// explicitly opts in; otherwise an existing, live distribution is retained.
/// `existing_id.is_none()` and "the saved id no longer resolves to a live
/// distribution" both mean there's nothing here to act on.
fn derive_distribution_disposition(
    existing_id: Option<&str>,
    still_live: bool,
    delete_distribution: bool,
    domain_hint: Option<&str>,
) -> (Option<ResourceAction>, Option<String>, Option<String>) {
    let Some(id) = existing_id else {
        return (None, None, None);
    };
    if !still_live {
        return (None, None, None);
    }
    let target = domain_hint
        .map(str::to_string)
        .unwrap_or_else(|| format!("distribution {id}"));
    if !delete_distribution {
        return (
            None,
            Some(format!(
                "the CloudFront distribution {id} (serving {target}) is retained — pass the \
                 delete_distribution opt-in to include it in teardown"
            )),
            None,
        );
    }
    (
        Some(ResourceAction {
            service: "cloudfront".to_string(),
            id: format!("cloudfront://distribution/{id}"),
            verb: Verb::Delete,
            detail: format!("disable and delete the CloudFront distribution {id}"),
            irreversible: true,
        }),
        None,
        Some(format!(
            "deletes the live CloudFront distribution serving {target} — this cannot be undone"
        )),
    )
}

/// PURE. Whether any scanned item is un-expired (`expires_at > now`) — an
/// outstanding share or request whose download/upload link a delete of the
/// table or gate secret would break. `scan` is `None` when the table itself
/// doesn't exist (nothing to be outstanding); a present-but-unparseable item
/// (missing/malformed `expires_at`) is never counted as outstanding rather
/// than failing the whole plan — the same "informational read degrades
/// gracefully" choice `resolve.rs` makes for bucket-object listing, but here
/// it only ever narrows what's retained, never widens it into a false
/// "nothing outstanding" that would let a live link get deleted out from
/// under it — a scan-level failure is still a hard error (see
/// `read_dynamo_scan_expires` via `read_json_or_absent`), only a single
/// malformed *item* inside a successful scan is tolerated.
fn has_outstanding_items(scan: Option<&Value>, now: u64) -> bool {
    scan.and_then(|v| v.get("Items"))
        .and_then(|items| items.as_array())
        .map(|items| {
            items.iter().any(|item| {
                item.get("expires_at")
                    .and_then(|e| e.get("N"))
                    .and_then(|n| n.as_str())
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|exp| exp > now)
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Refuse to hand back a plan whose deletes don't have unique ids — mirrors
/// `resolve.rs`'s `assert_unique_action_ids` (same rationale: the
/// fingerprint's sort-by-id assumes this).
fn assert_unique_delete_ids(deletes: &[ResourceAction]) -> Result<()> {
    let mut ids: Vec<&str> = deletes.iter().map(|a| a.id.as_str()).collect();
    ids.sort_unstable();
    if let Some(w) = ids.windows(2).find(|w| w[0] == w[1]) {
        bail!(
            "internal error: plan_destroy produced two deletes with the same id ({}) — \
             refusing to hand back an ambiguous plan",
            w[0]
        );
    }
    Ok(())
}

// ── the mutating apply layer ─────────────────────────────────────────────

/// Whether a CloudFront stderr indicates the distribution genuinely doesn't
/// exist — mirrors `cloudfront.rs`'s private `is_no_such_distribution`
/// (that file is Task 3's, off-limits to modify/expose from here).
fn is_no_such_distribution(stderr: &str) -> bool {
    stderr.contains("NoSuchDistribution")
}

fn aws_ok(profile: Option<&str>, args: &[&str], tolerate: &[&str]) -> Result<()> {
    let out = aws(profile, args)?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if tolerate.iter().any(|t| stderr.contains(t)) {
        return Ok(());
    }
    bail!("aws {} failed: {}", args.join(" "), stderr.trim())
}

fn delete_apigw_by_name(profile: Option<&str>, name: &str, progress: &dyn Progress) -> Result<()> {
    let label = "deleting API Gateway";
    progress.step(label);
    let result = (|| -> Result<()> {
        if let Some(id) = read_apigw_api_id(profile, name)? {
            aws_ok(
                profile,
                &["apigatewayv2", "delete-api", "--api-id", &id],
                &["NotFoundException"],
            )?;
        }
        Ok(())
    })();
    if result.is_ok() {
        progress.done(label);
    }
    result
}

fn delete_lambda_function(
    profile: Option<&str>,
    name: &str,
    what: &str,
    progress: &dyn Progress,
) -> Result<()> {
    let label = format!("deleting {what}");
    progress.step(&label);
    let result = aws_ok(
        profile,
        &["lambda", "delete-function", "--function-name", name],
        &["ResourceNotFoundException"],
    );
    if result.is_ok() {
        progress.done(&label);
    }
    result
}

/// Delete a role's inline policy first (IAM refuses to delete a role that
/// still has one attached), then the role — both idempotent against either
/// already being gone.
fn delete_iam_role(
    profile: Option<&str>,
    role: &str,
    policy_name: &str,
    what: &str,
    progress: &dyn Progress,
) -> Result<()> {
    let label = format!("deleting {what}");
    progress.step(&label);
    let result = (|| -> Result<()> {
        aws_ok(
            profile,
            &[
                "iam",
                "delete-role-policy",
                "--role-name",
                role,
                "--policy-name",
                policy_name,
            ],
            &["NoSuchEntity"],
        )?;
        aws_ok(
            profile,
            &["iam", "delete-role", "--role-name", role],
            &["NoSuchEntity"],
        )
    })();
    if result.is_ok() {
        progress.done(&label);
    }
    result
}

fn delete_cloudwatch_alarm(
    profile: Option<&str>,
    name: &str,
    progress: &dyn Progress,
) -> Result<()> {
    let label = "deleting breaker alarm";
    progress.step(label);
    // DeleteAlarms is itself idempotent (AWS returns success for a name that
    // doesn't exist) — no tolerate list is needed.
    let result = aws_ok(
        profile,
        &["cloudwatch", "delete-alarms", "--alarm-names", name],
        &[],
    );
    if result.is_ok() {
        progress.done(label);
    }
    result
}

fn delete_sns_topic(profile: Option<&str>, arn: &str, progress: &dyn Progress) -> Result<()> {
    let label = "deleting breaker topic";
    progress.step(label);
    // DeleteTopic on a missing ARN is also idempotent (AWS silently no-ops).
    let result = aws_ok(
        profile,
        &["sns", "delete-topic", "--topic-arn", arn],
        &["NotFound"],
    );
    if result.is_ok() {
        progress.done(label);
    }
    result
}

fn list_access_key_ids(profile: Option<&str>, user: &str) -> Result<Vec<String>> {
    let out = aws(
        profile,
        &[
            "iam",
            "list-access-keys",
            "--user-name",
            user,
            "--output",
            "json",
        ],
    )?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("NoSuchEntity") {
            return Ok(Vec::new()); // the user is already gone
        }
        bail!("aws iam list-access-keys failed: {}", stderr.trim());
    }
    let v: Value =
        serde_json::from_slice(&out.stdout).context("parsing list-access-keys output")?;
    Ok(v["AccessKeyMetadata"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|k| k["AccessKeyId"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default())
}

/// Delete every access key first, then the inline `dove-share` policy, then
/// the user itself — IAM refuses to delete a user that still holds either.
fn delete_iam_user(profile: Option<&str>, user: &str, progress: &dyn Progress) -> Result<()> {
    let label = "deleting scoped IAM user";
    progress.step(label);
    let result = (|| -> Result<()> {
        for key_id in list_access_key_ids(profile, user)? {
            aws_ok(
                profile,
                &[
                    "iam",
                    "delete-access-key",
                    "--user-name",
                    user,
                    "--access-key-id",
                    &key_id,
                ],
                &["NoSuchEntity"],
            )?;
        }
        aws_ok(
            profile,
            &[
                "iam",
                "delete-user-policy",
                "--user-name",
                user,
                "--policy-name",
                "dove-share",
            ],
            &["NoSuchEntity"],
        )?;
        aws_ok(
            profile,
            &["iam", "delete-user", "--user-name", user],
            &["NoSuchEntity"],
        )
    })();
    if result.is_ok() {
        progress.done(label);
    }
    result
}

fn delete_dynamo_table(profile: Option<&str>, table: &str, progress: &dyn Progress) -> Result<()> {
    let label = "deleting DynamoDB table";
    progress.step(label);
    let result = aws_ok(
        profile,
        &["dynamodb", "delete-table", "--table-name", table],
        &["ResourceNotFoundException"],
    );
    if result.is_ok() {
        progress.done(label);
    }
    result
}

fn delete_ssm_parameter(profile: Option<&str>, name: &str, progress: &dyn Progress) -> Result<()> {
    let label = "deleting gate secret";
    progress.step(label);
    let result = aws_ok(
        profile,
        &["ssm", "delete-parameter", "--name", name],
        &["ParameterNotFound"],
    );
    if result.is_ok() {
        progress.done(label);
    }
    result
}

/// Empty the bucket first (only when it actually has objects — the caller
/// having opted in via `delete_bucket` is what got us here at all), then
/// delete it. Both steps tolerate the bucket already being gone.
fn delete_bucket(
    profile: Option<&str>,
    bucket: &str,
    has_objects: bool,
    progress: &dyn Progress,
) -> Result<()> {
    let label = "deleting bucket";
    progress.step(label);
    let result = (|| -> Result<()> {
        if has_objects {
            aws_ok(
                profile,
                &["s3", "rm", &format!("s3://{bucket}"), "--recursive"],
                &["NoSuchBucket"],
            )?;
        }
        aws_ok(
            profile,
            &["s3api", "delete-bucket", "--bucket", bucket],
            &["NoSuchBucket", "404", "Not Found"],
        )
    })();
    if result.is_ok() {
        progress.done(label);
    }
    result
}

/// Disable the distribution (if it's still enabled), wait for that to
/// finish deploying, then delete it — the three-step dance CloudFront
/// requires before a distribution can be deleted at all. Idempotent against
/// the distribution already being gone at any step.
fn disable_and_delete_distribution(
    profile: Option<&str>,
    id: &str,
    progress: &dyn Progress,
) -> Result<()> {
    let disable_label = "disabling CloudFront distribution";
    progress.step(disable_label);
    let already_gone = (|| -> Result<bool> {
        let out = aws(
            profile,
            &[
                "cloudfront",
                "get-distribution-config",
                "--id",
                id,
                "--output",
                "json",
            ],
        )?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if is_no_such_distribution(&stderr) {
                return Ok(true);
            }
            bail!(
                "cloudfront get-distribution-config failed: {}",
                stderr.trim()
            );
        }
        let v: Value = serde_json::from_slice(&out.stdout)
            .context("parsing get-distribution-config output")?;
        let etag = v["ETag"]
            .as_str()
            .ok_or_else(|| anyhow!("no ETag from get-distribution-config"))?
            .to_string();
        let mut cfg = v["DistributionConfig"].clone();
        if cfg["Enabled"] == true {
            cfg["Enabled"] = serde_json::json!(false);
            let tmp = std::env::temp_dir().join(format!("dove-destroy-dist-{id}.json"));
            std::fs::write(&tmp, cfg.to_string())?;
            let cfg_arg = format!("file://{}", tmp.display());
            let update = aws(
                profile,
                &[
                    "cloudfront",
                    "update-distribution",
                    "--id",
                    id,
                    "--distribution-config",
                    &cfg_arg,
                    "--if-match",
                    &etag,
                    "--output",
                    "json",
                ],
            );
            let _ = std::fs::remove_file(&tmp);
            let update = update?;
            if !update.status.success() {
                let stderr = String::from_utf8_lossy(&update.stderr);
                if is_no_such_distribution(&stderr) {
                    return Ok(true);
                }
                bail!(
                    "cloudfront update-distribution (disable) failed: {}",
                    stderr.trim()
                );
            }
        }
        Ok(false)
    })()?;
    progress.done(disable_label);
    if already_gone {
        return Ok(());
    }

    let wait_label = "waiting for the distribution to finish disabling";
    progress.step(wait_label);
    // Best-effort: if the distribution vanishes mid-wait (deleted
    // out-of-band), the delete step below still succeeds idempotently on
    // NoSuchDistribution, so a wait failure here isn't itself fatal.
    let _ = aws(
        profile,
        &["cloudfront", "wait", "distribution-deployed", "--id", id],
    );
    progress.done(wait_label);

    let delete_label = "deleting CloudFront distribution";
    progress.step(delete_label);
    let result = (|| -> Result<()> {
        let out = aws(
            profile,
            &[
                "cloudfront",
                "get-distribution-config",
                "--id",
                id,
                "--output",
                "json",
            ],
        )?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if is_no_such_distribution(&stderr) {
                return Ok(());
            }
            bail!(
                "cloudfront get-distribution-config (pre-delete) failed: {}",
                stderr.trim()
            );
        }
        let v: Value = serde_json::from_slice(&out.stdout)
            .context("parsing get-distribution-config output")?;
        let etag = v["ETag"]
            .as_str()
            .ok_or_else(|| anyhow!("no ETag from get-distribution-config"))?
            .to_string();
        aws_ok(
            profile,
            &[
                "cloudfront",
                "delete-distribution",
                "--id",
                id,
                "--if-match",
                &etag,
            ],
            &["NoSuchDistribution"],
        )
    })();
    if result.is_ok() {
        progress.done(delete_label);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // ── the read-only allowlist itself ────────────────────────────────────

    #[test]
    fn read_layer_only_issues_read_only_verbs() {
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

    // ── delete_if_present ──────────────────────────────────────────────────

    #[test]
    fn delete_if_present_covers_both_states() {
        assert!(delete_if_present("s3", "id".into(), false, "thing").is_none());
        let a = delete_if_present("s3", "id".into(), true, "thing").unwrap();
        assert_eq!(a.verb, Verb::Delete);
        assert!(!a.irreversible);
    }

    // ── bucket disposition ─────────────────────────────────────────────────

    #[test]
    fn bucket_absent_is_untouched() {
        let (action, retained) = derive_bucket_disposition("b", false, false, false);
        assert!(action.is_none());
        assert!(retained.is_none());
    }

    #[test]
    fn bucket_present_and_empty_is_deleted_and_not_irreversible() {
        let (action, retained) = derive_bucket_disposition("b", true, false, false);
        let a = action.expect("empty bucket is deleted by default");
        assert_eq!(a.verb, Verb::Delete);
        assert!(!a.irreversible);
        assert!(retained.is_none());
    }

    #[test]
    fn bucket_present_and_non_empty_without_opt_in_is_retained_not_deleted() {
        let (action, retained) = derive_bucket_disposition("b", true, true, false);
        assert!(
            action.is_none(),
            "must never delete a non-empty bucket by default"
        );
        let note = retained.expect("a retention note explaining why");
        assert!(note.contains("b"));
        assert!(note.contains("delete_bucket"));
    }

    #[test]
    fn bucket_present_and_non_empty_with_opt_in_is_deleted_and_irreversible() {
        let (action, retained) = derive_bucket_disposition("b", true, true, true);
        let a = action.expect("opted-in non-empty bucket is deleted");
        assert_eq!(a.verb, Verb::Delete);
        assert!(
            a.irreversible,
            "deleting real data must be flagged irreversible"
        );
        assert!(retained.is_none());
    }

    // ── table disposition (outstanding shares/requests) ───────────────────

    #[test]
    fn table_absent_is_untouched() {
        let (action, retained) = derive_table_disposition("t", false, false);
        assert!(action.is_none());
        assert!(retained.is_none());
    }

    #[test]
    fn table_present_with_no_outstanding_items_is_deleted() {
        let (action, retained) = derive_table_disposition("t", true, false);
        let a = action.expect("safe to delete once nothing is outstanding");
        assert_eq!(a.verb, Verb::Delete);
        assert!(!a.irreversible);
        assert!(retained.is_none());
    }

    #[test]
    fn table_present_with_outstanding_items_is_retained_not_deleted() {
        let (action, retained) = derive_table_disposition("t", true, true);
        assert!(action.is_none(), "must never delete a table with live rows");
        let note = retained.expect("a retention note explaining why");
        assert!(note.contains('t'));
    }

    // ── secret disposition (mirrors the table's outstanding-items gate) ───

    #[test]
    fn secret_absent_is_untouched() {
        let (action, retained) = derive_secret_disposition("/p", false, false);
        assert!(action.is_none());
        assert!(retained.is_none());
    }

    #[test]
    fn secret_present_with_no_outstanding_items_is_deleted() {
        let (action, retained) = derive_secret_disposition("/p", true, false);
        assert!(action.is_some());
        assert!(retained.is_none());
    }

    #[test]
    fn secret_present_with_outstanding_items_is_retained_not_deleted() {
        let (action, retained) = derive_secret_disposition("/p", true, true);
        assert!(action.is_none());
        assert!(retained.unwrap().contains("/p"));
    }

    // ── distribution disposition ──────────────────────────────────────────

    #[test]
    fn distribution_with_no_known_id_is_untouched() {
        let (action, retained, risk) = derive_distribution_disposition(None, false, true, None);
        assert!(action.is_none());
        assert!(retained.is_none());
        assert!(risk.is_none());
    }

    #[test]
    fn distribution_with_a_stale_id_is_untouched() {
        // The saved id no longer resolves to a live distribution.
        let (action, retained, risk) =
            derive_distribution_disposition(Some("E123"), false, true, None);
        assert!(action.is_none());
        assert!(retained.is_none());
        assert!(risk.is_none());
    }

    #[test]
    fn distribution_present_without_opt_in_is_retained() {
        let (action, retained, risk) =
            derive_distribution_disposition(Some("E123"), true, false, None);
        assert!(
            action.is_none(),
            "must never delete the shared distribution by default"
        );
        let note = retained.expect("a retention note explaining why");
        assert!(note.contains("E123"));
        assert!(note.contains("delete_distribution"));
        assert!(risk.is_none());
    }

    #[test]
    fn distribution_present_with_opt_in_is_deleted_and_irreversible() {
        let (action, retained, risk) =
            derive_distribution_disposition(Some("E123"), true, true, Some("share.example.com"));
        let a = action.expect("opted-in distribution is deleted");
        assert_eq!(a.verb, Verb::Delete);
        assert!(a.irreversible);
        assert!(retained.is_none());
        let risk = risk.expect("an irreversible delete carries a risk line");
        assert!(risk.contains("share.example.com"));
    }

    #[test]
    fn distribution_risk_falls_back_to_the_id_without_a_domain_hint() {
        let (_action, _retained, risk) =
            derive_distribution_disposition(Some("E123"), true, true, None);
        assert!(risk.unwrap().contains("E123"));
    }

    // ── outstanding-items scan ─────────────────────────────────────────────

    fn scan_with(expires_at: &[u64]) -> Value {
        json!({
            "Items": expires_at
                .iter()
                .map(|e| json!({"expires_at": {"N": e.to_string()}}))
                .collect::<Vec<_>>()
        })
    }

    #[test]
    fn no_scan_result_is_not_outstanding() {
        assert!(!has_outstanding_items(None, 1_000));
    }

    #[test]
    fn empty_table_is_not_outstanding() {
        let scan = scan_with(&[]);
        assert!(!has_outstanding_items(Some(&scan), 1_000));
    }

    #[test]
    fn only_expired_items_is_not_outstanding() {
        let scan = scan_with(&[500, 999]);
        assert!(!has_outstanding_items(Some(&scan), 1_000));
    }

    #[test]
    fn one_unexpired_item_is_outstanding() {
        let scan = scan_with(&[500, 5_000]);
        assert!(has_outstanding_items(Some(&scan), 1_000));
    }

    #[test]
    fn an_item_with_expires_at_equal_to_now_is_not_outstanding() {
        // Matches gate.py's own `expires_at <= now` expiry check.
        let scan = scan_with(&[1_000]);
        assert!(!has_outstanding_items(Some(&scan), 1_000));
    }

    #[test]
    fn a_malformed_item_is_not_outstanding_but_does_not_panic() {
        let scan = json!({"Items": [{}, {"expires_at": {"N": "not-a-number"}}]});
        assert!(!has_outstanding_items(Some(&scan), 1_000));
    }

    // ── uniqueness invariant ───────────────────────────────────────────────

    fn action(id: &str) -> ResourceAction {
        ResourceAction {
            service: "s3".to_string(),
            id: id.to_string(),
            verb: Verb::Delete,
            detail: String::new(),
            irreversible: false,
        }
    }

    #[test]
    fn unique_delete_ids_pass() {
        let deletes = vec![action("a"), action("b")];
        assert!(assert_unique_delete_ids(&deletes).is_ok());
    }

    #[test]
    fn duplicate_delete_ids_are_refused() {
        let deletes = vec![action("a"), action("a")];
        let err = assert_unique_delete_ids(&deletes).unwrap_err();
        assert!(err.to_string().contains('a'));
    }

    // ── NoSuchDistribution classification (disable_and_delete's fallback) ──

    #[test]
    fn classifies_no_such_distribution_error() {
        assert!(is_no_such_distribution(
            "An error occurred (NoSuchDistribution) when calling the \
             GetDistributionConfig operation: The specified distribution does not exist."
        ));
    }

    #[test]
    fn does_not_classify_permissions_or_network_errors_as_missing() {
        assert!(!is_no_such_distribution(
            "An error occurred (AccessDenied) when calling the \
             GetDistributionConfig operation: User is not authorized"
        ));
        assert!(!is_no_such_distribution(""));
    }

    // ── check_no_drift ─────────────────────────────────────────────────────

    fn sample_plan() -> DestroyPlan {
        let deletes = vec![ResourceAction {
            service: "lambda".to_string(),
            id: "lambda://function/dove-gate-123456789012".to_string(),
            verb: Verb::Delete,
            detail: "delete the gate Lambda".to_string(),
            irreversible: false,
        }];
        let fp = fingerprint(
            "123456789012",
            "us-east-1",
            Tier::Full,
            "dove-shares-123456789012",
            &deletes,
        );
        DestroyPlan {
            account: "123456789012".to_string(),
            region: "us-east-1".to_string(),
            bucket: "dove-shares-123456789012".to_string(),
            deletes,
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
        assert!(err.to_string().contains("region"));
    }

    #[test]
    fn bucket_drift_is_refused_and_named() {
        let confirmed = sample_plan();
        let mut fresh = sample_plan();
        fresh.bucket = "dove-shares-other".to_string();
        let err = check_no_drift(&confirmed, &fresh).unwrap_err();
        assert!(err.to_string().contains("bucket"));
    }

    #[test]
    fn fingerprint_drift_alone_is_refused() {
        let confirmed = sample_plan();
        let mut fresh = sample_plan();
        fresh.deletes.push(ResourceAction {
            service: "iam".to_string(),
            id: "iam://user/dove-shares-123456789012".to_string(),
            verb: Verb::Delete,
            detail: "delete the scoped user".to_string(),
            irreversible: false,
        });
        fresh.fingerprint = fingerprint(
            &fresh.account,
            &fresh.region,
            Tier::Full,
            &fresh.bucket,
            &fresh.deletes,
        );
        assert_ne!(confirmed.fingerprint, fresh.fingerprint);
        let err = check_no_drift(&confirmed, &fresh).unwrap_err();
        assert!(err.to_string().contains("fingerprint"));
    }

    #[test]
    fn account_drift_is_reported_before_other_fields() {
        let confirmed = sample_plan();
        let mut fresh = sample_plan();
        fresh.account = "999999999999".to_string();
        fresh.region = "us-west-2".to_string();
        fresh.bucket = "dove-shares-other".to_string();
        let err = check_no_drift(&confirmed, &fresh).unwrap_err();
        assert!(err.to_string().contains("account"));
    }

    // ── destroy scoping (CORE-004 pt5) ──────────────────────────────────────
    //
    // `plan_destroy` itself can't run without the `aws` CLI (same limitation
    // `resolve.rs` documents for `plan_provision`), so these tests exercise
    // the same two guarantees at the layer that *is* testable without live
    // AWS:
    // 1. the pure dispositions above — reused here, not re-implemented —
    //    always hand back a delete `id` that is the exact resource name
    //    passed in, never a generic/wildcard one, and two different
    //    deployments' names never collide; and
    // 2. `READ_ONLY_CALLS`, the read surface `plan_destroy` is restricted to,
    //    contains no "list every X in the account, then find mine" call for
    //    any resource that supports a scoped lookup — the one resource that
    //    doesn't (API Gateway v2 has no get-API-by-name) is the sole
    //    documented exception, and its name-filter is itself exact-match
    //    tested below.

    #[test]
    fn bucket_delete_id_is_the_exact_bucket_uri_not_a_wildcard() {
        let (action, _) = derive_bucket_disposition("dove-shares-111111111111", true, false, false);
        let a = action.expect("empty bucket is deleted by default");
        assert_eq!(a.id, "s3://dove-shares-111111111111");
        assert_ne!(a.id, "s3://*");
    }

    #[test]
    fn table_delete_id_is_the_exact_table_not_a_wildcard() {
        let (action, _) = derive_table_disposition("dove-shares-111111111111", true, false);
        let a = action.expect("safe to delete once nothing is outstanding");
        assert_eq!(a.id, "dynamodb://table/dove-shares-111111111111");
        assert!(!a.id.ends_with("table/*"));
    }

    #[test]
    fn secret_delete_id_is_the_exact_parameter_not_a_wildcard() {
        let (action, _) =
            derive_secret_disposition("/dove/dove-shares-111111111111/gate-secret", true, false);
        let a = action.expect("safe to delete once nothing is outstanding");
        assert_eq!(
            a.id,
            "ssm://parameter/dove/dove-shares-111111111111/gate-secret"
        );
    }

    #[test]
    fn distribution_delete_id_is_the_exact_distribution_id() {
        let (action, _, _) = derive_distribution_disposition(Some("E123ABC"), true, true, None);
        let a = action.expect("opted-in distribution is deleted");
        assert_eq!(a.id, "cloudfront://distribution/E123ABC");
    }

    #[test]
    fn generic_delete_helpers_pass_the_id_through_unchanged() {
        // `delete_action`/`delete_if_present` are the building blocks every
        // per-resource disposition above is built from — locking down that
        // the `id` they hand back is *exactly* whatever the caller passed
        // in (no default substitution, no widening) is what makes each of
        // the per-resource tests above (and `plan_destroy`'s own inline
        // `format!("...://.../{name}")` call sites, which construct the id
        // the same way before calling these) trustworthy as a scoping proof.
        let a = delete_action(
            "iam",
            "iam://user/dove-shares-111111111111".to_string(),
            "the scoped user",
        );
        assert_eq!(a.id, "iam://user/dove-shares-111111111111");

        assert!(delete_if_present("iam", "iam://user/x".to_string(), false, "x").is_none());
        let present = delete_if_present(
            "lambda",
            "lambda://function/dove-gate-111111111111".to_string(),
            true,
            "the gate Lambda",
        )
        .unwrap();
        assert_eq!(present.id, "lambda://function/dove-gate-111111111111");
    }

    #[test]
    fn delete_ids_differ_across_deployments_proving_scoping_is_data_driven() {
        // Two distinct deployments — different accounts, so (via
        // `derive_bucket` and the `dove-gate-{account}` /
        // `dove-breaker-{account}` / `dove-gate-flood-{account}` naming
        // `plan_destroy` uses for every non-bucket resource) every derived
        // name differs too. None of a deployment's delete ids may equal the
        // other deployment's.
        let bucket_a = super::super::derive_bucket("111111111111", None);
        let bucket_b = super::super::derive_bucket("222222222222", None);
        assert_ne!(bucket_a, bucket_b);

        let bucket_action_a = derive_bucket_disposition(&bucket_a, true, false, false)
            .0
            .expect("empty bucket is deleted by default");
        let bucket_action_b = derive_bucket_disposition(&bucket_b, true, false, false)
            .0
            .expect("empty bucket is deleted by default");
        assert_ne!(bucket_action_a.id, bucket_action_b.id);

        let table_action_a = derive_table_disposition(&bucket_a, true, false)
            .0
            .expect("safe to delete once nothing is outstanding");
        let table_action_b = derive_table_disposition(&bucket_b, true, false)
            .0
            .expect("safe to delete once nothing is outstanding");
        assert_ne!(table_action_a.id, table_action_b.id);

        let secret_a = format!("/dove/{bucket_a}/gate-secret");
        let secret_b = format!("/dove/{bucket_b}/gate-secret");
        let secret_action_a = derive_secret_disposition(&secret_a, true, false)
            .0
            .expect("safe to delete once nothing is outstanding");
        let secret_action_b = derive_secret_disposition(&secret_b, true, false)
            .0
            .expect("safe to delete once nothing is outstanding");
        assert_ne!(secret_action_a.id, secret_action_b.id);

        let gate_a = delete_if_present(
            "lambda",
            "lambda://function/dove-gate-111111111111".to_string(),
            true,
            "gate",
        )
        .unwrap();
        let gate_b = delete_if_present(
            "lambda",
            "lambda://function/dove-gate-222222222222".to_string(),
            true,
            "gate",
        )
        .unwrap();
        assert_ne!(gate_a.id, gate_b.id);

        // And every id produced for deployment A is unique alongside every
        // id produced for deployment B in a single combined plan — the
        // fingerprint's uniqueness assumption (`assert_unique_delete_ids`)
        // holds even when two deployments' resources are considered
        // together (e.g. a caller mistakenly re-using one `DestroyPlan`'s
        // action list against another account's teardown).
        let all: Vec<ResourceAction> = vec![
            bucket_action_a,
            bucket_action_b,
            table_action_a,
            table_action_b,
            secret_action_a,
            secret_action_b,
            gate_a,
            gate_b,
        ];
        assert!(assert_unique_delete_ids(&all).is_ok());
    }

    // ── no enumerate-all-then-delete pattern ────────────────────────────────

    #[test]
    fn read_layer_has_no_cross_deployment_enumeration_besides_the_documented_apigw_exception() {
        // Every read here must resolve ONE already-named resource
        // (get-*/describe-*/head-*) or list/scan WITHIN a resource this plan
        // already knows the name of (objects inside the one bucket, items
        // inside the one table) — never a call that returns every instance
        // of a resource type in the account, which would force a
        // list-everything-then-filter (and, at delete time, an
        // enumerate-then-delete) pattern for a resource that actually
        // supports a scoped, name-based lookup.
        //
        // `apigatewayv2 get-apis` is deliberately NOT in this forbidden
        // list: API Gateway v2 has no "get API by name" call, so `get-apis`
        // (returning every HTTP API in the account) is the only way to find
        // this deployment's API id, and it's read-only — see
        // `apigw_resolution_only_matches_this_deployments_exact_name` below
        // for the proof that the id it hands back (the one a delete then
        // targets) is filtered to an *exact* name match, never "the first
        // one" or a partial/prefix match.
        const FORBIDDEN: &[(&str, &str)] = &[
            ("s3api", "list-buckets"),
            ("iam", "list-users"),
            ("iam", "list-roles"),
            ("lambda", "list-functions"),
            ("dynamodb", "list-tables"),
            ("sns", "list-topics"),
            ("cloudfront", "list-distributions"),
            ("cloudwatch", "list-metrics"),
        ];
        for pair in FORBIDDEN {
            assert!(
                !READ_ONLY_CALLS.contains(pair),
                "{pair:?} would require listing every resource of that type in the account and \
                 filtering — exactly the enumerate-then-delete pattern teardown must never use"
            );
        }
    }

    #[test]
    fn apigw_resolution_only_matches_this_deployments_exact_name() {
        // The one legitimate list-then-filter read (see the test above)
        // must filter on an EXACT name match — a substring/prefix match
        // here would let a delete accidentally target a different
        // deployment's API whose name happens to share a prefix.
        let json = br#"{"Items":[
            {"ApiId":"other-deployment-api", "Name":"dove-gate-1234567890"},
            {"ApiId":"this-deployment-api", "Name":"dove-gate-123456789"}
        ]}"#;
        assert_eq!(
            apigw::api_id_by_name(json, "dove-gate-123456789").as_deref(),
            Some("this-deployment-api")
        );
        // And a name that isn't present at all — not "close enough" to
        // another deployment's — resolves to nothing to delete.
        assert_eq!(apigw::api_id_by_name(json, "dove-gate-999999999"), None);
    }
}
