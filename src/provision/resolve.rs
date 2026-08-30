//! `plan_provision` — the read-only resolver for `ProvisionPlan` (CORE-004 pt2;
//! see `CORE-004-design.md`, "Plan / apply split"). It answers "what would
//! `provision_simple`/`provision_full` do to *this* account right now?" without
//! mutating anything: every AWS call it issues is a `get-*`/`describe-*`/
//! `list-*`/`head-*` — see `READ_ONLY_CALLS` below, which every call in this
//! file is checked against at runtime (`read_call`'s `debug_assert!`).
//!
//! Two layers, kept deliberately separate so the interesting part is testable
//! without live AWS (acceptance #1: "planning performs no mutating AWS
//! calls"):
//! - **Read layer** (`read_*` functions): one AWS CLI call each, returning
//!   `Option<serde_json::Value>` (`None` = confirmed absent via a known
//!   "not found" error code) or `Err` for anything else — a permissions or
//!   network failure surfaces as a planning error rather than silently
//!   reporting "Create" for a resource we merely couldn't read. Integration
//!   only; not unit-tested here.
//! - **Decision layer** (`derive_*` functions): pure functions from parsed
//!   JSON (or an absence signal) to a `ResourceAction` — Create when absent,
//!   Update when present but not matching the config `provision_full` would
//!   apply, Reuse when present and already correct. Unit-tested below with
//!   sample JSON for all three cases where a resource has a meaningful
//!   "correct" shape to compare against.
//!
//! `plan_provision` itself wires the two layers together in provisioning
//! order (mirroring `base_provision`/`build_full_infra` in `provision::mod`)
//! and is exercised only through those two layers' unit tests — it cannot run
//! without the `aws` CLI and real (or mocked) credentials, which is out of
//! scope for this crate's test suite.
//!
//! ## Known simplifications (documented, not silently assumed)
//! - The gate Lambda's **code** isn't drift-checked — only its config
//!   (runtime/handler/env vars). Detecting code drift would mean rebuilding
//!   the same deployment zip and comparing `CodeSha256`, which is fragile
//!   (zip byte-for-byte determinism isn't guaranteed across zip crate
//!   versions/platforms) for a check whose failure mode is "an extra,
//!   idempotent code redeploy" rather than a correctness bug.
//! - The gate secret (SSM `SecureString`) is checked for **existence only** —
//!   its value is never read (no `--with-decryption`, so no `kms:Decrypt` is
//!   even needed to plan). `apply_provision`'s `ensure_gate_secret` never
//!   rotates an existing secret, so existence is the only signal that matters
//!   for planning.
//! - `read_bucket_has_objects` (used only to populate `retained`, an
//!   informational hint) treats a listing failure as "no objects" rather than
//!   failing the whole plan — unlike every other read here, this one signal
//!   never gates a `ResourceAction`'s verb, and `apply` never deletes bucket
//!   contents regardless of what `retained` says.

use super::plan::{fingerprint, ProvisionPlan, ResourceAction, Tier, Verb};
use super::{apigw, breaker, gate, ProvisionArgs};
use crate::config::SelfHostedConfig;
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::process::Command;

/// Resolve, with **no mutating AWS calls**, what `apply_provision` would do to
/// the caller's account right now: the resolved account/region/bucket, one
/// `ResourceAction` per resource `provision_simple`/`provision_full` touches,
/// what's retained untouched, any risks (an Update to a live shared resource),
/// and the fingerprint pinning this plan to its target + intended change set.
///
/// `existing` is the currently active config, if any (mirrors
/// `provision_full`'s own `existing` parameter) — it's the only way to learn
/// a previously-provisioned CloudFront distribution's id, since (unlike every
/// other resource here) a distribution has no deterministic name to look up
/// by.
pub fn plan_provision(
    args: &ProvisionArgs,
    tier: Tier,
    profile: Option<&str>,
    existing: Option<&SelfHostedConfig>,
) -> Result<ProvisionPlan> {
    let (account, _arn) =
        super::caller_identity(profile).context("resolving the AWS identity to plan against")?;
    let bucket = super::derive_bucket(&account, args.bucket.as_deref());
    let region = args.region.clone();

    let mut actions = Vec::new();
    let mut retained = Vec::new();
    let mut risks = Vec::new();

    // ── S3: bucket, public-access block, lifecycle (both tiers) ──────────
    let bucket_exists = read_head_bucket(profile, &bucket)?;
    actions.push(derive_bucket_action(&bucket, bucket_exists));

    let pab = read_public_access_block(profile, &bucket)?;
    actions.push(derive_pab_action(&bucket, pab.as_ref()));

    let lifecycle = read_bucket_lifecycle(profile, &bucket)?;
    actions.push(derive_lifecycle_action(
        &bucket,
        lifecycle.as_ref(),
        args.expire_days,
    ));

    // ── IAM: the scoped signing user + its policy (both tiers) ───────────
    let user_exists = read_iam_user(profile, &bucket)?;
    actions.push(derive_iam_user_action(&bucket, user_exists));

    // The table name is deterministic (same as the bucket) whether or not
    // it's been created yet — needed to compute the *full*-tier policy even
    // when planning a fresh account.
    let table = bucket.clone();
    let user_policy = read_iam_user_policy(profile, &bucket, "dove-share")?;
    let expected_user_policy = match tier {
        Tier::Simple => super::share_policy(&bucket),
        Tier::Full => super::share_policy_full(&bucket, &region, &account, &table),
    };
    actions.push(derive_policy_action(
        "iam",
        format!("iam://user/{bucket}/policy/dove-share"),
        user_policy.as_ref(),
        &expected_user_policy,
        "the signing user's dove-share policy",
    )?);

    if tier == Tier::Full {
        // ── S3 CORS (full tier only — the browser decryptor/uploader) ────
        let cors = read_bucket_cors(profile, &bucket)?;
        actions.push(derive_cors_action(&bucket, cors.as_ref()));

        // ── DynamoDB: the share-policy table + its TTL ───────────────────
        let describe_table = read_dynamo_table(profile, &table)?;
        let ttl = if describe_table.is_some() {
            read_dynamo_ttl(profile, &table)?
        } else {
            None
        };
        actions.push(derive_dynamo_table_action(
            &table,
            describe_table.as_ref(),
            ttl.as_ref(),
        ));

        let gate_name = format!("dove-gate-{account}");
        let function_arn = format!("arn:aws:lambda:{region}:{account}:function:{gate_name}");
        let secret_param = format!("/dove/{bucket}/gate-secret");

        // ── IAM: the gate's execution role + its policy ──────────────────
        let gate_role = read_iam_role(profile, &gate_name)?;
        actions.push(create_or_reuse(
            "iam",
            format!("iam://role/{gate_name}"),
            gate_role.is_some(),
            "the gate's execution role",
        ));

        let gate_role_policy_current = read_iam_role_policy(profile, &gate_name, "dove-gate")?;
        let expected_gate_role_policy = super::gate_role_policy(&account, &region, &table, &bucket);
        actions.push(derive_policy_action(
            "iam",
            format!("iam://role/{gate_name}/policy/dove-gate"),
            gate_role_policy_current.as_ref(),
            &expected_gate_role_policy,
            "the gate role's dove-gate policy",
        )?);

        // ── SSM: the gate's HMAC secret ───────────────────────────────────
        let secret_exists = read_ssm_parameter(profile, &secret_param)?;
        actions.push(derive_ssm_param_action(&secret_param, secret_exists));
        if secret_exists {
            retained.push(format!(
                "the gate secret at ssm:{secret_param} (kept, never rotated by a re-provision)"
            ));
        }

        // ── Lambda: the gate function ─────────────────────────────────────
        let gate_fn = read_lambda_function(profile, &gate_name)?;
        actions.push(derive_lambda_action(
            &gate_name,
            gate_fn.as_ref(),
            gate::RUNTIME,
            gate::HANDLER,
            &[
                ("BUCKET", bucket.as_str()),
                ("TABLE", table.as_str()),
                ("GATE_SECRET_PARAM", secret_param.as_str()),
            ],
        ));

        // ── API Gateway: the HTTP API + throttle in front of the Lambda ──
        let api_id = read_apigw_api_id(profile, &gate_name)?;
        let stage = match &api_id {
            Some(id) => read_apigw_stage(profile, id)?,
            None => None,
        };
        actions.push(derive_apigw_action(
            &gate_name,
            api_id.as_deref(),
            stage.as_ref(),
        ));

        // ── CloudFront: the page-rewrite function + the distribution ─────
        let page_fn_exists = read_cloudfront_function(profile, "dove-page-rewrite")?;
        actions.push(create_or_reuse(
            "cloudfront",
            "cloudfront://function/dove-page-rewrite".to_string(),
            page_fn_exists,
            "the page cache-key rewrite function",
        ));

        let existing_dist_id = existing.and_then(|c| c.distribution_id.clone());
        let dist_config = match &existing_dist_id {
            Some(id) => read_cloudfront_distribution_config(profile, id)?,
            None => None,
        };
        let domain_hint = existing.and_then(|c| c.gate_url.clone());
        let (dist_action, dist_risk) = derive_cloudfront_distribution_action(
            existing_dist_id.as_deref(),
            dist_config.as_ref(),
            domain_hint.as_deref(),
        );
        actions.push(dist_action);
        if let Some(r) = dist_risk {
            risks.push(r);
        }

        // ── Breaker: role, kill-switch Lambda, SNS topic, CloudWatch alarm ─
        let breaker_name = format!("dove-breaker-{account}");
        let topic_name = format!("dove-gate-flood-{account}");
        let topic_arn = format!("arn:aws:sns:{region}:{account}:{topic_name}");

        let breaker_role = read_iam_role(profile, &breaker_name)?;
        actions.push(create_or_reuse(
            "iam",
            format!("iam://role/{breaker_name}"),
            breaker_role.is_some(),
            "the breaker's kill-switch role",
        ));

        let breaker_role_policy_current =
            read_iam_role_policy(profile, &breaker_name, "dove-breaker")?;
        let expected_breaker_policy = breaker::kill_policy(&function_arn, &account);
        actions.push(derive_policy_action(
            "iam",
            format!("iam://role/{breaker_name}/policy/dove-breaker"),
            breaker_role_policy_current.as_ref(),
            &expected_breaker_policy,
            "the breaker role's dove-breaker policy",
        )?);

        let breaker_fn = read_lambda_function(profile, &breaker_name)?;
        actions.push(derive_lambda_action(
            &breaker_name,
            breaker_fn.as_ref(),
            "python3.12",
            "lambda_function.handler",
            &[("GATE_FUNCTION", gate_name.as_str())],
        ));

        let topic_exists = read_sns_topic(profile, &topic_arn)?;
        actions.push(create_or_reuse(
            "sns",
            format!("sns://topic/{topic_name}"),
            topic_exists,
            "the breaker's flood topic",
        ));

        let alarm = read_cloudwatch_alarm(profile, &topic_name)?;
        actions.push(derive_cloudwatch_alarm_action(
            &topic_name,
            alarm.as_ref(),
            &gate_name,
            &topic_arn,
        ));
    }

    // Non-empty bucket contents are informational only (apply never touches
    // them); only worth the extra call once we know the bucket exists.
    if bucket_exists && read_bucket_has_objects(profile, &bucket)? {
        retained.push(format!("existing objects in s3://{bucket} (left as-is)"));
    }

    assert_unique_action_ids(&actions)?;

    let fp = fingerprint(&account, &region, tier, &bucket, &actions);

    Ok(ProvisionPlan {
        account,
        region,
        tier,
        bucket,
        actions,
        retained,
        risks,
        fingerprint: fp,
    })
}

// ── the read-only AWS call surface ───────────────────────────────────────
//
// Every entry `plan_provision` (transitively) issues. `read_call` asserts
// (debug builds) that every call it's given matches one of these
// (service, verb) pairs, and `read_layer_only_issues_read_only_verbs` below
// asserts every verb in this table is itself get-/describe-/list-/head- —
// together, a call added here that isn't actually read-only fails both the
// assertion at the call site and this table's own test.
const READ_ONLY_CALLS: &[(&str, &str)] = &[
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
fn read_call(profile: Option<&str>, args: &[&str]) -> Result<std::process::Output> {
    let service = args.first().copied().unwrap_or("");
    let verb = args.get(1).copied().unwrap_or("");
    debug_assert!(
        READ_ONLY_CALLS
            .iter()
            .any(|(s, v)| *s == service && *v == verb),
        "plan_provision attempted a call outside the read-only allowlist: {service} {verb} — \
         only the get-/describe-/list-/head- verbs enumerated in READ_ONLY_CALLS may be issued \
         from the read-only resolver"
    );
    aws(profile, args)
}

/// Run a read-only call expected to return JSON. `Ok(None)` when the resource
/// doesn't exist (stderr matches one of `absent_markers`); `Err` on any other
/// failure (permissions, network, …) so planning fails closed rather than
/// silently reporting "Create" for a resource it merely couldn't read.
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
    // Anything else (403 on a bucket owned by someone else, network failure,
    // …) is a real error — planning must not guess "Create" here.
    bail!("aws s3api head-bucket failed: {}", stderr.trim())
}

fn read_public_access_block(profile: Option<&str>, bucket: &str) -> Result<Option<Value>> {
    read_json_or_absent(
        profile,
        &[
            "s3api",
            "get-public-access-block",
            "--bucket",
            bucket,
            "--output",
            "json",
        ],
        &["NoSuchPublicAccessBlockConfiguration"],
    )
}

fn read_bucket_lifecycle(profile: Option<&str>, bucket: &str) -> Result<Option<Value>> {
    read_json_or_absent(
        profile,
        &[
            "s3api",
            "get-bucket-lifecycle-configuration",
            "--bucket",
            bucket,
            "--output",
            "json",
        ],
        &["NoSuchLifecycleConfiguration"],
    )
}

fn read_bucket_cors(profile: Option<&str>, bucket: &str) -> Result<Option<Value>> {
    read_json_or_absent(
        profile,
        &[
            "s3api",
            "get-bucket-cors",
            "--bucket",
            bucket,
            "--output",
            "json",
        ],
        &["NoSuchCORSConfiguration"],
    )
}

/// Whether the bucket already holds any objects — informational only (see the
/// module doc's "known simplifications"): a listing failure is treated as
/// "no objects", never as a hard planning error.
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
        return Ok(false);
    }
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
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

fn read_iam_user_policy(profile: Option<&str>, user: &str, policy: &str) -> Result<Option<Value>> {
    let v = read_json_or_absent(
        profile,
        &[
            "iam",
            "get-user-policy",
            "--user-name",
            user,
            "--policy-name",
            policy,
            "--output",
            "json",
        ],
        &["NoSuchEntity"],
    )?;
    Ok(v.and_then(|j| j.get("PolicyDocument").cloned()))
}

fn read_iam_role(profile: Option<&str>, role: &str) -> Result<Option<Value>> {
    read_json_or_absent(
        profile,
        &["iam", "get-role", "--role-name", role, "--output", "json"],
        &["NoSuchEntity"],
    )
}

fn read_iam_role_policy(profile: Option<&str>, role: &str, policy: &str) -> Result<Option<Value>> {
    let v = read_json_or_absent(
        profile,
        &[
            "iam",
            "get-role-policy",
            "--role-name",
            role,
            "--policy-name",
            policy,
            "--output",
            "json",
        ],
        &["NoSuchEntity"],
    )?;
    Ok(v.and_then(|j| j.get("PolicyDocument").cloned()))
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

fn read_dynamo_ttl(profile: Option<&str>, table: &str) -> Result<Option<Value>> {
    read_json_or_absent(
        profile,
        &[
            "dynamodb",
            "describe-time-to-live",
            "--table-name",
            table,
            "--output",
            "json",
        ],
        &["ResourceNotFoundException"],
    )
}

fn read_ssm_parameter(profile: Option<&str>, name: &str) -> Result<bool> {
    // Deliberately no `--with-decryption` — existence is all planning needs,
    // and skipping it means planning never requires `kms:Decrypt`.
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

fn read_apigw_stage(profile: Option<&str>, api_id: &str) -> Result<Option<Value>> {
    read_json_or_absent(
        profile,
        &[
            "apigatewayv2",
            "get-stage",
            "--api-id",
            api_id,
            "--stage-name",
            "$default",
            "--output",
            "json",
        ],
        &["NotFoundException"],
    )
}

fn read_cloudfront_function(profile: Option<&str>, name: &str) -> Result<bool> {
    let v = read_json_or_absent(
        profile,
        &[
            "cloudfront",
            "describe-function",
            "--name",
            name,
            "--output",
            "json",
        ],
        &["NoSuchFunctionExists", "FunctionNotFound"],
    )?;
    Ok(v.is_some())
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

/// A resource whose only signal is presence/absence — no config to drift.
fn create_or_reuse(service: &str, id: String, present: bool, what: &str) -> ResourceAction {
    let verb = if present { Verb::Reuse } else { Verb::Create };
    let detail = if present {
        format!("{what} already exists — reused as-is")
    } else {
        format!("create {what}")
    };
    ResourceAction {
        service: service.to_string(),
        id,
        verb,
        detail,
        irreversible: false,
    }
}

/// A resource with a comparable config: Create if absent, Update if present
/// but not matching, Reuse if present and already correct.
fn create_update_or_reuse(
    service: &str,
    id: String,
    present: bool,
    correct: bool,
    what: &str,
) -> ResourceAction {
    let verb = match (present, correct) {
        (false, _) => Verb::Create,
        (true, true) => Verb::Reuse,
        (true, false) => Verb::Update,
    };
    let detail = match verb {
        Verb::Create => format!("create {what}"),
        Verb::Update => format!("update {what} to match the required configuration"),
        Verb::Reuse => format!("{what} already matches — reused as-is"),
        Verb::Delete => unreachable!("create_update_or_reuse never produces Delete"),
    };
    ResourceAction {
        service: service.to_string(),
        id,
        verb,
        detail,
        irreversible: false,
    }
}

fn derive_bucket_action(bucket: &str, exists: bool) -> ResourceAction {
    create_or_reuse(
        "s3",
        format!("s3://{bucket}"),
        exists,
        &format!("bucket {bucket}"),
    )
}

fn pab_is_correct(current: &Value) -> bool {
    let c = &current["PublicAccessBlockConfiguration"];
    c["BlockPublicAcls"] == true
        && c["IgnorePublicAcls"] == true
        && c["BlockPublicPolicy"] == true
        && c["RestrictPublicBuckets"] == true
}

fn derive_pab_action(bucket: &str, current: Option<&Value>) -> ResourceAction {
    let correct = current.map(pab_is_correct).unwrap_or(false);
    create_update_or_reuse(
        "s3",
        format!("s3://{bucket}/public-access-block"),
        current.is_some(),
        correct,
        "the public-access block (all four switches on)",
    )
}

fn lifecycle_is_correct(current: &Value, expire_days: u32) -> bool {
    current["Rules"]
        .as_array()
        .map(|rules| {
            rules.iter().any(|r| {
                r["ID"] == "dove-expire"
                    && r["Status"] == "Enabled"
                    && r["Expiration"]["Days"].as_u64() == Some(expire_days as u64)
            })
        })
        .unwrap_or(false)
}

fn derive_lifecycle_action(
    bucket: &str,
    current: Option<&Value>,
    expire_days: u32,
) -> ResourceAction {
    let correct = current
        .map(|c| lifecycle_is_correct(c, expire_days))
        .unwrap_or(false);
    create_update_or_reuse(
        "s3",
        format!("s3://{bucket}/lifecycle"),
        current.is_some(),
        correct,
        &format!("the {expire_days}-day expiry lifecycle rule"),
    )
}

fn cors_is_correct(current: &Value) -> bool {
    current["CORSRules"]
        .as_array()
        .map(|rules| {
            rules.iter().any(|r| {
                let origins = r["AllowedOrigins"]
                    .as_array()
                    .map(|a| a.iter().any(|o| o == "*"))
                    .unwrap_or(false);
                let methods = r["AllowedMethods"]
                    .as_array()
                    .map(|a| a.iter().any(|m| m == "GET") && a.iter().any(|m| m == "POST"))
                    .unwrap_or(false);
                origins && methods
            })
        })
        .unwrap_or(false)
}

fn derive_cors_action(bucket: &str, current: Option<&Value>) -> ResourceAction {
    let correct = current.map(cors_is_correct).unwrap_or(false);
    create_update_or_reuse(
        "s3",
        format!("s3://{bucket}/cors"),
        current.is_some(),
        correct,
        "CORS (GET+POST from any origin)",
    )
}

fn derive_iam_user_action(bucket: &str, exists: bool) -> ResourceAction {
    create_or_reuse(
        "iam",
        format!("iam://user/{bucket}"),
        exists,
        &format!("the scoped IAM user {bucket}"),
    )
}

/// Structural (parsed) equality against the JSON `expected_json` serializes
/// to. Safe for our own policies: IAM stores a policy document verbatim as
/// submitted (only URL-decoding it), so an idempotent re-application of the
/// same policy string always round-trips to the same parsed value — this
/// isn't a general JSON-semantic-equality check (e.g. key order in an object
/// never matters for `serde_json::Value`, but element order in an array,
/// like `Statement`, does).
fn policy_matches(current: &Value, expected_json: &str) -> Result<bool> {
    let expected: Value =
        serde_json::from_str(expected_json).context("parsing expected policy JSON")?;
    Ok(current == &expected)
}

fn derive_policy_action(
    service: &str,
    id: String,
    current: Option<&Value>,
    expected_json: &str,
    what: &str,
) -> Result<ResourceAction> {
    let correct = match current {
        Some(c) => policy_matches(c, expected_json)?,
        None => false,
    };
    Ok(create_update_or_reuse(
        service,
        id,
        current.is_some(),
        correct,
        what,
    ))
}

/// A table counts as "present" unless it's mid-deletion — `DELETING` means a
/// same-named create would race the delete, which `create-table`'s own
/// `ResourceInUseException` tolerance doesn't cover; every other status
/// (including `CREATING`/`UPDATING`) is a table that exists.
fn dynamo_table_active(describe: &Value) -> bool {
    describe["Table"]["TableStatus"]
        .as_str()
        .map(|s| s != "DELETING")
        .unwrap_or(true)
}

fn ttl_is_correct(ttl: &Value) -> bool {
    let d = &ttl["TimeToLiveDescription"];
    d["TimeToLiveStatus"] == "ENABLED" && d["AttributeName"] == "expires_at"
}

fn derive_dynamo_table_action(
    table: &str,
    describe: Option<&Value>,
    ttl: Option<&Value>,
) -> ResourceAction {
    let present = describe.map(dynamo_table_active).unwrap_or(false);
    let correct = present && ttl.map(ttl_is_correct).unwrap_or(false);
    create_update_or_reuse(
        "dynamodb",
        format!("dynamodb://table/{table}"),
        present,
        correct,
        &format!("table {table} (with TTL on expires_at)"),
    )
}

fn derive_ssm_param_action(name: &str, exists: bool) -> ResourceAction {
    create_or_reuse(
        "ssm",
        format!("ssm://parameter{name}"),
        exists,
        "the gate's HMAC secret parameter",
    )
}

fn lambda_matches(current: &Value, runtime: &str, handler: &str, env: &[(&str, &str)]) -> bool {
    let cfg = &current["Configuration"];
    if cfg["Runtime"] != runtime || cfg["Handler"] != handler {
        return false;
    }
    let vars = &cfg["Environment"]["Variables"];
    env.iter().all(|(k, v)| vars[*k] == *v)
}

fn derive_lambda_action(
    name: &str,
    current: Option<&Value>,
    runtime: &str,
    handler: &str,
    env: &[(&str, &str)],
) -> ResourceAction {
    let correct = current
        .map(|c| lambda_matches(c, runtime, handler, env))
        .unwrap_or(false);
    create_update_or_reuse(
        "lambda",
        format!("lambda://function/{name}"),
        current.is_some(),
        correct,
        &format!("function {name}"),
    )
}

fn apigw_stage_correct(stage: &Value) -> bool {
    let s = &stage["DefaultRouteSettings"];
    s["ThrottlingBurstLimit"].as_f64() == Some(50.0)
        && s["ThrottlingRateLimit"].as_f64() == Some(25.0)
}

fn derive_apigw_action(name: &str, api_id: Option<&str>, stage: Option<&Value>) -> ResourceAction {
    let present = api_id.is_some();
    let correct = present && stage.map(apigw_stage_correct).unwrap_or(false);
    create_update_or_reuse(
        "apigw",
        format!("apigw://api/{name}"),
        present,
        correct,
        &format!("the HTTP API {name} (route + throttle)"),
    )
}

/// Whether a live distribution's config already carries the request feature's
/// two changes `cloudfront::merge_request_behaviors` applies: the default
/// behavior allows POST, and a `/r/*` cache behavior exists.
fn cloudfront_has_request_behaviors(config: &Value) -> bool {
    let allows_post = config["DefaultCacheBehavior"]["AllowedMethods"]["Items"]
        .as_array()
        .map(|items| items.iter().any(|m| m == "POST"))
        .unwrap_or(false);
    let has_r_behavior = config["CacheBehaviors"]["Items"]
        .as_array()
        .map(|items| items.iter().any(|b| b["PathPattern"] == "/r/*"))
        .unwrap_or(false);
    allows_post && has_r_behavior
}

/// The CloudFront distribution is the one resource with no deterministic
/// name to look up by — `existing_id` (from the caller's active config, if
/// any) is the only way to know one might already exist. Returns the action
/// plus an optional risk line (set exactly when the plan would Update a live
/// distribution).
fn derive_cloudfront_distribution_action(
    existing_id: Option<&str>,
    config: Option<&Value>,
    domain_hint: Option<&str>,
) -> (ResourceAction, Option<String>) {
    match (existing_id, config) {
        (None, _) => (
            ResourceAction {
                service: "cloudfront".to_string(),
                id: "cloudfront://distribution/pending".to_string(),
                verb: Verb::Create,
                detail: "create the CloudFront distribution fronting the gate".to_string(),
                irreversible: false,
            },
            None,
        ),
        (Some(id), None) => (
            // The configured id no longer resolves to a live distribution —
            // plan a fresh create rather than failing.
            ResourceAction {
                service: "cloudfront".to_string(),
                id: format!("cloudfront://distribution/pending(was {id})"),
                verb: Verb::Create,
                detail: format!(
                    "distribution {id} from the saved config no longer exists — create a new one"
                ),
                irreversible: false,
            },
            None,
        ),
        (Some(id), Some(cfg)) => {
            let correct = cloudfront_has_request_behaviors(cfg);
            let action = ResourceAction {
                service: "cloudfront".to_string(),
                id: format!("cloudfront://distribution/{id}"),
                verb: if correct { Verb::Reuse } else { Verb::Update },
                detail: if correct {
                    "distribution already allows POST and has the /r/* behavior — reused as-is"
                        .to_string()
                } else {
                    "update the live distribution to allow POST and add the /r/* behavior"
                        .to_string()
                },
                irreversible: !correct,
            };
            let risk = if correct {
                None
            } else {
                let target = domain_hint
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("distribution {id}"));
                Some(format!(
                    "updates the live CloudFront distribution serving {target}"
                ))
            };
            (action, risk)
        }
    }
}

fn alarm_matches(alarm: &Value, gate_function: &str, topic_arn: &str) -> bool {
    // `breaker::FLOOD_THRESHOLD` is the expected value provision_breaker
    // actually sets — comparing against it (rather than a bare literal here)
    // means the two can't silently drift apart. `.ok()` on the parse (rather
    // than `.expect`/`.unwrap`) keeps this function panic-free even though
    // the constant is, in practice, always a valid float: a parse failure
    // just makes this comparison (safely) never match, rather than crash.
    let expected_threshold = breaker::FLOOD_THRESHOLD.parse::<f64>().ok();
    alarm["Namespace"] == "AWS/Lambda"
        && alarm["MetricName"] == "Invocations"
        && alarm["Statistic"] == "Sum"
        && alarm["Period"].as_u64() == Some(300)
        && alarm["EvaluationPeriods"].as_u64() == Some(1)
        && alarm["Threshold"].as_f64() == expected_threshold
        && alarm["ComparisonOperator"] == "GreaterThanThreshold"
        // `notBreaching` (not the default `missing`) matters: without it, a
        // gap in the Invocations metric during a quiet period could leave
        // the alarm's state ambiguous/breaching instead of staying OK — real
        // drift a reused-without-checking alarm would carry silently.
        && alarm["TreatMissingData"] == "notBreaching"
        && alarm["Dimensions"]
            .as_array()
            .map(|d| {
                d.iter()
                    .any(|dim| dim["Name"] == "FunctionName" && dim["Value"] == gate_function)
            })
            .unwrap_or(false)
        && alarm["AlarmActions"]
            .as_array()
            .map(|a| a.iter().any(|x| x == topic_arn))
            .unwrap_or(false)
}

fn derive_cloudwatch_alarm_action(
    alarm_name: &str,
    current: Option<&Value>,
    gate_function: &str,
    topic_arn: &str,
) -> ResourceAction {
    let correct = current
        .map(|a| alarm_matches(a, gate_function, topic_arn))
        .unwrap_or(false);
    create_update_or_reuse(
        "cloudwatch",
        format!("cloudwatch://alarm/{alarm_name}"),
        current.is_some(),
        correct,
        &format!("the flood alarm on {gate_function} invocations"),
    )
}

/// Refuse to hand back a plan whose actions don't have unique ids. The
/// fingerprint's sort-by-id (see `plan::fingerprint`'s docs) assumes this; an
/// undetected duplicate could let two different intended changes collapse
/// into one fingerprint contribution, which is exactly the drift-refusal
/// fingerprint exists to prevent. A typed error (rather than `debug_assert!`)
/// so this guarantee holds in every build profile, including release, and so
/// the "duplicate id" path is exercisable by a normal (non-panicking) test.
fn assert_unique_action_ids(actions: &[ResourceAction]) -> Result<()> {
    let mut ids: Vec<&str> = actions.iter().map(|a| a.id.as_str()).collect();
    ids.sort_unstable();
    if let Some(w) = ids.windows(2).find(|w| w[0] == w[1]) {
        bail!(
            "internal error: plan_provision produced two actions with the same id ({}) — \
             refusing to hand back an ambiguous plan",
            w[0]
        );
    }
    Ok(())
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
                    || verb.starts_with("head-"),
                "{service} {verb} is not a read-only verb"
            );
        }
    }

    // ── generic helpers ────────────────────────────────────────────────────

    #[test]
    fn create_or_reuse_creates_when_absent_and_reuses_when_present() {
        let created = create_or_reuse("s3", "id".into(), false, "thing");
        assert_eq!(created.verb, Verb::Create);
        let reused = create_or_reuse("s3", "id".into(), true, "thing");
        assert_eq!(reused.verb, Verb::Reuse);
    }

    #[test]
    fn create_update_or_reuse_covers_all_three_states() {
        assert_eq!(
            create_update_or_reuse("s3", "id".into(), false, false, "x").verb,
            Verb::Create
        );
        assert_eq!(
            create_update_or_reuse("s3", "id".into(), true, false, "x").verb,
            Verb::Update
        );
        assert_eq!(
            create_update_or_reuse("s3", "id".into(), true, true, "x").verb,
            Verb::Reuse
        );
    }

    // ── S3 bucket ──────────────────────────────────────────────────────────

    #[test]
    fn bucket_action_create_vs_reuse() {
        assert_eq!(derive_bucket_action("b", false).verb, Verb::Create);
        assert_eq!(derive_bucket_action("b", true).verb, Verb::Reuse);
    }

    // ── public access block ───────────────────────────────────────────────

    #[test]
    fn pab_absent_is_create() {
        let a = derive_pab_action("b", None);
        assert_eq!(a.verb, Verb::Create);
    }

    #[test]
    fn pab_all_true_is_reuse() {
        let current = json!({"PublicAccessBlockConfiguration": {
            "BlockPublicAcls": true, "IgnorePublicAcls": true,
            "BlockPublicPolicy": true, "RestrictPublicBuckets": true
        }});
        let a = derive_pab_action("b", Some(&current));
        assert_eq!(a.verb, Verb::Reuse);
    }

    #[test]
    fn pab_partially_off_is_update() {
        let current = json!({"PublicAccessBlockConfiguration": {
            "BlockPublicAcls": true, "IgnorePublicAcls": true,
            "BlockPublicPolicy": false, "RestrictPublicBuckets": true
        }});
        let a = derive_pab_action("b", Some(&current));
        assert_eq!(a.verb, Verb::Update);
    }

    // ── lifecycle ──────────────────────────────────────────────────────────

    #[test]
    fn lifecycle_absent_is_create() {
        assert_eq!(derive_lifecycle_action("b", None, 30).verb, Verb::Create);
    }

    #[test]
    fn lifecycle_matching_days_is_reuse() {
        let current = json!({"Rules": [
            {"ID": "dove-expire", "Status": "Enabled", "Expiration": {"Days": 30}}
        ]});
        assert_eq!(
            derive_lifecycle_action("b", Some(&current), 30).verb,
            Verb::Reuse
        );
    }

    #[test]
    fn lifecycle_wrong_days_is_update() {
        let current = json!({"Rules": [
            {"ID": "dove-expire", "Status": "Enabled", "Expiration": {"Days": 7}}
        ]});
        assert_eq!(
            derive_lifecycle_action("b", Some(&current), 30).verb,
            Verb::Update
        );
    }

    #[test]
    fn lifecycle_disabled_rule_is_update() {
        let current = json!({"Rules": [
            {"ID": "dove-expire", "Status": "Disabled", "Expiration": {"Days": 30}}
        ]});
        assert_eq!(
            derive_lifecycle_action("b", Some(&current), 30).verb,
            Verb::Update
        );
    }

    #[test]
    fn lifecycle_with_only_unrelated_rules_is_update_not_create() {
        // A lifecycle configuration already exists (so `present` is true) —
        // it just doesn't have our "dove-expire" rule, so `apply`'s
        // put-bucket-lifecycle-configuration call is a real Update to a
        // configuration that's already there, not a from-scratch Create.
        let current = json!({"Rules": [
            {"ID": "someone-elses-rule", "Status": "Enabled", "Expiration": {"Days": 30}}
        ]});
        assert_eq!(
            derive_lifecycle_action("b", Some(&current), 30).verb,
            Verb::Update
        );
    }

    // ── CORS ───────────────────────────────────────────────────────────────

    #[test]
    fn cors_absent_is_create() {
        assert_eq!(derive_cors_action("b", None).verb, Verb::Create);
    }

    #[test]
    fn cors_get_and_post_from_any_origin_is_reuse() {
        let current = json!({"CORSRules": [
            {"AllowedOrigins": ["*"], "AllowedMethods": ["GET", "POST"]}
        ]});
        assert_eq!(derive_cors_action("b", Some(&current)).verb, Verb::Reuse);
    }

    #[test]
    fn cors_missing_post_is_update() {
        let current = json!({"CORSRules": [
            {"AllowedOrigins": ["*"], "AllowedMethods": ["GET"]}
        ]});
        assert_eq!(derive_cors_action("b", Some(&current)).verb, Verb::Update);
    }

    // ── IAM user ───────────────────────────────────────────────────────────

    #[test]
    fn iam_user_create_vs_reuse() {
        assert_eq!(derive_iam_user_action("b", false).verb, Verb::Create);
        assert_eq!(derive_iam_user_action("b", true).verb, Verb::Reuse);
    }

    // ── IAM policies (real generators, exercised end-to-end) ────────────────

    #[test]
    fn user_policy_absent_is_create() {
        let a = derive_policy_action(
            "iam",
            "id".into(),
            None,
            &super::super::share_policy("b"),
            "x",
        )
        .unwrap();
        assert_eq!(a.verb, Verb::Create);
    }

    #[test]
    fn user_policy_matching_the_real_generator_is_reuse() {
        let expected = super::super::share_policy("dove-shares-example");
        let current: Value = serde_json::from_str(&expected).unwrap();
        let a = derive_policy_action("iam", "id".into(), Some(&current), &expected, "x").unwrap();
        assert_eq!(a.verb, Verb::Reuse);
    }

    #[test]
    fn user_policy_from_simple_tier_needs_update_to_full_tier() {
        // A live simple-tier policy (no DynamoDB grant) compared against the
        // full-tier expected policy — this is exactly what a `provision full`
        // re-plan on a simple-tier account should show as an Update.
        let simple_live: Value =
            serde_json::from_str(&super::super::share_policy("dove-shares-example")).unwrap();
        let full_expected = super::super::share_policy_full(
            "dove-shares-example",
            "us-east-1",
            "123",
            "dove-shares-example",
        );
        let a = derive_policy_action("iam", "id".into(), Some(&simple_live), &full_expected, "x")
            .unwrap();
        assert_eq!(a.verb, Verb::Update);
    }

    #[test]
    fn gate_role_policy_matching_the_real_generator_is_reuse() {
        let expected = super::super::gate_role_policy("123", "us-east-1", "t", "b");
        let current: Value = serde_json::from_str(&expected).unwrap();
        let a = derive_policy_action("iam", "id".into(), Some(&current), &expected, "x").unwrap();
        assert_eq!(a.verb, Verb::Reuse);
    }

    #[test]
    fn gate_role_policy_scoped_to_a_different_bucket_is_update() {
        // A live policy generated for a different bucket than the one this
        // plan targets — catches an argument-order slip at the
        // `derive_policy_action` call site in `plan_provision` (the
        // gate-role policy call was previously only exercised via the
        // matching/Reuse case above).
        let expected = super::super::gate_role_policy("123", "us-east-1", "t", "b");
        let drifted = super::super::gate_role_policy("123", "us-east-1", "t", "other-bucket");
        let current: Value = serde_json::from_str(&drifted).unwrap();
        let a = derive_policy_action("iam", "id".into(), Some(&current), &expected, "x").unwrap();
        assert_eq!(a.verb, Verb::Update);
    }

    #[test]
    fn breaker_role_policy_matching_the_real_generator_is_reuse() {
        let expected = breaker::kill_policy("arn:aws:lambda:us-east-1:123:function:g", "123");
        let current: Value = serde_json::from_str(&expected).unwrap();
        let a = derive_policy_action("iam", "id".into(), Some(&current), &expected, "x").unwrap();
        assert_eq!(a.verb, Verb::Reuse);
    }

    #[test]
    fn breaker_role_policy_scoped_to_a_different_function_is_update() {
        let expected = breaker::kill_policy("arn:aws:lambda:us-east-1:123:function:g", "123");
        let drifted = breaker::kill_policy("arn:aws:lambda:us-east-1:123:function:other", "123");
        let current: Value = serde_json::from_str(&drifted).unwrap();
        let a = derive_policy_action("iam", "id".into(), Some(&current), &expected, "x").unwrap();
        assert_eq!(a.verb, Verb::Update);
    }

    // ── DynamoDB table + TTL ───────────────────────────────────────────────

    #[test]
    fn dynamo_table_absent_is_create() {
        assert_eq!(
            derive_dynamo_table_action("t", None, None).verb,
            Verb::Create
        );
    }

    #[test]
    fn dynamo_table_active_with_ttl_enabled_is_reuse() {
        let describe = json!({"Table": {"TableStatus": "ACTIVE"}});
        let ttl = json!({"TimeToLiveDescription": {
            "TimeToLiveStatus": "ENABLED", "AttributeName": "expires_at"
        }});
        let a = derive_dynamo_table_action("t", Some(&describe), Some(&ttl));
        assert_eq!(a.verb, Verb::Reuse);
    }

    #[test]
    fn dynamo_table_active_without_ttl_is_update() {
        let describe = json!({"Table": {"TableStatus": "ACTIVE"}});
        let ttl = json!({"TimeToLiveDescription": {"TimeToLiveStatus": "DISABLED"}});
        let a = derive_dynamo_table_action("t", Some(&describe), Some(&ttl));
        assert_eq!(a.verb, Verb::Update);
    }

    #[test]
    fn dynamo_table_deleting_is_treated_as_absent() {
        let describe = json!({"Table": {"TableStatus": "DELETING"}});
        let a = derive_dynamo_table_action("t", Some(&describe), None);
        assert_eq!(a.verb, Verb::Create);
    }

    // ── SSM gate secret ────────────────────────────────────────────────────

    #[test]
    fn ssm_param_create_vs_reuse() {
        assert_eq!(derive_ssm_param_action("/p", false).verb, Verb::Create);
        assert_eq!(derive_ssm_param_action("/p", true).verb, Verb::Reuse);
    }

    // ── Lambda functions ───────────────────────────────────────────────────

    fn lambda_json(runtime: &str, handler: &str, vars: Value) -> Value {
        json!({"Configuration": {
            "Runtime": runtime, "Handler": handler,
            "Environment": {"Variables": vars}
        }})
    }

    #[test]
    fn lambda_absent_is_create() {
        let a = derive_lambda_action("f", None, "python3.12", "h", &[]);
        assert_eq!(a.verb, Verb::Create);
    }

    #[test]
    fn lambda_matching_config_is_reuse() {
        let current = lambda_json("python3.12", "h", json!({"BUCKET": "b", "TABLE": "t"}));
        let a = derive_lambda_action(
            "f",
            Some(&current),
            "python3.12",
            "h",
            &[("BUCKET", "b"), ("TABLE", "t")],
        );
        assert_eq!(a.verb, Verb::Reuse);
    }

    #[test]
    fn lambda_wrong_env_var_is_update() {
        let current = lambda_json("python3.12", "h", json!({"BUCKET": "old-bucket"}));
        let a = derive_lambda_action("f", Some(&current), "python3.12", "h", &[("BUCKET", "b")]);
        assert_eq!(a.verb, Verb::Update);
    }

    #[test]
    fn lambda_wrong_runtime_is_update() {
        let current = lambda_json("python3.9", "h", json!({}));
        let a = derive_lambda_action("f", Some(&current), "python3.12", "h", &[]);
        assert_eq!(a.verb, Verb::Update);
    }

    // ── API Gateway ────────────────────────────────────────────────────────

    #[test]
    fn apigw_absent_is_create() {
        assert_eq!(derive_apigw_action("n", None, None).verb, Verb::Create);
    }

    #[test]
    fn apigw_correct_throttle_is_reuse() {
        let stage = json!({"DefaultRouteSettings": {
            "ThrottlingBurstLimit": 50, "ThrottlingRateLimit": 25.0
        }});
        let a = derive_apigw_action("n", Some("id"), Some(&stage));
        assert_eq!(a.verb, Verb::Reuse);
    }

    #[test]
    fn apigw_wrong_throttle_is_update() {
        let stage = json!({"DefaultRouteSettings": {
            "ThrottlingBurstLimit": 1000, "ThrottlingRateLimit": 1000.0
        }});
        let a = derive_apigw_action("n", Some("id"), Some(&stage));
        assert_eq!(a.verb, Verb::Update);
    }

    // ── CloudFront distribution ────────────────────────────────────────────

    #[test]
    fn cloudfront_distribution_no_existing_id_is_create_with_no_risk() {
        let (action, risk) = derive_cloudfront_distribution_action(None, None, None);
        assert_eq!(action.verb, Verb::Create);
        assert!(!action.irreversible);
        assert!(risk.is_none());
    }

    #[test]
    fn cloudfront_distribution_stale_id_is_create() {
        let (action, risk) = derive_cloudfront_distribution_action(Some("E123"), None, None);
        assert_eq!(action.verb, Verb::Create);
        assert!(risk.is_none());
        assert!(action.id.contains("E123"));
    }

    fn distribution_with_request_behaviors(has_post: bool, has_r: bool) -> Value {
        let methods = if has_post {
            json!(["GET", "HEAD", "POST"])
        } else {
            json!(["GET", "HEAD"])
        };
        let behaviors = if has_r {
            json!([{"PathPattern": "/r/*"}])
        } else {
            json!([])
        };
        json!({
            "DefaultCacheBehavior": {"AllowedMethods": {"Items": methods}},
            "CacheBehaviors": {"Items": behaviors}
        })
    }

    #[test]
    fn cloudfront_distribution_already_correct_is_reuse_no_risk() {
        let cfg = distribution_with_request_behaviors(true, true);
        let (action, risk) = derive_cloudfront_distribution_action(Some("E123"), Some(&cfg), None);
        assert_eq!(action.verb, Verb::Reuse);
        assert!(!action.irreversible);
        assert!(risk.is_none());
    }

    #[test]
    fn cloudfront_distribution_missing_post_is_update_irreversible_with_risk() {
        let cfg = distribution_with_request_behaviors(false, true);
        let (action, risk) = derive_cloudfront_distribution_action(
            Some("E123"),
            Some(&cfg),
            Some("share.example.com"),
        );
        assert_eq!(action.verb, Verb::Update);
        assert!(action.irreversible);
        let risk = risk.expect("update must carry a risk");
        assert!(risk.contains("share.example.com"));
        assert!(risk.contains("live"));
    }

    #[test]
    fn cloudfront_distribution_missing_r_behavior_is_update() {
        let cfg = distribution_with_request_behaviors(true, false);
        let (action, _risk) = derive_cloudfront_distribution_action(Some("E123"), Some(&cfg), None);
        assert_eq!(action.verb, Verb::Update);
    }

    #[test]
    fn cloudfront_distribution_risk_falls_back_to_the_id_without_a_domain_hint() {
        let cfg = distribution_with_request_behaviors(false, false);
        let (_action, risk) = derive_cloudfront_distribution_action(Some("E123"), Some(&cfg), None);
        assert!(risk.unwrap().contains("E123"));
    }

    // ── CloudWatch alarm ───────────────────────────────────────────────────

    fn alarm_json(threshold: f64, function: &str, topic_arn: &str) -> Value {
        json!({
            "Namespace": "AWS/Lambda", "MetricName": "Invocations", "Statistic": "Sum",
            "Period": 300, "EvaluationPeriods": 1, "Threshold": threshold,
            "ComparisonOperator": "GreaterThanThreshold",
            "TreatMissingData": "notBreaching",
            "Dimensions": [{"Name": "FunctionName", "Value": function}],
            "AlarmActions": [topic_arn]
        })
    }

    #[test]
    fn alarm_absent_is_create() {
        let a = derive_cloudwatch_alarm_action("n", None, "g", "arn:topic");
        assert_eq!(a.verb, Verb::Create);
    }

    #[test]
    fn alarm_matching_is_reuse() {
        let current = alarm_json(5000.0, "g", "arn:topic");
        let a = derive_cloudwatch_alarm_action("n", Some(&current), "g", "arn:topic");
        assert_eq!(a.verb, Verb::Reuse);
    }

    #[test]
    fn alarm_wrong_threshold_is_update() {
        let current = alarm_json(50000.0, "g", "arn:topic");
        let a = derive_cloudwatch_alarm_action("n", Some(&current), "g", "arn:topic");
        assert_eq!(a.verb, Verb::Update);
    }

    #[test]
    fn alarm_scoped_to_a_different_function_is_update() {
        let current = alarm_json(5000.0, "some-other-function", "arn:topic");
        let a = derive_cloudwatch_alarm_action("n", Some(&current), "g", "arn:topic");
        assert_eq!(a.verb, Verb::Update);
    }

    #[test]
    fn alarm_wrong_treat_missing_data_is_update() {
        // Identical to the matching case except TreatMissingData — real drift
        // (a reused alarm could spuriously breach in a quiet period), and
        // easy to miss since it doesn't show up in any of the other fields.
        let mut current = alarm_json(5000.0, "g", "arn:topic");
        current["TreatMissingData"] = json!("breaching");
        let a = derive_cloudwatch_alarm_action("n", Some(&current), "g", "arn:topic");
        assert_eq!(a.verb, Verb::Update);
    }

    #[test]
    fn alarm_missing_treat_missing_data_is_update() {
        let mut current = alarm_json(5000.0, "g", "arn:topic");
        current.as_object_mut().unwrap().remove("TreatMissingData");
        let a = derive_cloudwatch_alarm_action("n", Some(&current), "g", "arn:topic");
        assert_eq!(a.verb, Verb::Update);
    }

    // ── id-uniqueness invariant ────────────────────────────────────────────

    fn action(id: &str) -> ResourceAction {
        ResourceAction {
            service: "s3".to_string(),
            id: id.to_string(),
            verb: Verb::Create,
            detail: String::new(),
            irreversible: false,
        }
    }

    #[test]
    fn unique_ids_pass() {
        let actions = vec![action("a"), action("b"), action("c")];
        assert!(assert_unique_action_ids(&actions).is_ok());
    }

    #[test]
    fn duplicate_ids_are_refused() {
        let actions = vec![action("a"), action("b"), action("a")];
        let err = assert_unique_action_ids(&actions).unwrap_err();
        assert!(err.to_string().contains('a'));
    }
}
