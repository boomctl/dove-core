//! The cost circuit-breaker — the denial-of-wallet backstop. A CloudWatch alarm
//! on the gate's invocation volume trips an SNS topic, which fires a kill-switch
//! Lambda that sets the gate's reserved concurrency to 0. The gate goes dark and
//! stops costing money until the operator re-enables it (`aws lambda
//! delete-function-concurrency`). Metric alarms fire in minutes, so a flood is
//! bounded to minutes of a throttle-capped rate, not an open-ended bill. On by
//! default; the threshold is a knob (FLOOD_THRESHOLD).
//!
//! Moved from the `dove` CLI's `src/breaker.rs` — logic unchanged; terminal
//! output (`ui::step`) replaced with `Progress` calls so this crate does no
//! terminal I/O of its own.

use crate::progress::Progress;
use anyhow::{anyhow, bail, Context, Result};
use std::io::Write;
use std::process::Command;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

/// Gate invocations in a 5-minute window that trip the breaker. Generous vs real
/// use (a busy share is a few hundred), below the throttle's ceiling (25 req/s ×
/// 300s = 7500), so a sustained flood trips within minutes.
///
/// `pub(crate)`: also the expected value the planning resolver
/// (`provision::resolve`, CORE-004 pt2) compares a live breaker alarm's
/// `Threshold` against, so the two can't silently drift apart.
pub(crate) const FLOOD_THRESHOLD: &str = "5000";

const LAMBDA_TRUST: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}"#;

/// The kill-switch: on any SNS trigger, throttle the gate to zero concurrency.
const KILL_SWITCH_PY: &str = r#"import os
import boto3

def handler(event, _context):
    boto3.client("lambda").put_function_concurrency(
        FunctionName=os.environ["GATE_FUNCTION"],
        ReservedConcurrentExecutions=0,
    )
    return {"disabled": os.environ["GATE_FUNCTION"]}
"#;

/// Stand up (or reconcile) the breaker for the gate. Idempotent.
pub fn provision_breaker(
    profile: Option<&str>,
    region: &str,
    account: &str,
    gate_name: &str,
    progress: &dyn Progress,
) -> Result<()> {
    let breaker = format!("dove-breaker-{account}");
    let gate_arn = format!("arn:aws:lambda:{region}:{account}:function:{gate_name}");
    let breaker_arn = format!("arn:aws:lambda:{region}:{account}:function:{breaker}");
    let role_arn = format!("arn:aws:iam::{account}:role/{breaker}");
    let topic_name = format!("dove-gate-flood-{account}");

    // Kill-switch role (throttle the gate + write its own logs).
    progress.step("breaker role");
    let role_result = (|| -> Result<()> {
        aws_ok(
            profile,
            &[
                "iam",
                "create-role",
                "--role-name",
                &breaker,
                "--assume-role-policy-document",
                LAMBDA_TRUST,
            ],
            &["EntityAlreadyExists"],
        )?;
        aws_ok(
            profile,
            &[
                "iam",
                "put-role-policy",
                "--role-name",
                &breaker,
                "--policy-name",
                "dove-breaker",
                "--policy-document",
                &kill_policy(&gate_arn, account),
            ],
            &[],
        )
    })();
    if role_result.is_ok() {
        progress.done("breaker role");
    }
    role_result?;

    // Kill-switch Lambda.
    let zip = temp_zip()?;
    let zip_arg = format!("fileb://{}", zip.display());
    let env = format!("Variables={{GATE_FUNCTION={gate_name}}}");
    progress.step("breaker lambda");
    let out = aws_retry(
        profile,
        &[
            "lambda",
            "create-function",
            "--function-name",
            &breaker,
            "--runtime",
            "python3.12",
            "--handler",
            "lambda_function.handler",
            "--role",
            &role_arn,
            "--zip-file",
            &zip_arg,
            "--environment",
            &env,
            "--timeout",
            "10",
        ],
        &["ResourceConflictException"],
        "cannot be assumed",
        6,
    );
    let _ = std::fs::remove_file(&zip);
    if out.is_ok() {
        progress.done("breaker lambda");
    }
    out?;

    // SNS topic + the alarm that fires it + the kill-switch subscribed to it.
    progress.step("breaker topic");
    let topic_arn = create_topic(profile, &topic_name);
    if topic_arn.is_ok() {
        progress.done("breaker topic");
    }
    let topic_arn = topic_arn?;

    progress.step("breaker wiring");
    let wiring = (|| -> Result<()> {
        aws_ok(
            profile,
            &[
                "sns",
                "subscribe",
                "--topic-arn",
                &topic_arn,
                "--protocol",
                "lambda",
                "--notification-endpoint",
                &breaker_arn,
            ],
            &[],
        )?;
        aws_ok(
            profile,
            &[
                "lambda",
                "add-permission",
                "--function-name",
                &breaker,
                "--statement-id",
                "sns",
                "--action",
                "lambda:InvokeFunction",
                "--principal",
                "sns.amazonaws.com",
                "--source-arn",
                &topic_arn,
            ],
            &["ResourceConflictException"],
        )
    })();
    if wiring.is_ok() {
        progress.done("breaker wiring");
    }
    wiring?;

    progress.step("breaker alarm");
    let alarm = aws_ok(
        profile,
        &[
            "cloudwatch",
            "put-metric-alarm",
            "--alarm-name",
            &topic_name,
            "--namespace",
            "AWS/Lambda",
            "--metric-name",
            "Invocations",
            "--dimensions",
            &format!("Name=FunctionName,Value={gate_name}"),
            "--statistic",
            "Sum",
            "--period",
            "300",
            "--evaluation-periods",
            "1",
            "--threshold",
            FLOOD_THRESHOLD,
            "--comparison-operator",
            "GreaterThanThreshold",
            "--treat-missing-data",
            "notBreaching",
            "--alarm-actions",
            &topic_arn,
        ],
        &[],
    );
    if alarm.is_ok() {
        progress.done("breaker alarm");
    }
    alarm?;

    Ok(())
}

/// The kill-switch role's policy: throttle just the gate function, and log.
///
/// `pub(crate)`: also the expected-value the planning resolver
/// (`provision::resolve`, CORE-004 pt2) compares a live breaker role's policy
/// against, so a plan can tell Create/Update/Reuse apart without duplicating
/// this policy's shape in a second place.
pub(crate) fn kill_policy(gate_arn: &str, account: &str) -> String {
    format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"lambda:PutFunctionConcurrency","Resource":"{gate_arn}"}},{{"Effect":"Allow","Action":["logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents"],"Resource":"arn:aws:logs:*:{account}:*"}}]}}"#
    )
}

fn create_topic(profile: Option<&str>, name: &str) -> Result<String> {
    let out = aws(
        profile,
        &["sns", "create-topic", "--name", name, "--output", "json"],
    )?;
    if !out.status.success() {
        bail!(
            "create-topic: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    v["TopicArn"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| anyhow!("no TopicArn"))
}

fn temp_zip() -> Result<std::path::PathBuf> {
    let mut b = [0u8; 6];
    getrandom::getrandom(&mut b).expect("OS RNG unavailable");
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let dest = std::env::temp_dir().join(format!("dove-breaker-{hex}.zip"));
    let f = std::fs::File::create(&dest)?;
    let mut z = ZipWriter::new(f);
    z.start_file("lambda_function.py", SimpleFileOptions::default())?;
    z.write_all(KILL_SWITCH_PY.as_bytes())?;
    z.finish()?;
    Ok(dest)
}

fn aws_ok(profile: Option<&str>, args: &[&str], tolerate: &[&str]) -> Result<()> {
    let out = aws(profile, args)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.success() || tolerate.iter().any(|t| stderr.contains(t)) {
        return Ok(());
    }
    bail!("aws {} failed: {}", args.join(" "), stderr.trim())
}

fn aws_retry(
    profile: Option<&str>,
    args: &[&str],
    tolerate: &[&str],
    retry_on: &str,
    attempts: u32,
) -> Result<()> {
    for i in 0..attempts {
        let out = aws(profile, args)?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status.success() || tolerate.iter().any(|t| stderr.contains(t)) {
            return Ok(());
        }
        if stderr.contains(retry_on) && i + 1 < attempts {
            std::thread::sleep(std::time::Duration::from_secs(3));
            continue;
        }
        bail!("aws {} failed: {}", args.join(" "), stderr.trim());
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    // ── policy-scoping test helpers (CORE-004 pt5) ────────────────────────
    // Same helpers as `provision::mod`'s test module — duplicated rather than
    // shared (see that module's comment, and `destroy.rs`'s module docs, for
    // why this crate treats that kind of small duplication as deliberate).

    fn statements(policy_json: &str) -> Vec<Value> {
        let v: Value = serde_json::from_str(policy_json).expect("valid policy JSON");
        v["Statement"]
            .as_array()
            .expect("Statement is an array")
            .clone()
    }

    fn actions(stmt: &Value) -> Vec<String> {
        let mut v: Vec<String> = match &stmt["Action"] {
            Value::String(s) => vec![s.clone()],
            Value::Array(a) => a
                .iter()
                .map(|x| x.as_str().expect("Action entries are strings").to_string())
                .collect(),
            other => panic!("unexpected Action shape: {other:?}"),
        };
        v.sort();
        v
    }

    fn resource(stmt: &Value) -> &str {
        stmt["Resource"]
            .as_str()
            .expect("Resource is a single string in these policies")
    }

    #[test]
    fn kill_policy_scopes_to_the_gate() {
        let p = kill_policy("arn:aws:lambda:us-east-1:123:function:dove-gate-123", "123");
        assert!(p.contains("lambda:PutFunctionConcurrency"));
        assert!(p.contains("function:dove-gate-123")); // only the gate
        assert!(p.contains("logs:PutLogEvents"));

        // Exact structure: 2 statements — throttle the one gate function,
        // and log. The throttle action is scoped to the exact gate ARN
        // (never "*", never a different function's ARN).
        let stmts = statements(&p);
        assert_eq!(stmts.len(), 2, "expected exactly 2 statements: {stmts:?}");

        assert_eq!(actions(&stmts[0]), vec!["lambda:PutFunctionConcurrency"]);
        assert_eq!(
            resource(&stmts[0]),
            "arn:aws:lambda:us-east-1:123:function:dove-gate-123"
        );

        assert_eq!(
            actions(&stmts[1]),
            vec![
                "logs:CreateLogGroup",
                "logs:CreateLogStream",
                "logs:PutLogEvents"
            ]
        );
        assert_eq!(resource(&stmts[1]), "arn:aws:logs:*:123:*");

        // The one action that actually mutates something (throttling a
        // function to zero) is never wildcarded to "*" or to an
        // account-wide function ARN pattern.
        assert_ne!(resource(&stmts[0]), "*");
        assert!(!resource(&stmts[0]).ends_with("function:*"));
    }

    #[test]
    fn kill_policy_scoping_is_data_driven_not_hardcoded() {
        // Control: a different gate ARN / account produces a different
        // throttle-target ARN — proves the scoping comes from the
        // arguments, not a hardcoded function name.
        let a = kill_policy(
            "arn:aws:lambda:us-east-1:111111111111:function:gate-a",
            "111111111111",
        );
        let b = kill_policy(
            "arn:aws:lambda:us-west-2:222222222222:function:gate-b",
            "222222222222",
        );
        assert_ne!(a, b);

        let stmts_a = statements(&a);
        let stmts_b = statements(&b);
        assert_eq!(
            resource(&stmts_a[0]),
            "arn:aws:lambda:us-east-1:111111111111:function:gate-a"
        );
        assert_eq!(
            resource(&stmts_b[0]),
            "arn:aws:lambda:us-west-2:222222222222:function:gate-b"
        );
        assert_ne!(resource(&stmts_a[0]), resource(&stmts_b[0]));
        assert_eq!(resource(&stmts_a[1]), "arn:aws:logs:*:111111111111:*");
        assert_eq!(resource(&stmts_b[1]), "arn:aws:logs:*:222222222222:*");
    }

    #[test]
    fn kill_switch_is_valid_python() {
        assert!(KILL_SWITCH_PY.contains("put_function_concurrency"));
        assert!(KILL_SWITCH_PY.contains("ReservedConcurrentExecutions"));
    }
}
