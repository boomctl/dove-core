//! CloudFront in front of the gate's API Gateway. It gives the gate a stable
//! `*.cloudfront.net` domain (and, via `dove domain add`, a custom one), a place
//! to attach caching/WAF later, and the perpetual free tier. The origin is the
//! HTTP API — a plain public HTTPS origin, no signing needed.
//!
//! Moved from the `dove` CLI's `src/cloudfront.rs` — logic unchanged; terminal
//! output (`ui::step`) replaced with `Progress` calls so this crate does no
//! terminal I/O of its own.

use crate::progress::Progress;
use anyhow::{anyhow, bail, Context, Result};
use std::process::Command;

// AWS-managed CloudFront policies.
const CACHE_DISABLED: &str = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad";
const CACHING_OPTIMIZED: &str = "658327ea-f89d-4fab-a63d-7e88639e58f6";
// "AllViewerExceptHostHeader": forward everything except Host, so CloudFront
// sends the origin's own host — required for an API Gateway origin to route.
const ALL_VIEWER_EXCEPT_HOST: &str = "b689b0a8-53d0-40ab-baf2-68738e2966ac";

/// A CloudFront Function that collapses every `/d/*` (and `/r/*`) to one path
/// each, so all share pages — and all request-upload pages — share a single
/// cache entry apiece: the decryptor page is byte-identical for every share, and
/// the upload page is byte-identical for every request (both ids are read
/// client-side), so a flood of `/d/<random>` or `/r/<random>` becomes cache hits
/// instead of Lambda invocations. Rewrites the *origin* path only; the browser
/// URL is unchanged, so the page still reads the real id.
const PAGE_REWRITE_JS: &str = r#"function handler(event) {
    var req = event.request;
    if (req.uri.startsWith('/d/')) { req.uri = '/d/p'; }
    if (req.uri.startsWith('/r/')) { req.uri = '/r/p'; }
    return req;
}
"#;

/// What a fronted gate resolves to.
pub struct Front {
    pub distribution_id: String,
    pub domain: String,
}

/// Stand up (or reuse) the CloudFront distribution over the gate's API Gateway
/// origin. Returns the distribution id + its `*.cloudfront.net` domain.
pub fn front_gate(
    profile: Option<&str>,
    account: &str,
    origin_host: &str,
    existing_distribution: Option<&str>,
    progress: &dyn Progress,
) -> Result<Front> {
    if let Some(dist_id) = existing_distribution {
        // Surgical merge, mirroring `add_alias`: fetch the CURRENT config and
        // modify ONLY the default behavior's methods + the `/r/*` behavior,
        // preserving everything else. A wholesale `update-distribution` with
        // `distribution_config` would emit `CloudFrontDefaultCertificate:true`
        // with no aliases and STRIP the custom domain (share.example.com) + ACM cert
        // that `add_alias` attached.
        //
        // Probed before announcing the "reuse" step: a saved distribution id
        // that no longer resolves to a live distribution (NoSuchDistribution)
        // falls through to the create path below, which announces its own
        // step()/done() pair — announcing "cloudfront (reuse)" up front would
        // leave it dangling (never `done`) on that fallback.
        let out = aws(
            profile,
            &[
                "cloudfront",
                "get-distribution-config",
                "--id",
                dist_id,
                "--output",
                "json",
            ],
        )?;
        if out.status.success() {
            progress.step("cloudfront (reuse)");
            // A re-provision must apply the request feature's CloudFront changes to
            // an ALREADY-LIVE distribution (default behavior allows POST for the
            // upload finalize; the `/r/*` behavior). These live only in
            // `distribution_config` (the CREATE path), so without this a re-provision
            // never delivers them to an existing distribution.
            //
            // Ensure the page-rewrite function exists (create-or-skip; deterministic
            // ARN). We deliberately do NOT update its code here: the shared `/d/`
            // rewrite fn is left untouched, so an existing distribution's `/r/*` may
            // not yet collapse to a single cache entry — that `/r/` collapse is a
            // deferred optimization, not a correctness requirement.
            let page_fn_arn = ensure_page_function(profile, account)?;

            let v: serde_json::Value = serde_json::from_slice(&out.stdout)?;
            let etag = v["ETag"]
                .as_str()
                .ok_or_else(|| anyhow!("no ETag"))?
                .to_string();
            let mut cfg = v["DistributionConfig"].clone();
            merge_request_behaviors(&mut cfg, &page_fn_arn);
            // A re-provision can follow a `destroy` that deleted the gate API
            // (retaining the distribution): the new `apply_provision` mints a
            // brand-new API Gateway with a brand-new `execute-api` hostname.
            // Without repointing the origin here, the distribution keeps
            // forwarding to the now-dead old origin and every request 502s.
            set_origin_host(&mut cfg, origin_host);

            let tmp = std::env::temp_dir().join(format!("dove-dist-{dist_id}.json"));
            std::fs::write(&tmp, cfg.to_string())?;
            let cfg_arg = format!("file://{}", tmp.display());
            let update_out = aws(
                profile,
                &[
                    "cloudfront",
                    "update-distribution",
                    "--id",
                    dist_id,
                    "--distribution-config",
                    &cfg_arg,
                    "--if-match",
                    &etag,
                    "--output",
                    "json",
                ],
            );
            let _ = std::fs::remove_file(&tmp);
            let update_out = update_out?;
            if !update_out.status.success() {
                bail!(
                    "update-distribution: {}",
                    String::from_utf8_lossy(&update_out.stderr).trim()
                );
            }

            let domain = distribution_domain(profile, dist_id)?;
            progress.done("cloudfront (reuse)");
            return Ok(Front {
                distribution_id: dist_id.to_string(),
                domain,
            });
        }

        let stderr = String::from_utf8_lossy(&out.stderr);
        if !is_no_such_distribution(&stderr) {
            // A permissions, throttling, or network failure — must still
            // error rather than be silently treated as "go create a new
            // one".
            bail!("get-distribution-config: {}", stderr.trim());
        }
        // The saved distribution id no longer resolves to a live distribution
        // (deleted out-of-band since it was recorded). `plan_provision`
        // already plans Create for exactly this case (see
        // `derive_cloudfront_distribution_action` in `resolve.rs`); fall
        // through to the same create path used when there was no saved id at
        // all, rather than failing the apply.
    }
    // The page cache-key rewrite function must exist before the distribution
    // references it.
    progress.step("page cache function");
    let fn_arn = ensure_page_function(profile, account);
    if fn_arn.is_ok() {
        progress.done("page cache function");
    }
    let fn_arn = fn_arn?;

    progress.step("cloudfront distribution");
    let front = create_distribution(profile, origin_host, &fn_arn);
    if front.is_ok() {
        progress.done("cloudfront distribution");
    }
    front
}

/// Create + publish the page-rewrite CloudFront Function, reusing it by name.
/// Its ARN is deterministic per account.
fn ensure_page_function(profile: Option<&str>, account: &str) -> Result<String> {
    let arn = format!("arn:aws:cloudfront::{account}:function/dove-page-rewrite");
    let tmp = std::env::temp_dir().join("dove-page-rewrite.js");
    std::fs::write(&tmp, PAGE_REWRITE_JS)?;
    let code_arg = format!("fileb://{}", tmp.display());
    let out = aws(
        profile,
        &[
            "cloudfront",
            "create-function",
            "--name",
            "dove-page-rewrite",
            "--function-config",
            "Comment=dove page cache-key rewrite,Runtime=cloudfront-js-2.0",
            "--function-code",
            &code_arg,
            "--output",
            "json",
        ],
    );
    let _ = std::fs::remove_file(&tmp);
    let out = out?;
    if out.status.success() {
        let v: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        let etag = v["ETag"]
            .as_str()
            .ok_or_else(|| anyhow!("no ETag from create-function"))?;
        let pub_out = aws(
            profile,
            &[
                "cloudfront",
                "publish-function",
                "--name",
                "dove-page-rewrite",
                "--if-match",
                etag,
            ],
        )?;
        if !pub_out.status.success() {
            bail!(
                "publish-function: {}",
                String::from_utf8_lossy(&pub_out.stderr).trim()
            );
        }
    } else if !String::from_utf8_lossy(&out.stderr).contains("FunctionAlreadyExists") {
        bail!(
            "create-function: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(arn)
}

fn create_distribution(
    profile: Option<&str>,
    origin_host: &str,
    page_fn_arn: &str,
) -> Result<Front> {
    let caller_ref = format!("dove-{origin_host}");
    let config = distribution_config(&caller_ref, origin_host, page_fn_arn);
    let out = aws(
        profile,
        &[
            "cloudfront",
            "create-distribution",
            "--distribution-config",
            &config,
            "--output",
            "json",
        ],
    )?;
    if !out.status.success() {
        bail!(
            "create-distribution: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    Ok(Front {
        distribution_id: v["Distribution"]["Id"]
            .as_str()
            .ok_or_else(|| anyhow!("no distribution Id"))?
            .to_string(),
        domain: v["Distribution"]["DomainName"]
            .as_str()
            .ok_or_else(|| anyhow!("no distribution DomainName"))?
            .to_string(),
    })
}

/// Attach a custom domain (`domain`) with its ACM cert to an existing gate
/// distribution: add the alias + viewer certificate, preserving everything else.
pub fn add_alias(
    profile: Option<&str>,
    dist_id: &str,
    domain: &str,
    cert_arn: &str,
) -> Result<String> {
    let out = aws(
        profile,
        &[
            "cloudfront",
            "get-distribution-config",
            "--id",
            dist_id,
            "--output",
            "json",
        ],
    )?;
    if !out.status.success() {
        bail!(
            "get-distribution-config: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let etag = v["ETag"]
        .as_str()
        .ok_or_else(|| anyhow!("no ETag"))?
        .to_string();
    let mut cfg = v["DistributionConfig"].clone();
    cfg["Aliases"] = serde_json::json!({"Quantity": 1, "Items": [domain]});
    cfg["ViewerCertificate"] = serde_json::json!({
        "ACMCertificateArn": cert_arn,
        "SSLSupportMethod": "sni-only",
        "MinimumProtocolVersion": "TLSv1.2_2021",
        "CloudFrontDefaultCertificate": false,
    });
    let domain_name = cfg["DomainName"].as_str().unwrap_or_default().to_string();

    let tmp = std::env::temp_dir().join(format!("dove-dist-{dist_id}.json"));
    std::fs::write(&tmp, cfg.to_string())?;
    let cfg_arg = format!("file://{}", tmp.display());
    let out = aws(
        profile,
        &[
            "cloudfront",
            "update-distribution",
            "--id",
            dist_id,
            "--distribution-config",
            &cfg_arg,
            "--if-match",
            &etag,
            "--output",
            "json",
        ],
    );
    let _ = std::fs::remove_file(&tmp);
    if !out?.status.success() {
        bail!("update-distribution failed");
    }
    Ok(domain_name)
}

fn distribution_domain(profile: Option<&str>, dist_id: &str) -> Result<String> {
    let out = aws(
        profile,
        &[
            "cloudfront",
            "get-distribution",
            "--id",
            dist_id,
            "--output",
            "json",
        ],
    )?;
    if !out.status.success() {
        bail!(
            "get-distribution: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    v["Distribution"]["DomainName"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| anyhow!("no DomainName"))
}

// ── pure helpers ──────────────────────────────────────────────────────────

/// A cache behavior (all fields CloudFront requires) for a path pattern, with an
/// optional viewer-request function.
fn cache_behavior(path: &str, cache_policy: &str, fn_arn: Option<&str>) -> serde_json::Value {
    let fns = match fn_arn {
        Some(arn) => serde_json::json!({
            "Quantity": 1,
            "Items": [{"EventType": "viewer-request", "FunctionARN": arn}]
        }),
        None => serde_json::json!({"Quantity": 0}),
    };
    serde_json::json!({
        "PathPattern": path,
        "TargetOriginId": "gate",
        "ViewerProtocolPolicy": "redirect-to-https",
        "CachePolicyId": cache_policy,
        "Compress": true,
        "AllowedMethods": {
            "Quantity": 2, "Items": ["GET", "HEAD"],
            "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]}
        },
        "FunctionAssociations": fns,
        "SmoothStreaming": false,
        "FieldLevelEncryptionId": "",
        "LambdaFunctionAssociations": {"Quantity": 0},
        "TrustedSigners": {"Enabled": false, "Quantity": 0},
        "TrustedKeyGroups": {"Enabled": false, "Quantity": 0}
    })
}

/// Apply the request feature's two CloudFront changes to a `DistributionConfig`
/// value, **in place**, preserving everything else (Aliases, ViewerCertificate,
/// Origins, Comment, and any other cache behaviors). PURE — no I/O; the reuse
/// path in `front_gate` feeds it the LIVE fetched config so a re-provision
/// updates an existing distribution without stripping its custom domain/cert.
///
/// 1. The default behavior must allow POST — the request feature's upload
///    finalize, `POST {origin}/done/<id>`, is the only POST on the whole gate,
///    and CloudFront 403s any method outside `AllowedMethods` before it reaches
///    the origin. POST is never cached, though: `CachedMethods` stays GET/HEAD.
/// 2. A `/r/*` cache behavior (the request-agnostic upload page) is ensured,
///    carrying the page-rewrite function.
///
/// Idempotent: a second application adds no behavior and leaves `Quantity`
/// stable (it matches on `PathPattern == "/r/*"`).
fn merge_request_behaviors(config: &mut serde_json::Value, page_fn_arn: &str) {
    config["DefaultCacheBehavior"]["AllowedMethods"] = serde_json::json!({
        "Quantity": 7,
        "Items": ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"],
        "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]}
    });

    // A distribution with zero cache behaviors can come back as `{"Quantity":0}`
    // with no `Items`; normalize so there's always an array to append to.
    if !config["CacheBehaviors"]["Items"].is_array() {
        config["CacheBehaviors"] = serde_json::json!({"Quantity": 0, "Items": []});
    }
    let items = config["CacheBehaviors"]["Items"]
        .as_array_mut()
        .expect("CacheBehaviors.Items normalized to an array above");
    if !items.iter().any(|b| b["PathPattern"] == "/r/*") {
        items.push(cache_behavior("/r/*", CACHING_OPTIMIZED, Some(page_fn_arn)));
    }
    let len = items.len();
    config["CacheBehaviors"]["Quantity"] = serde_json::json!(len);
}

/// Repoint the gate origin's `DomainName` to `origin_host`, **in place**,
/// leaving everything else about the origin — and the rest of the
/// `DistributionConfig` — untouched. PURE — no I/O; the reuse path in
/// `front_gate` feeds it the LIVE fetched config alongside
/// `merge_request_behaviors` so a re-provision can repoint an existing
/// distribution at a freshly re-minted gate API without losing its custom
/// domain/cert.
///
/// dove's distribution has exactly one origin: the gate API, whose stable id
/// (`"gate"`, the same id every cache behavior's `TargetOriginId` references —
/// see `cache_behavior`) is looked up rather than assumed to be index 0, so
/// this can't accidentally repoint the wrong entry if the shape ever changes.
/// The `Id` itself, `CustomOriginConfig`, and everything else on the origin
/// are left exactly as fetched — only `DomainName` moves.
fn set_origin_host(config: &mut serde_json::Value, origin_host: &str) {
    const GATE_ORIGIN_ID: &str = "gate";
    if let Some(items) = config["Origins"]["Items"].as_array_mut() {
        for origin in items.iter_mut() {
            if origin["Id"] == GATE_ORIGIN_ID {
                origin["DomainName"] = serde_json::json!(origin_host);
            }
        }
    }
}

/// The distribution config JSON. The **default** behavior is the dynamic gate (no
/// caching, API Gateway origin). Three cached behaviors sit in front: `/d/*` (the
/// share-agnostic page) and `/r/*` (the request-agnostic upload page) — each
/// collapsed to one cache entry by the rewrite function — and `/og.png`; all three
/// are served from the edge, never invoking the Lambda. Default cert; a custom
/// domain is added later by `domain add`.
pub fn distribution_config(caller_ref: &str, origin_host: &str, page_fn_arn: &str) -> String {
    serde_json::json!({
        "CallerReference": caller_ref,
        "Comment": "dove gate",
        "Enabled": true,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "gate",
            "DomainName": origin_host,
            "CustomOriginConfig": {
                "HTTPPort": 80,
                "HTTPSPort": 443,
                "OriginProtocolPolicy": "https-only",
                "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]}
            }
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "gate",
            "ViewerProtocolPolicy": "redirect-to-https",
            // The request feature's ONLY POST is the upload finalize,
            // `POST {origin}/done/<id>` — CloudFront 403s any method not in
            // the default behavior's AllowedMethods before it ever reaches
            // the gate, so POST must be allowed here (never cached, though:
            // CachedMethods stays GET/HEAD).
            "AllowedMethods": {
                "Quantity": 7, "Items": ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"],
                "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]}
            },
            "CachePolicyId": CACHE_DISABLED,
            "OriginRequestPolicyId": ALL_VIEWER_EXCEPT_HOST,
            "Compress": true
        },
        "CacheBehaviors": {"Quantity": 3, "Items": [
            cache_behavior("/d/*", CACHING_OPTIMIZED, Some(page_fn_arn)),
            cache_behavior("/r/*", CACHING_OPTIMIZED, Some(page_fn_arn)),
            cache_behavior("/og.png", CACHING_OPTIMIZED, None)
        ]},
        "ViewerCertificate": {"CloudFrontDefaultCertificate": true}
    })
    .to_string()
}

/// Whether a `get-distribution-config` failure's stderr indicates the
/// distribution genuinely doesn't exist (a saved `distribution_id` deleted
/// out-of-band) — as opposed to a permissions, throttling, or network
/// failure, which `front_gate` must still surface as an error rather than
/// silently treat as "go create a new one". PURE — a plain string
/// classification, unit-testable without live AWS.
fn is_no_such_distribution(stderr: &str) -> bool {
    stderr.contains("NoSuchDistribution")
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

    // ── NoSuchDistribution classification (front_gate's recreate fallback) ──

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
        assert!(!is_no_such_distribution(
            "An error occurred (Throttling) when calling the \
             GetDistributionConfig operation: Rate exceeded"
        ));
        assert!(!is_no_such_distribution(
            "Could not connect to the endpoint URL"
        ));
        assert!(!is_no_such_distribution(""));
    }

    #[test]
    fn distribution_config_fronts_the_api_gateway_origin() {
        let c = distribution_config(
            "dove-x",
            "abc.execute-api.us-east-1.amazonaws.com",
            "arn:aws:cloudfront::1:function/dove-page-rewrite",
        );
        assert!(c.contains("\"DomainName\":\"abc.execute-api.us-east-1.amazonaws.com\""));
        assert!(c.contains(CACHE_DISABLED)); // default (dynamic) behavior
        assert!(c.contains(CACHING_OPTIMIZED)); // the cached /d/*, /r/*, and /og.png behaviors
        assert!(c.contains("/d/*") && c.contains("/r/*") && c.contains("/og.png"));
        assert!(c.contains("\"Quantity\":3")); // CacheBehaviors.Quantity bumped for /r/*

        // The /r/* behavior carries the same page-rewrite function as /d/*.
        // Parsed (not substring-searched): serde_json's default object
        // serialization sorts keys, so a plain search from "PathPattern" onward
        // can miss fields that sort before it, like "FunctionAssociations".
        let parsed: serde_json::Value = serde_json::from_str(&c).unwrap();
        let behaviors = parsed["CacheBehaviors"]["Items"].as_array().unwrap();
        let r_behavior = behaviors
            .iter()
            .find(|b| b["PathPattern"] == "/r/*")
            .expect("/r/* behavior present");
        assert_eq!(
            r_behavior["FunctionAssociations"]["Items"][0]["FunctionARN"],
            "arn:aws:cloudfront::1:function/dove-page-rewrite"
        );
        assert_eq!(r_behavior["CachePolicyId"], CACHING_OPTIMIZED);
        assert!(c.contains(ALL_VIEWER_EXCEPT_HOST));
        assert!(!c.contains("OriginAccessControlId")); // no OAC — plain origin

        // The default behavior must allow POST — the request feature's
        // upload finalize, `POST {origin}/done/<id>`, is the only POST on
        // the whole gate, and CloudFront 403s anything outside
        // AllowedMethods before it reaches the origin. It must still never
        // be cached: CachedMethods stays exactly GET/HEAD.
        let default_methods = &parsed["DefaultCacheBehavior"]["AllowedMethods"];
        let allowed: Vec<&str> = default_methods["Items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(
            allowed.contains(&"POST"),
            "default behavior must allow POST for /done"
        );
        assert!(allowed.contains(&"GET") && allowed.contains(&"HEAD"));
        let cached: Vec<&str> = default_methods["CachedMethods"]["Items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(cached, vec!["GET", "HEAD"]);
    }

    // ── reuse-path merge (re-provision of an existing distribution) ──────────
    //
    // A live, custom-domained distribution config as CloudFront returns it: a
    // share.example.com alias + its ACM ViewerCertificate (both added by
    // `add_alias`), a GET/HEAD-only default behavior, and the `/d/*` + `/og.png`
    // cache behaviors. Placeholder account id only. These prove the surgical
    // merge applies the request feature's changes without touching the custom
    // domain/cert (the footgun) and is idempotent.
    const TEST_FN_ARN: &str = "arn:aws:cloudfront::000000000000:function/dove-page-rewrite";

    fn live_config_with_custom_domain() -> serde_json::Value {
        serde_json::json!({
            "CallerReference": "dove-abc.execute-api.us-east-1.amazonaws.com",
            "Comment": "dove gate",
            "Enabled": true,
            "Aliases": {"Quantity": 1, "Items": ["share.example.com"]},
            "Origins": {"Quantity": 1, "Items": [{
                "Id": "gate",
                "DomainName": "abc.execute-api.us-east-1.amazonaws.com",
                "CustomOriginConfig": {
                    "HTTPPort": 80,
                    "HTTPSPort": 443,
                    "OriginProtocolPolicy": "https-only",
                    "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]}
                }
            }]},
            "DefaultCacheBehavior": {
                "TargetOriginId": "gate",
                "ViewerProtocolPolicy": "redirect-to-https",
                "AllowedMethods": {
                    "Quantity": 2, "Items": ["GET", "HEAD"],
                    "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]}
                },
                "CachePolicyId": CACHE_DISABLED,
                "OriginRequestPolicyId": ALL_VIEWER_EXCEPT_HOST,
                "Compress": true
            },
            "CacheBehaviors": {"Quantity": 2, "Items": [
                cache_behavior("/d/*", CACHING_OPTIMIZED, Some(TEST_FN_ARN)),
                cache_behavior("/og.png", CACHING_OPTIMIZED, None)
            ]},
            "ViewerCertificate": {
                "ACMCertificateArn": "arn:aws:acm:us-east-1:000000000000:certificate/test",
                "SSLSupportMethod": "sni-only",
                "CloudFrontDefaultCertificate": false
            }
        })
    }

    fn path_patterns(config: &serde_json::Value) -> Vec<String> {
        config["CacheBehaviors"]["Items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b["PathPattern"].as_str().unwrap().to_string())
            .collect()
    }

    // The footgun guard: the surgical merge must NOT strip the custom domain or
    // its ACM certificate. A wholesale update-distribution would.
    #[test]
    fn merge_preserves_alias_and_cert() {
        let mut cfg = live_config_with_custom_domain();
        merge_request_behaviors(&mut cfg, TEST_FN_ARN);

        assert_eq!(
            cfg["Aliases"]["Items"].as_array().unwrap(),
            &vec![serde_json::json!("share.example.com")]
        );
        assert_eq!(
            cfg["ViewerCertificate"]["ACMCertificateArn"],
            "arn:aws:acm:us-east-1:000000000000:certificate/test"
        );
        // Never flips back to the CloudFront default cert.
        assert_eq!(
            cfg["ViewerCertificate"]["CloudFrontDefaultCertificate"],
            false
        );
        assert_eq!(cfg["ViewerCertificate"]["SSLSupportMethod"], "sni-only");
        // Untouched surroundings.
        assert_eq!(cfg["Comment"], "dove gate");
        assert_eq!(cfg["Origins"]["Items"][0]["Id"], "gate");
    }

    // POST must reach the origin (for `POST /done/<id>`) but must NEVER be cached.
    #[test]
    fn merge_allows_post_but_caches_only_get_head() {
        let mut cfg = live_config_with_custom_domain();
        merge_request_behaviors(&mut cfg, TEST_FN_ARN);

        let dm = &cfg["DefaultCacheBehavior"]["AllowedMethods"];
        let allowed: Vec<&str> = dm["Items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(
            allowed.contains(&"POST"),
            "default behavior must allow POST for /done"
        );
        let cached: Vec<&str> = dm["CachedMethods"]["Items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(cached, vec!["GET", "HEAD"]);
    }

    // The `/r/*` behavior is added (with the page fn) and the existing
    // behaviors survive; Quantity tracks the real Items length.
    #[test]
    fn merge_adds_r_behavior() {
        let mut cfg = live_config_with_custom_domain();
        merge_request_behaviors(&mut cfg, TEST_FN_ARN);

        let patterns = path_patterns(&cfg);
        assert!(patterns.contains(&"/r/*".to_string()));
        assert!(patterns.contains(&"/d/*".to_string()));
        assert!(patterns.contains(&"/og.png".to_string()));

        let items = cfg["CacheBehaviors"]["Items"].as_array().unwrap();
        let r = items
            .iter()
            .find(|b| b["PathPattern"] == "/r/*")
            .expect("/r/* behavior present");
        assert_eq!(
            r["FunctionAssociations"]["Items"][0]["FunctionARN"],
            TEST_FN_ARN
        );
        assert_eq!(r["CachePolicyId"], CACHING_OPTIMIZED);
        assert_eq!(
            cfg["CacheBehaviors"]["Quantity"].as_u64().unwrap() as usize,
            items.len()
        );
    }

    // ── reuse-path origin repoint (front_gate's teardown/reuse composition) ──
    //
    // A `destroy` that deletes the gate API but retains the distribution,
    // followed by a re-provision that mints a brand-new API Gateway, must
    // leave the distribution pointing at the NEW origin host — otherwise it
    // keeps 502ing against the dead one forever.

    #[test]
    fn set_origin_host_repoints_the_origin_domain_only() {
        let mut cfg = live_config_with_custom_domain();
        set_origin_host(&mut cfg, "new-api-id.execute-api.us-east-1.amazonaws.com");

        let origin = &cfg["Origins"]["Items"][0];
        assert_eq!(
            origin["DomainName"],
            "new-api-id.execute-api.us-east-1.amazonaws.com"
        );
        // OriginId untouched — every cache behavior's TargetOriginId
        // references it; changing it would orphan them.
        assert_eq!(origin["Id"], "gate");
        // CustomOriginConfig (and everything else about the origin) is
        // preserved exactly.
        assert_eq!(
            origin["CustomOriginConfig"]["OriginProtocolPolicy"],
            "https-only"
        );
        assert_eq!(origin["CustomOriginConfig"]["HTTPPort"], 80);
        assert_eq!(origin["CustomOriginConfig"]["HTTPSPort"], 443);

        // Everything else in the distribution is untouched too — same
        // footgun guard as `merge_preserves_alias_and_cert`.
        assert_eq!(
            cfg["Aliases"]["Items"].as_array().unwrap(),
            &vec![serde_json::json!("share.example.com")]
        );
        assert_eq!(
            cfg["ViewerCertificate"]["ACMCertificateArn"],
            "arn:aws:acm:us-east-1:000000000000:certificate/test"
        );
        assert_eq!(cfg["Comment"], "dove gate");
    }

    #[test]
    fn set_origin_host_is_a_no_op_when_the_origin_id_is_unrecognized() {
        // Defensive: an origin list that doesn't contain "gate" (shouldn't
        // happen against a live dove distribution) must not panic or insert
        // a new entry — it's simply left alone.
        let mut cfg = serde_json::json!({
            "Origins": {"Quantity": 1, "Items": [{
                "Id": "something-else",
                "DomainName": "unrelated.example.com"
            }]}
        });
        set_origin_host(&mut cfg, "new-host.example.com");
        assert_eq!(
            cfg["Origins"]["Items"][0]["DomainName"],
            "unrelated.example.com"
        );
        assert_eq!(cfg["Origins"]["Items"].as_array().unwrap().len(), 1);
    }

    // A second re-provision adds nothing and leaves Quantity stable.
    #[test]
    fn merge_is_idempotent() {
        let mut cfg = live_config_with_custom_domain();
        merge_request_behaviors(&mut cfg, TEST_FN_ARN);
        let len_after_first = cfg["CacheBehaviors"]["Items"].as_array().unwrap().len();
        let quantity_after_first = cfg["CacheBehaviors"]["Quantity"].as_u64().unwrap();

        merge_request_behaviors(&mut cfg, TEST_FN_ARN);

        let items = cfg["CacheBehaviors"]["Items"].as_array().unwrap();
        let r_count = items.iter().filter(|b| b["PathPattern"] == "/r/*").count();
        assert_eq!(r_count, 1, "exactly one /r/* behavior after two merges");
        assert_eq!(items.len(), len_after_first);
        assert_eq!(
            cfg["CacheBehaviors"]["Quantity"].as_u64().unwrap(),
            quantity_after_first
        );
        assert_eq!(
            cfg["CacheBehaviors"]["Quantity"].as_u64().unwrap() as usize,
            items.len()
        );
    }
}
