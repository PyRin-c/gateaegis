use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use gateaegis_core::{Config, Error, ServerBuilder};
use http::{StatusCode, header};
use serde_json::{Value, json};
use tempfile::TempDir;
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};

use super::{AUDIENCE, ISSUER, JWT_SECRET, TestResult, inspect, jwt_config, send, signed_token};

const PUBLICATION_POST: &str = "[server.publication.orders.POST]";

fn combined_source() -> Result<String, Box<dyn std::error::Error>> {
    let starts_at = (OffsetDateTime::now_utc() + Duration::days(1)).format(&Rfc3339)?;
    let access = jwt_config().replace(
        "role = \"x-verified-role\"",
        "role = \"x-verified-role\"\nsecondary_role = \"x-other-preview-role\"",
    );
    Ok(format!(
        r#"{access}
[server.publication.orders.GET]
starts_at = "{starts_at}"
preview_role = "admin"
role_header = "x-verified-role"
{PUBLICATION_POST}
"#
    ))
}

fn parse_combined(source: &str) -> Result<Option<Config>, Error> {
    match Config::from_toml_str(source) {
        Ok(config) => Ok(Some(config)),
        Err(Error::ConfigParse(message))
            if message
                .lines()
                .any(|line| line.starts_with("unknown field `publication`,")) =>
        {
            eprintln!("publication configuration is unavailable in this build");
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[test]
fn combined_startup_rejects_disagreement_between_policies() -> TestResult {
    let source = combined_source()?;
    let Some(config) = parse_combined(&source)? else {
        return Ok(());
    };
    let _server = ServerBuilder::new(config).build()?;
    for (source, expected_error) in [
        (
            source.replace(PUBLICATION_POST, ""),
            "requires identical method sets across policies",
        ),
        (
            source.replace(
                "preview_role = \"admin\"\nrole_header = \"x-verified-role\"",
                "preview_role = \"admin\"\nrole_header = \"x-other-preview-role\"",
            ),
            "requires the same role header across policies",
        ),
        (
            source.replace("preview_role = \"admin\"", "preview_role = \"auditor\""),
            "must allow its preview role",
        ),
    ] {
        assert!(
            matches!(
                Config::from_toml_str(&source),
                Err(Error::ConfigValidation(message)) if message.contains(expected_error)
            ),
            "expected configuration rejection for {expected_error}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn combined_authorization_precedes_publication_and_matches_inspection() -> TestResult {
    let source = combined_source()?;
    let Some(config) = parse_combined(&source)? else {
        return Ok(());
    };
    let handle = ServerBuilder::new(config).build()?.start().await?;
    let addr = handle.bound_listeners()[0].local_addr;
    let rejected_reload = source.replace(PUBLICATION_POST, "");
    assert!(matches!(
        handle.reload_config(toml::from_str(&rejected_reload)?, false).await,
        Err(Error::ConfigValidation(message)) if message.contains("requires identical method sets")
    ));

    let expires = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 120;
    for (method, role, status) in [
        ("GET", "guest", StatusCode::FORBIDDEN),
        ("GET", "reader", StatusCode::NOT_FOUND),
        ("GET", "admin", StatusCode::OK),
        ("DELETE", "admin", StatusCode::METHOD_NOT_ALLOWED),
        ("PATCH", "admin", StatusCode::METHOD_NOT_ALLOWED),
    ] {
        let claims = json!({"iss": ISSUER, "aud": AUDIENCE, "exp": expires, "role": role});
        let bearer = format!("Bearer {}", signed_token(&claims.to_string(), JWT_SECRET));
        let (response, _) = send(addr, method, "/orders", &[("authorization", &bearer)]).await?;
        assert_eq!(response.status, status, "{method} as {role}");
        if status == StatusCode::METHOD_NOT_ALLOWED {
            assert_eq!(response.headers.get_all(header::ALLOW).iter().count(), 1);
            assert_eq!(response.headers[header::ALLOW], "GET, POST");
        }
    }
    handle.shutdown_gracefully().await?;

    let dir = TempDir::new()?;
    fs::write(dir.path().join("gateaegis.toml"), source)?;
    let json_path = dir.path().join("api.json");
    let mut document = json!({
        "openapi": "3.1.0",
        "paths": {"/orders": {"get": {}, "post": {}}}
    });
    fs::write(&json_path, document.to_string())?;
    let matching = inspect(&dir, &["--strict"])?;
    assert!(matching.status.success(), "{matching:?}");
    let report: Value = serde_json::from_slice(&matching.stdout)?;
    assert_eq!(report["matches"], true);

    document["paths"]["/orders"]["delete"] = json!({});
    fs::write(&json_path, document.to_string())?;
    let mismatch = inspect(&dir, &["--strict"])?;
    assert!(!mismatch.status.success());
    let report: Value = serde_json::from_slice(&mismatch.stdout)?;
    let rows = report["operations"]
        .as_array()
        .ok_or("expected operations")?;
    assert!(
        rows.iter()
            .any(|row| row["method"] == "DELETE" && row["status"] == "missing_policy")
    );
    Ok(())
}
