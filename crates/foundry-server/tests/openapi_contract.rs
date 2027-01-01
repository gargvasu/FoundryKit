//! Contract regression tests for FoundryKit's composed OpenAPI 3.1 specification.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;

use foundry_server::openapi::{FoundryApiDoc, compose_openapi};
use serde_json::Value;
use utoipa::OpenApi;

fn collect_refs(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::Object(map) => {
            if let Some(Value::String(r)) = map.get("$ref") {
                out.push(r.clone());
            }
            for v in map.values() {
                collect_refs(v, out);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                collect_refs(v, out);
            }
        }
        _ => {}
    }
}

#[test]
fn foundry_openapi_contract_is_complete_and_valid() {
    let spec: Value = serde_json::to_value(compose_openapi(FoundryApiDoc::openapi())).unwrap();
    assert_eq!(spec["openapi"], "3.1.0");

    let paths = spec["paths"].as_object().unwrap();
    assert!(
        paths.len() >= 25,
        "expected shared paths, got {}",
        paths.len()
    );

    for required in [
        "/healthz",
        "/api/v1/auth/status",
        "/api/v1/auth/logout",
        "/api/v1/auth/register/start",
        "/api/v1/auth/register/finish",
        "/api/v1/auth/login/start",
        "/api/v1/auth/login/finish",
        "/api/v1/auth/passkeys",
        "/api/v1/auth/passkeys/{id}",
        "/api/v1/auth/apple/status",
        "/api/v1/auth/apple/login",
        "/api/v1/auth/apple/link",
        "/api/v1/auth/apple/unlink",
        "/api/v1/auth/sessions",
        "/api/v1/auth/api-keys",
        "/api/v1/auth/cli",
        "/api/v1/auth/device/start",
        "/api/v1/auth/device/poll",
        "/api/v1/auth/device/approve",
        "/api/v1/auth/pkce/start",
        "/api/v1/auth/audit",
    ] {
        assert!(paths.contains_key(required), "missing path {required}");
        assert!(
            !required.contains("/v1/v1/"),
            "duplicate /v1 prefix in {required}"
        );
    }

    // Security schemes must document Cookie + Bearer.
    let schemes = spec["components"]["securitySchemes"].as_object().unwrap();
    assert!(schemes.contains_key("session_cookie"));
    assert!(schemes.contains_key("bearer_auth"));

    // All operationIds must be unique.
    let mut op_ids = HashSet::new();
    for (p, item) in paths {
        for (method, op) in item.as_object().unwrap() {
            let id = op["operationId"]
                .as_str()
                .unwrap_or_else(|| panic!("missing operationId on {method} {p}"));
            assert!(op_ids.insert(id.to_owned()), "duplicate operationId {id}");
        }
    }

    // Every $ref schema must resolve under components/schemas.
    let schemas = spec["components"]["schemas"].as_object().unwrap();
    let mut refs = Vec::new();
    collect_refs(&spec, &mut refs);
    for r in refs {
        if let Some(name) = r.strip_prefix("#/components/schemas/") {
            assert!(schemas.contains_key(name), "unresolved schema ref {r}");
        }
    }

    // Every 200/201/202 JSON response must define a content schema (no untyped success responses).
    let mut path_count = 0usize;
    let mut op_count = 0usize;
    for (p, item) in paths {
        path_count += 1;
        for (method, op) in item.as_object().unwrap() {
            op_count += 1;
            let responses = op["responses"].as_object().unwrap();
            for code in ["200", "201", "202"] {
                if let Some(resp) = responses.get(code) {
                    assert!(
                        resp.get("content").is_some(),
                        "missing content schema for {code} on {method} {p}"
                    );
                }
            }
        }
    }
    assert!(path_count >= 30, "expected >= 30 paths, got {path_count}");
    assert!(op_count >= 35, "expected >= 35 ops, got {op_count}");
    assert!(
        schemas.len() >= 25,
        "expected >= 25 schemas, got {}",
        schemas.len()
    );
}
