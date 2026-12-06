// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

//! Wire-schema inference and golden comparison shared by the redact-api and
//! redact-gateway `wire_golden` tests (included with `#[path]`).
//!
//! A schema is a JSON Schema subset inferred from real request and response
//! bodies: `type`, `properties`, `required` (keys present in every sample),
//! `items`, and `additionalProperties` for paths declared as maps.

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

/// Environment variable that rewrites goldens instead of comparing them.
pub const UPDATE_ENV: &str = "REDACT_UPDATE_GOLDENS";

/// Infer one schema from every sample. `map_paths` are JSON-pointer-like
/// paths (`/outcome/entity_counts`) whose keys are data, not field names.
pub fn infer(samples: &[&Value], map_paths: &[&str]) -> Value {
    let mut merged: Option<Value> = None;
    for sample in samples {
        let schema = infer_one(sample, "", map_paths);
        merged = Some(match merged {
            Some(prev) => merge(prev, schema),
            None => schema,
        });
    }
    merged.unwrap_or_else(|| json!({}))
}

fn infer_one(value: &Value, path: &str, map_paths: &[&str]) -> Value {
    match value {
        Value::Null => json!({"type": "null"}),
        Value::Bool(_) => json!({"type": "boolean"}),
        Value::Number(n) if n.is_f64() => json!({"type": "number"}),
        Value::Number(_) => json!({"type": "integer"}),
        Value::String(_) => json!({"type": "string"}),
        Value::Array(items) => {
            let item_path = format!("{path}/*");
            let mut schema = json!({"type": "array"});
            let mut merged: Option<Value> = None;
            for item in items {
                let s = infer_one(item, &item_path, map_paths);
                merged = Some(match merged {
                    Some(prev) => merge(prev, s),
                    None => s,
                });
            }
            if let Some(items) = merged {
                schema["items"] = items;
            }
            schema
        }
        Value::Object(fields) if map_paths.contains(&path) => {
            let value_path = format!("{path}/*");
            let mut merged: Option<Value> = None;
            for v in fields.values() {
                let s = infer_one(v, &value_path, map_paths);
                merged = Some(match merged {
                    Some(prev) => merge(prev, s),
                    None => s,
                });
            }
            let mut schema = json!({"type": "object"});
            if let Some(values) = merged {
                schema["additionalProperties"] = values;
            }
            schema
        }
        Value::Object(fields) => {
            let mut properties = Map::new();
            for (key, v) in fields {
                properties.insert(
                    key.clone(),
                    infer_one(v, &format!("{path}/{key}"), map_paths),
                );
            }
            let required: Vec<Value> = fields.keys().map(|k| json!(k)).collect();
            json!({"type": "object", "properties": properties, "required": required})
        }
    }
}

fn types_of(schema: &Value) -> BTreeSet<String> {
    match &schema["type"] {
        Value::String(t) => BTreeSet::from([t.clone()]),
        Value::Array(ts) => ts
            .iter()
            .filter_map(|t| t.as_str().map(str::to_string))
            .collect(),
        _ => BTreeSet::new(),
    }
}

fn merge_opt(a: Option<Value>, b: Option<Value>) -> Option<Value> {
    match (a, b) {
        (Some(a), Some(b)) => Some(merge(a, b)),
        (a, b) => a.or(b),
    }
}

/// Merge two inferred schemas: union of types and properties, intersection
/// of `required` when both sides are objects.
pub fn merge(a: Value, b: Value) -> Value {
    let types: Vec<String> = types_of(&a).union(&types_of(&b)).cloned().collect();
    let mut out = Map::new();
    out.insert(
        "type".into(),
        if types.len() == 1 {
            json!(types[0])
        } else {
            json!(types)
        },
    );

    let a_props = a.get("properties").and_then(Value::as_object).cloned();
    let b_props = b.get("properties").and_then(Value::as_object).cloned();
    if a_props.is_some() || b_props.is_some() {
        let a_req = required_set(&a);
        let b_req = required_set(&b);
        let required: BTreeSet<String> = match (a_props.is_some(), b_props.is_some()) {
            (true, true) => a_req.intersection(&b_req).cloned().collect(),
            (true, false) => a_req,
            _ => b_req,
        };
        let mut a_props = a_props.unwrap_or_default();
        let b_props = b_props.unwrap_or_default();
        let mut props = Map::new();
        let keys: BTreeSet<String> = a_props.keys().chain(b_props.keys()).cloned().collect();
        for key in keys {
            let merged = merge_opt(a_props.remove(&key), b_props.get(&key).cloned());
            if let Some(merged) = merged {
                props.insert(key, merged);
            }
        }
        out.insert("properties".into(), Value::Object(props));
        out.insert(
            "required".into(),
            Value::Array(required.into_iter().map(Value::String).collect()),
        );
    }
    if let Some(items) = merge_opt(a.get("items").cloned(), b.get("items").cloned()) {
        out.insert("items".into(), items);
    }
    if let Some(values) = merge_opt(
        a.get("additionalProperties").cloned(),
        b.get("additionalProperties").cloned(),
    ) {
        out.insert("additionalProperties".into(), values);
    }
    Value::Object(out)
}

fn required_set(schema: &Value) -> BTreeSet<String> {
    schema
        .get("required")
        .and_then(Value::as_array)
        .map(|r| {
            r.iter()
                .filter_map(|k| k.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Absolute path of a golden under the workspace `testdata/wire/` directory.
pub fn golden_path(manifest_dir: &str, name: &str) -> PathBuf {
    Path::new(manifest_dir)
        .join("../../testdata/wire")
        .join(name)
}

/// Compare `actual` with the committed golden, or rewrite the golden when
/// `REDACT_UPDATE_GOLDENS=1`. Comparison is on parsed JSON, so line endings
/// and key order on disk do not matter.
pub fn assert_golden(path: &Path, actual: &Value, regenerate: &str) {
    let rendered = format!(
        "{}\n",
        serde_json::to_string_pretty(actual).expect("serialize golden")
    );
    if std::env::var(UPDATE_ENV).is_ok_and(|v| v == "1") {
        std::fs::write(path, rendered).expect("write golden");
        return;
    }
    let committed = std::fs::read_to_string(path).unwrap_or_else(|err| {
        panic!(
            "missing wire golden {}: {err}\nregenerate with: {regenerate}",
            path.display()
        )
    });
    let committed: Value = serde_json::from_str(&committed).expect("golden is valid JSON");
    if &committed != actual {
        panic!(
            "wire schema changed; review the diff and, if the change is intended, \
             regenerate with: {regenerate}\n--- golden {}\n+++ actual\n{rendered}",
            path.display()
        );
    }
}
