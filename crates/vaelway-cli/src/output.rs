//! Stable JSON output and compact human-readable structured output.

use std::io::{self, Write};

use serde_json::Value;

pub(crate) fn print(json: bool, value: &Value) {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    if json {
        let _ = serde_json::to_writer(&mut out, value);
        let _ = writeln!(out);
    } else if let Some(rows) = value.as_array().filter(|rows| {
        !rows.is_empty()
            && rows
                .iter()
                .all(|row| row.get("hosts").is_some() && row.get("service").is_some())
    }) {
        let _ = writeln!(
            out,
            "{:<24} {:<20} {:<8} {:<24} PATHS / METHODS",
            "ROUTE", "SERVICE", "PRIORITY", "HOSTS"
        );
        for row in rows {
            let _ = writeln!(
                out,
                "{:<24} {:<20} {:<8} {:<24} {} / {}",
                row["name"].as_str().unwrap_or("-"),
                row["service"].as_str().unwrap_or("-"),
                row["priority"],
                joined(&row["hosts"]),
                joined(&row["paths"]),
                joined(&row["methods"])
            );
        }
    } else {
        human(&mut out, value, 0);
    }
}

fn joined(value: &Value) -> String {
    value
        .as_array()
        .filter(|values| !values.is_empty())
        .map_or_else(
            || "*".into(),
            |values| values.iter().map(scalar).collect::<Vec<_>>().join(", "),
        )
}

fn human(out: &mut impl Write, value: &Value, indent: usize) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                if value.is_object() || value.is_array() {
                    let _ = writeln!(out, "{:indent$}{key}:", "");
                    human(out, value, indent + 2);
                } else {
                    let _ = writeln!(out, "{:indent$}{key}: {}", "", scalar(value));
                }
            }
        }
        Value::Array(rows) => {
            if rows.is_empty() {
                let _ = writeln!(out, "{:indent$}(none)", "");
            }
            for row in rows {
                let _ = write!(out, "{:indent$}- ", "");
                if row.is_object() || row.is_array() {
                    let _ = writeln!(out);
                    human(out, row, indent + 2);
                } else {
                    let _ = writeln!(out, "{}", scalar(row));
                }
            }
        }
        other => {
            let _ = writeln!(out, "{:indent$}{}", "", scalar(other));
        }
    }
}

fn scalar(value: &Value) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned)
}
