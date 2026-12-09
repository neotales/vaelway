//! Braced-only secret interpolation; diagnostics never include credential values.

use crate::{SecretString, ValidationIssue};

pub(super) fn resolve(
    secret: &mut SecretString,
    path: &str,
    required: bool,
    lookup: &impl Fn(&str) -> Option<String>,
    issues: &mut Vec<ValidationIssue>,
) {
    let text = secret.expose();
    if !text.contains("${") {
        return;
    }
    let mut rest = text;
    let mut output = String::new();
    while let Some(index) = rest.find('$') {
        output.push_str(&rest[..index]);
        rest = &rest[index..];
        if let Some(tail) = rest.strip_prefix("$$") {
            output.push('$');
            rest = tail;
        } else if let Some(tail) = rest.strip_prefix("${") {
            let Some(end) = tail.find('}') else {
                issues.push(ValidationIssue::new(
                    path,
                    "unterminated environment variable reference",
                ));
                return;
            };
            let expression = &tail[..end];
            let (name, modifier) = expression
                .split_once(':')
                .map_or((expression, None), |(name, modifier)| {
                    (name, Some(modifier))
                });
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                issues.push(ValidationIssue::new(
                    path,
                    "invalid environment variable reference",
                ));
                return;
            }
            let value = lookup(name).filter(|value| !value.is_empty());
            if let Some(value) = value {
                output.push_str(&value);
            } else if let Some(message) = modifier.and_then(|m| m.strip_prefix('?')) {
                issues.push(ValidationIssue::new(path, message));
            } else if let Some(default) = modifier {
                output.push_str(default.strip_prefix('-').unwrap_or(default));
            } else if required {
                issues.push(ValidationIssue::new(
                    path,
                    format!("environment variable '{name}' is not set (or empty)"),
                ));
            }
            rest = &tail[end + 1..];
        } else {
            output.push('$');
            rest = &rest[1..];
        }
    }
    output.push_str(rest);
    *secret = SecretString::new(output);
}
