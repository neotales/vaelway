//! Atomic, non-interpolating edits of file-backed admin users.

use std::fs;
use std::io::Write;
use std::path::Path;

use argon2::{Params, password_hash::PasswordHash};
use serde_json::{Value, json};

use crate::{ConfigFormat, ConfigLoadError, parse_ucl_str, value_to_json};

/// A user to write. Passwords must already be valid Argon2id PHC hashes.
#[derive(Debug)]
pub struct ConfigUserEntry {
    /// Case-insensitive login name.
    pub username: String,
    /// Encoded Argon2id credential.
    pub password_hash: String,
    /// Authorized roles.
    pub roles: Vec<String>,
}

/// Public user metadata, deliberately excluding credentials.
#[derive(Debug, serde::Serialize)]
pub struct ConfigUserSummary {
    /// Login name.
    pub username: String,
    /// Authorized roles.
    pub roles: Vec<String>,
}

/// Result of adding or replacing a user.
#[derive(Debug, PartialEq, Eq)]
pub enum UpsertOutcome {
    /// A new user was added.
    Created,
    /// An existing user was replaced.
    Updated,
}

fn error(e: impl std::fmt::Display) -> ConfigLoadError {
    ConfigLoadError::Edit(e.to_string())
}

/// Detects the file format without reading or expanding environment variables.
pub fn detect_format(
    path: &Path,
    explicit: Option<ConfigFormat>,
) -> Result<ConfigFormat, ConfigLoadError> {
    explicit
        .or_else(|| ConfigFormat::from_path(path))
        .ok_or(ConfigLoadError::UnsupportedFormat)
}

fn read(path: &Path) -> Result<String, ConfigLoadError> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(error(e)),
    }
}

fn parse(text: &str, format: ConfigFormat) -> Result<Value, ConfigLoadError> {
    if text.trim().is_empty() {
        return Ok(json!({}));
    }
    match format {
        ConfigFormat::Ucl => parse_ucl_str(text)
            .map(|v| value_to_json(&v))
            .map_err(Into::into),
        ConfigFormat::Json => serde_json::from_str(text).map_err(error),
        ConfigFormat::Yaml => serde_yaml::from_str(text).map_err(error),
        ConfigFormat::Toml => toml_edit::de::from_str(text).map_err(error),
    }
}

fn users(value: &Value) -> Result<Vec<Value>, ConfigLoadError> {
    if !value.is_object() {
        return Err(error("configuration must be an object"));
    }
    let Some(admin) = value.get("admin") else {
        return Ok(vec![]);
    };
    if !admin.is_object() {
        return Err(error("admin must be an object"));
    }
    match admin.get("users") {
        None => Ok(vec![]),
        Some(Value::Array(users)) => Ok(users.clone()),
        _ => Err(error("admin.users must be an array")),
    }
}

fn matches(user: &Value, username: &str) -> bool {
    user.get("username")
        .and_then(Value::as_str)
        .is_some_and(|u| u.eq_ignore_ascii_case(username))
}

/// Lists raw-file users without ever returning password hashes.
pub fn list_admin_users_in_file(
    path: &Path,
    format: Option<ConfigFormat>,
) -> Result<Vec<ConfigUserSummary>, ConfigLoadError> {
    users(&parse(&read(path)?, detect_format(path, format)?)?)?
        .into_iter()
        .map(|u| {
            Ok(ConfigUserSummary {
                username: u["username"]
                    .as_str()
                    .ok_or_else(|| error("user has no username"))?
                    .into(),
                roles: serde_json::from_value(u.get("roles").cloned().unwrap_or_else(|| json!([])))
                    .map_err(error)?,
            })
        })
        .collect()
}

/// Validates credentials, then atomically adds or updates a case-insensitive user.
pub fn upsert_admin_user_in_file(
    path: &Path,
    format: Option<ConfigFormat>,
    user: &ConfigUserEntry,
) -> Result<UpsertOutcome, ConfigLoadError> {
    if user.username.is_empty()
        || user.username.len() > 128
        || !user
            .username
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b':')
    {
        return Err(error(
            "username must be 1..=128 printable ASCII characters without whitespace or ':'",
        ));
    }
    // The admin crate depends on config, so use the same core/Argon2 validation
    // here rather than introducing a dependency cycle.
    if !vaelway_core::config::is_argon2id_phc(&user.password_hash)
        || !PasswordHash::new(&user.password_hash).is_ok_and(|h| {
            h.version == Some(19)
                && h.salt.is_some()
                && h.hash.is_some()
                && Params::try_from(&h).is_ok()
        })
    {
        return Err(error("password_hash must be a valid Argon2id PHC hash"));
    }
    let format = detect_format(path, format)?;
    let text = read(path)?;
    let mut value = parse(&text, format)?;
    let mut entries = users(&value)?;
    let existing = entries.iter().position(|u| matches(u, &user.username));
    let new = json!({"username": user.username, "password_hash": user.password_hash, "roles": user.roles});
    if let Some(index) = existing {
        entries[index] = new;
    } else {
        entries.push(new);
    }
    write(path, &text, format, &mut value, &entries, &user.username)?;
    Ok(if existing.is_some() {
        UpsertOutcome::Updated
    } else {
        UpsertOutcome::Created
    })
}

/// Removes a case-insensitive user; a missing user never rewrites the file.
pub fn remove_admin_user_in_file(
    path: &Path,
    format: Option<ConfigFormat>,
    username: &str,
) -> Result<bool, ConfigLoadError> {
    let format = detect_format(path, format)?;
    let text = read(path)?;
    let mut value = parse(&text, format)?;
    let mut entries = users(&value)?;
    let old_len = entries.len();
    entries.retain(|u| !matches(u, username));
    if old_len == entries.len() {
        return Ok(false);
    }
    write(path, &text, format, &mut value, &entries, username)?;
    Ok(true)
}

fn write(
    path: &Path,
    text: &str,
    format: ConfigFormat,
    value: &mut Value,
    entries: &[Value],
    username: &str,
) -> Result<(), ConfigLoadError> {
    let rewritten = match format {
        ConfigFormat::Ucl => rewrite_ucl(text, entries)?,
        ConfigFormat::Toml => {
            let mut doc = text.parse::<toml_edit::DocumentMut>().map_err(error)?;
            if !doc.contains_key("admin") {
                doc["admin"] = toml_edit::Item::Table(toml_edit::Table::new());
            }
            let admin = doc["admin"]
                .as_table_mut()
                .ok_or_else(|| error("admin must be a TOML table"))?;
            if !admin.contains_key("users") {
                admin["users"] = toml_edit::Item::ArrayOfTables(toml_edit::ArrayOfTables::new());
            }
            let tables = admin["users"]
                .as_array_of_tables_mut()
                .ok_or_else(|| error("expected [[admin.users]]"))?;
            let replacement = entries.iter().find(|u| matches(u, username));
            let index = tables.iter().position(|t| {
                t.get("username")
                    .and_then(toml_edit::Item::as_str)
                    .is_some_and(|u| u.eq_ignore_ascii_case(username))
            });
            if let Some(index) = index {
                if let Some(user) = replacement {
                    let table = tables.get_mut(index).expect("existing table");
                    set_toml_user(table, user)?;
                } else {
                    tables.remove(index);
                }
            } else if let Some(user) = replacement {
                let mut table = toml_edit::Table::new();
                set_toml_user(&mut table, user)?;
                tables.push(table);
            }
            doc.to_string()
        }
        ConfigFormat::Json | ConfigFormat::Yaml => {
            if value.get("admin").is_none() {
                value["admin"] = json!({});
            }
            value["admin"]["users"] = json!(entries);
            if format == ConfigFormat::Json {
                serde_json::to_string_pretty(value).map_err(error)? + "\n"
            } else {
                serde_yaml::to_string(value).map_err(error)?
            }
        }
    };
    parse(&rewritten, format)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(error)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(error)?;
    if let Ok(metadata) = fs::metadata(path) {
        temp.as_file()
            .set_permissions(metadata.permissions())
            .map_err(error)?;
    }
    temp.write_all(rewritten.as_bytes()).map_err(error)?;
    temp.as_file().sync_all().map_err(error)?;
    temp.persist(path).map_err(error)?;
    Ok(())
}

fn set_toml_user(table: &mut toml_edit::Table, user: &Value) -> Result<(), ConfigLoadError> {
    table["username"] = toml_edit::value(
        user["username"]
            .as_str()
            .ok_or_else(|| error("missing username"))?,
    );
    table["password_hash"] = toml_edit::value(
        user["password_hash"]
            .as_str()
            .ok_or_else(|| error("missing hash"))?,
    );
    let mut roles = toml_edit::Array::new();
    for role in user["roles"]
        .as_array()
        .ok_or_else(|| error("missing roles"))?
    {
        roles.push(role.as_str().ok_or_else(|| error("invalid role"))?);
    }
    table["roles"] = toml_edit::value(roles);
    Ok(())
}

#[derive(Debug)]
struct Token {
    start: usize,
    end: usize,
    text: String,
    quoted: bool,
}

impl Token {
    fn symbol(&self) -> &str {
        if self.quoted { "" } else { &self.text }
    }
}

fn heredoc_end(text: &str, start: usize) -> Result<usize, ConfigLoadError> {
    let mut lines = text[start + 2..].split_inclusive('\n');
    let first = lines.next().ok_or_else(|| error("missing heredoc tag"))?;
    let tag = first.trim_end_matches(['\r', '\n']);
    let mut end = start + 2 + first.len();
    for line in lines {
        end += line.len();
        if line.trim_end_matches(['\r', '\n']) == tag {
            return Ok(end);
        }
    }
    Err(error("unterminated heredoc"))
}

// Skip comments and treat quoted strings as indivisible tokens, so braces,
// brackets and apparent keys inside comments/credentials cannot affect spans.
fn tokens(text: &str) -> Result<Vec<Token>, ConfigLoadError> {
    let b = text.as_bytes();
    let mut i = 0;
    let mut out = vec![];
    while i < b.len() {
        if b[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b[i] == b'#' || (b[i..].starts_with(b"//") && (i == 0 || b[i - 1] != b':')) {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b[i..].starts_with(b"/*") {
            i += 2;
            let mut depth = 1;
            while i < b.len() && depth > 0 {
                if b[i..].starts_with(b"/*") {
                    depth += 1;
                    i += 2;
                } else if b[i..].starts_with(b"*/") {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        let start = i;
        if b[i..].starts_with(b"<<") {
            i = heredoc_end(text, i)?;
            out.push(Token {
                start,
                end: i,
                text: String::new(),
                quoted: true,
            });
            continue;
        }
        let quoted = b[i] == b'"' || b[i] == b'\'';
        let token = if b[i] == b'"' || b[i] == b'\'' {
            let quote = b[i];
            i += 1;
            while i < b.len() && b[i] != quote {
                if b[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            i = (i + 1).min(b.len());
            let parsed = value_to_json(&parse_ucl_str(&format!("v = {};", &text[start..i]))?);
            parsed["v"]
                .as_str()
                .ok_or_else(|| error("expected quoted string"))?
                .to_owned()
        } else if b"{}[]=;,:".contains(&b[i]) {
            i += 1;
            text[start..i].to_owned()
        } else {
            while i < b.len()
                && !b[i].is_ascii_whitespace()
                && !b"{}[]=;,:\"'#".contains(&b[i])
                && !b[i..].starts_with(b"/*")
                && !(b[i..].starts_with(b"//") && (i == 0 || b[i - 1] != b':'))
            {
                i += 1;
            }
            if i == start {
                return Err(error("unsupported UCL token"));
            }
            text[start..i].to_owned()
        };
        out.push(Token {
            start,
            end: i,
            text: token,
            quoted,
        });
    }
    Ok(out)
}

fn find_root_admin(ts: &[Token], root_wrapped: bool) -> Result<Option<usize>, ConfigLoadError> {
    let mut admin = None;
    let mut i = usize::from(root_wrapped);
    while i < ts.len() && !(root_wrapped && ts[i].symbol() == "}") {
        if matches!(ts[i].symbol(), ";" | ",") {
            i += 1;
            continue;
        }
        let key = i;
        i += 1;
        let mut labeled = false;
        while i < ts.len() && !matches!(ts[i].symbol(), "{" | "[" | "=" | ":") {
            labeled = true;
            i += 1;
        }
        if ts.get(i).is_some_and(|t| matches!(t.symbol(), "=" | ":")) {
            i += 1;
        }
        if !labeled && ts[key].text == "admin" && ts.get(i).is_some_and(|t| t.symbol() == "{") {
            if admin.is_some() {
                return Err(error("ambiguous duplicate admin blocks"));
            }
            admin = Some(i);
        }
        if ts.get(i).is_some_and(|t| matches!(t.symbol(), "{" | "[")) {
            let mut depth = 0;
            while i < ts.len() {
                match ts[i].symbol() {
                    "{" | "[" => depth += 1,
                    "}" | "]" => depth -= 1,
                    _ => {}
                }
                i += 1;
                if depth == 0 {
                    break;
                }
            }
        } else {
            let scalar = i;
            i += 1;
            if ts.get(scalar).is_some_and(|t| !t.quoted) {
                let mut braces = 0;
                while i < ts.len() && ts[i - 1].end == ts[i].start {
                    match ts[i].symbol() {
                        "{" => braces += 1,
                        "}" if braces > 0 => braces -= 1,
                        ";" | "," | "]" | "}" if braces == 0 => break,
                        _ => {}
                    }
                    i += 1;
                }
            }
        }
    }
    Ok(admin)
}

fn rewrite_ucl(text: &str, entries: &[Value]) -> Result<String, ConfigLoadError> {
    let ts = tokens(text)?;
    let root_wrapped = ts.first().is_some_and(|t| t.symbol() == "{");
    let admin = find_root_admin(&ts, root_wrapped)?;
    // JSON strings/objects are also valid UCL.
    let assignment = format!(
        "users = {};",
        serde_json::to_string_pretty(entries).map_err(error)?
    );
    let Some(open) = admin else {
        if root_wrapped {
            let close = ts
                .iter()
                .rfind(|t| t.symbol() == "}")
                .ok_or_else(|| error("unterminated root"))?;
            let mut result = text.to_owned();
            result.insert_str(close.start, &format!("\nadmin {{\n  {assignment}\n}}\n"));
            return Ok(result);
        }
        return Ok(format!("{text}\nadmin {{\n  {assignment}\n}}\n"));
    };
    let mut depth = 1;
    let mut span = None;
    let mut close = None;
    for i in open + 1..ts.len() {
        let t = &ts[i];
        if depth == 1 && t.text == "users" {
            let mut begin = i + 1;
            if ts
                .get(begin)
                .is_some_and(|t| t.symbol() == "=" || t.symbol() == ":")
            {
                begin += 1;
            }
            if ts.get(begin).is_none_or(|t| t.symbol() != "[") {
                continue;
            }
            if span.is_some() {
                return Err(error("ambiguous duplicate users assignments"));
            }
            let mut level = 1;
            let mut end = begin + 1;
            while end < ts.len() {
                match ts[end].symbol() {
                    "[" => level += 1,
                    "]" => level -= 1,
                    _ => {}
                }
                if level == 0 {
                    break;
                }
                end += 1;
            }
            let last = ts.get(end).ok_or_else(|| error("unterminated users"))?;
            let end = ts
                .get(end + 1)
                .filter(|t| t.symbol() == ";")
                .map_or(last.end, |t| t.end);
            span = Some(t.start..end);
        }
        match t.symbol() {
            "{" | "[" => depth += 1,
            "}" | "]" => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            close = Some(t.start);
            break;
        }
    }
    let mut result = text.to_owned();
    if let Some(span) = span {
        result.replace_range(span, &assignment);
    } else {
        let close = close.ok_or_else(|| error("unterminated admin block"))?;
        result.insert_str(close, &format!("\n  {assignment}\n"));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQxMjM0NTY3OA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn entry(name: &str) -> ConfigUserEntry {
        ConfigUserEntry {
            username: name.into(),
            password_hash: HASH.into(),
            roles: vec!["admin".into()],
        }
    }

    #[test]
    fn labeled_admin_sections_are_not_root_admin() {
        for section in [
            "services \"admin\" { note = \"unchanged\"; }",
            "services\n\"admin\" { note = \"unchanged\"; }",
            "services admin { note = \"unchanged\"; }",
            "routes \"admin\" { note = \"unchanged\"; }",
        ] {
            for existing in ["", "\nadmin { enabled = true; }"] {
                let original = format!("{section}{existing}");
                let rewritten = rewrite_ucl(&original, &[json!({"username": "alice"})]).unwrap();
                assert!(rewritten.starts_with(section), "{rewritten}");
                assert!(rewritten.find("users").unwrap() > section.len());
                assert_eq!(rewritten.matches("users").count(), 1);
            }
        }
    }

    #[test]
    fn all_formats_create_update_remove_and_preserve_placeholders() {
        for (ext, original) in [
            (
                "ucl",
                "# keep me\nsecret = \"${CF_API_TOKEN}\";\nadmin = { # admin comment\n users [ { username = \"other\"; password_hash = \"${OTHER_HASH}\"; roles = [\"viewer\"]; } ];\n};\n",
            ),
            (
                "toml",
                "# keep me\nsecret = \"${CF_API_TOKEN}\"\n[admin]\n# users comment\n[[admin.users]]\nusername = \"other\"\npassword_hash = \"${OTHER_HASH}\"\nroles = [\"viewer\"]\n",
            ),
            (
                "json",
                r#"{"secret":"${CF_API_TOKEN}","admin":{"users":[{"username":"other","password_hash":"${OTHER_HASH}","roles":["viewer"]}]}}"#,
            ),
            (
                "yaml",
                "secret: '${CF_API_TOKEN}'\nadmin:\n  users:\n    - username: other\n      password_hash: '${OTHER_HASH}'\n      roles: [viewer]\n",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(format!("config.{ext}"));
            fs::write(&path, original).unwrap();
            assert_eq!(
                upsert_admin_user_in_file(&path, None, &entry("alice")).unwrap(),
                UpsertOutcome::Created
            );
            let mut update = entry("ALICE");
            update.password_hash = HASH.replace("AAAA", "BBBB");
            update.roles = vec!["viewer".into()];
            assert_eq!(
                upsert_admin_user_in_file(&path, None, &update).unwrap(),
                UpsertOutcome::Updated
            );
            let text = fs::read_to_string(&path).unwrap();
            assert!(text.contains("${CF_API_TOKEN}"));
            assert!(text.contains("${OTHER_HASH}"));
            assert!(text.contains(&update.password_hash));
            if ext == "ucl" || ext == "toml" {
                assert!(text.contains("# keep me"));
            }
            if ext == "ucl" {
                assert!(text.starts_with(
                    "# keep me\nsecret = \"${CF_API_TOKEN}\";\nadmin = { # admin comment\n "
                ));
                assert!(text.ends_with("\n};\n"));
            }
            let listed = list_admin_users_in_file(&path, None).unwrap();
            assert_eq!(listed.len(), 2);
            assert_eq!(listed[1].roles, ["viewer"]);
            assert!(!serde_json::to_string(&listed).unwrap().contains("argon2"));
            assert!(remove_admin_user_in_file(&path, None, "Alice").unwrap());
            let unchanged = fs::read(&path).unwrap();
            assert!(!remove_admin_user_in_file(&path, None, "Alice").unwrap());
            assert_eq!(fs::read(&path).unwrap(), unchanged);
            assert_eq!(list_admin_users_in_file(&path, None).unwrap().len(), 1);
        }
    }

    #[test]
    fn missing_files_and_permissions() {
        for ext in ["ucl", "conf", "toml", "json", "yaml", "yml"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(format!("nested/config.{ext}"));
            upsert_admin_user_in_file(&path, None, &entry("alice")).unwrap();
            assert_eq!(
                list_admin_users_in_file(&path, None).unwrap()[0].username,
                "alice"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
                fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
                upsert_admin_user_in_file(&path, None, &entry("alice")).unwrap();
                assert_eq!(
                    fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o640
                );
            }
        }
    }

    #[test]
    fn invalid_inputs_and_malformed_files_are_not_modified() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.ucl");
        for name in ["", "bad name", "a:b", "a\nb", "é"] {
            assert!(upsert_admin_user_in_file(&path, None, &entry(name)).is_err());
            assert!(!path.exists());
        }
        for hash in ["plaintext", "$argon2id$bad", "[REDACTED]"] {
            let mut user = entry("alice");
            user.password_hash = hash.into();
            assert!(upsert_admin_user_in_file(&path, None, &user).is_err());
            assert!(!path.exists());
        }
        fs::write(&path, "admin { users = [ broken").unwrap();
        assert!(upsert_admin_user_in_file(&path, None, &entry("alice")).is_err());
        assert_eq!(
            fs::read_to_string(path).unwrap(),
            "admin { users = [ broken"
        );
    }

    #[test]
    fn ucl_scanner_handles_comments_strings_nested_blocks_and_escaping() {
        for admin in ["admin {", "admin = {", "\"admin\" {"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("config.ucl");
            let prefix = format!(
                "/* admin {{ users [] }} */\nother {{ admin {{ users []; }} }}\n{admin}\n  note = \"}}\"; // users [] }}\n"
            );
            let original = format!("{prefix}}}\n# suffix\n");
            fs::write(&path, original).unwrap();
            let user = entry("a\"\\b");
            upsert_admin_user_in_file(&path, None, &user).unwrap();
            let text = fs::read_to_string(&path).unwrap();
            assert!(text.starts_with(&prefix));
            assert!(text.ends_with("}\n# suffix\n"));
            assert_eq!(
                list_admin_users_in_file(&path, None).unwrap()[0].username,
                user.username
            );
        }
    }

    #[test]
    fn explicit_format_and_unknown_extension() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.custom");
        assert!(detect_format(&path, None).is_err());
        upsert_admin_user_in_file(&path, Some(ConfigFormat::Json), &entry("alice")).unwrap();
        assert_eq!(
            list_admin_users_in_file(&path, Some(ConfigFormat::Json))
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn ucl_wrapped_root_nested_comments_and_quoted_delimiters() {
        for original in [
            "{ /* outer /* inner */ admin { users []; } */ secret = \"[\"; }",
            "{ admin { note = \"users\"; users = [{ username = \"other\"; password_hash = \"${OTHER_HASH}\"; roles = [\"]\", \"}\"]; }]; } }",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("config.ucl");
            fs::write(&path, original).unwrap();
            upsert_admin_user_in_file(&path, None, &entry("alice")).unwrap();
            let listed = list_admin_users_in_file(&path, None).unwrap();
            assert!(listed.iter().any(|u| u.username == "alice"));
        }
    }

    #[test]
    fn ucl_heredoc_contents_are_never_scanned_as_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.ucl");
        let original =
            "message = <<END\nadmin { users = []; }\n\" /* # [ }\nEND\nadmin { enabled = true; }\n";
        fs::write(&path, original).unwrap();
        upsert_admin_user_in_file(&path, None, &entry("alice")).unwrap();
        let result = fs::read_to_string(&path).unwrap();
        assert!(result.starts_with("message = <<END\nadmin { users = []; }\n\" /* # [ }\nEND\n"));
        assert_eq!(
            list_admin_users_in_file(&path, None).unwrap()[0].username,
            "alice"
        );
    }
}
