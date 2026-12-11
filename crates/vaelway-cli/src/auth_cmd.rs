//! Local credential management. Plaintext is held in zeroizing buffers only.

#[cfg(unix)]
use std::io::Write;
use std::io::{IsTerminal, Read};

use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use vaelway_admin::password::{generate_random_password, hash_password, is_valid_argon2id_phc};
use vaelway_config::edit::{
    ConfigUserEntry, UpsertOutcome, list_admin_users_in_file, remove_admin_user_in_file,
    upsert_admin_user_in_file,
};
use zeroize::Zeroizing;

use crate::cli::{AuthCommand, PasswordInput};

pub(crate) fn run(command: &AuthCommand, json_output: bool) -> Result<u8> {
    let report = match command {
        AuthCommand::SetUser {
            username,
            source,
            password,
            roles,
        } => {
            let path = source.path();
            let format = source.format.map(Into::into);
            let roles = if roles.is_empty() {
                list_admin_users_in_file(&path, format)?
                    .into_iter()
                    .find(|u| u.username.eq_ignore_ascii_case(username))
                    .map_or_else(|| vec!["admin".into()], |u| u.roles)
            } else {
                roles.clone()
            };
            let plaintext = read_password(password)?;
            let hash = hash_password(&plaintext)?;
            ensure!(is_valid_argon2id_phc(&hash), "invalid generated hash");
            let outcome = upsert_admin_user_in_file(
                &path,
                format,
                &ConfigUserEntry {
                    username: username.clone(),
                    password_hash: hash,
                    roles: roles.clone(),
                },
            )?;
            let mut report = json!({"ok": true, "action": if outcome == UpsertOutcome::Created { "created" } else { "updated" },
                "username": username, "roles": roles, "config": path});
            if password.generate {
                report["generated_password"] = json!(&*plaintext);
            }
            report
        }
        AuthCommand::RemoveUser {
            username,
            source,
            if_exists,
        } => {
            let path = source.path();
            let removed =
                remove_admin_user_in_file(&path, source.format.map(Into::into), username)?;
            let report = json!({"ok": removed || *if_exists, "removed": removed, "username": username, "config": path});
            crate::output::print(json_output, &report);
            return Ok(u8::from(!removed && !if_exists));
        }
        AuthCommand::ListUsers { source } => {
            let path = source.path();
            json!({"ok": true, "users": list_admin_users_in_file(&path, source.format.map(Into::into))?, "config": path})
        }
        AuthCommand::HashPassword { password } => {
            let plaintext = read_password(password)?;
            let hash = hash_password(&plaintext)?;
            if !json_output {
                println!("{hash}");
                if password.generate {
                    println!("Generated password: {}", *plaintext);
                }
                return Ok(0);
            }
            let mut report = json!({"ok": true, "password_hash": hash});
            if password.generate {
                report["generated_password"] = json!(&*plaintext);
            }
            report
        }
    };
    crate::output::print(json_output, &report);
    Ok(0)
}

fn trim_newline(password: &mut String) {
    if password.ends_with('\n') {
        password.pop();
        if password.ends_with('\r') {
            password.pop();
        }
    }
}

fn read_password(input: &PasswordInput) -> Result<Zeroizing<String>> {
    let mut password = Zeroizing::new(String::new());
    if input.generate {
        return Ok(generate_random_password(24)?);
    } else if let Some(path) = &input.password_file {
        std::fs::File::open(path)
            .context("opening password file")?
            .read_to_string(&mut password)?;
        trim_newline(&mut password);
    } else if let Some(var) = &input.password_env {
        password = Zeroizing::new(
            std::env::var(var).context("password environment variable is unset or not UTF-8")?,
        );
    } else if input.password_stdin {
        std::io::stdin().read_to_string(&mut password)?;
        trim_newline(&mut password);
    } else {
        return prompt();
    }
    ensure!(!password.is_empty(), "password must not be empty");
    Ok(password)
}

fn prompt() -> Result<Zeroizing<String>> {
    const HELP: &str = "hidden interactive prompting requires a Unix TTY; use --password-file, --password-env, --password-stdin, or --generate";
    if !std::io::stdin().is_terminal() {
        bail!(HELP);
    }
    #[cfg(unix)]
    {
        use rustix::termios::{LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr};
        struct Restore(Termios);
        impl Drop for Restore {
            fn drop(&mut self) {
                let _ = tcsetattr(std::io::stdin(), OptionalActions::Now, &self.0);
            }
        }
        let original = tcgetattr(std::io::stdin()).context(HELP)?;
        let mut hidden = original.clone();
        hidden
            .local_modes
            .remove(LocalModes::ECHO | LocalModes::ECHONL);
        let _restore = Restore(original);
        tcsetattr(std::io::stdin(), OptionalActions::Now, &hidden).context(HELP)?;
        let mut first = Zeroizing::new(String::new());
        let mut second = Zeroizing::new(String::new());
        eprint!("Password: ");
        std::io::stderr().flush()?;
        std::io::stdin().read_line(&mut first)?;
        eprint!("\nConfirm password: ");
        std::io::stderr().flush()?;
        std::io::stdin().read_line(&mut second)?;
        eprintln!();
        trim_newline(&mut first);
        trim_newline(&mut second);
        ensure!(!first.is_empty(), "password must not be empty");
        ensure!(first == second, "passwords do not match");
        Ok(first)
    }
    #[cfg(not(unix))]
    bail!(HELP)
}
