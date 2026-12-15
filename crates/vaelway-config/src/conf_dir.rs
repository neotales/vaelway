//! Directory fragment loader (`conf.d/`) implementing [`neotales_config::Source`].

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use neotales_config::{IniFile, JsonFile, Source, SourceError, TomlFile, Value, YamlFile};

use crate::ucl::{UclError, UclSource, deep_merge_maps, is_true_not_found};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FragmentKind {
    Ucl,
    Toml,
    Yaml,
    Json,
    Ini,
    Env,
}

impl FragmentKind {
    fn from_path(path: &Path) -> Option<Self> {
        if path.file_name().and_then(|n| n.to_str()) == Some(".env") {
            return Some(Self::Env);
        }
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "ucl" => Some(Self::Ucl),
            "toml" => Some(Self::Toml),
            "yaml" | "yml" => Some(Self::Yaml),
            "json" => Some(Self::Json),
            "ini" => Some(Self::Ini),
            "env" => Some(Self::Env),
            _ => None,
        }
    }
}

/// Loads and lexicographically deep-merges configuration fragments from a directory (`conf.d/`).
///
/// Supported extensions: `.ucl`, `.toml`, `.yaml`, `.yml`, `.json`, `.ini`, and `.env`.
/// Subdirectories and files with unrecognized extensions are ignored.
#[derive(Clone)]
pub struct ConfDirSource {
    dir: PathBuf,
    optional: bool,
    reload_on_change: bool,
    ucl_sources: Arc<Mutex<BTreeMap<PathBuf, UclSource>>>,
}

#[allow(
    clippy::missing_fields_in_debug,
    reason = "directory paths may identify host topology; only behavior flags are shown"
)]
impl fmt::Debug for ConfDirSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfDirSource")
            .field("optional", &self.optional)
            .field("reload_on_change", &self.reload_on_change)
            .finish_non_exhaustive()
    }
}

impl ConfDirSource {
    /// Creates a new [`ConfDirSource`] scanning `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            optional: false,
            reload_on_change: true,
            ucl_sources: Arc::default(),
        }
    }

    /// Treats a missing directory (`NotFound`) as an empty configuration map instead of an error.
    #[must_use]
    pub const fn optional(mut self, optional: bool) -> Self {
        self.optional = optional;
        self
    }

    /// Controls whether [`Source::watch_paths`] reports the directory and discovered files.
    #[must_use]
    pub const fn reload_on_change(mut self, reload_on_change: bool) -> Self {
        self.reload_on_change = reload_on_change;
        self
    }

    /// Returns the configured directory path.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn ucl_source(&self, path: &Path) -> UclSource {
        self.ucl_sources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(path.to_path_buf())
            .or_insert_with(|| UclSource::new(path))
            .clone()
    }

    /// Loads fragments without discarding their filenames or UCL locations.
    pub fn load_detailed(&self) -> Result<Value, UclError> {
        let files = self.discover_files().map_err(|err| UclError::File {
            path: self.dir.clone(),
            error: Box::new(UclError::Io {
                message: err.to_string(),
            }),
        })?;
        let mut merged = BTreeMap::new();
        for (path, kind) in files.unwrap_or_default() {
            let value = if kind == FragmentKind::Ucl {
                self.ucl_source(&path).load_detailed()?
            } else {
                load_fragment(&path, kind).map_err(|err| UclError::File {
                    path: path.clone(),
                    error: Box::new(UclError::Io {
                        message: err.to_string(),
                    }),
                })?
            };
            let mut value = value;
            let Value::Map(map) = &mut value else {
                return Err(UclError::File {
                    path,
                    error: Box::new(UclError::Io {
                        message: "fragment must be a configuration map".to_owned(),
                    }),
                });
            };
            deep_merge_maps(&mut merged, std::mem::take(map));
        }
        Ok(Value::Map(merged))
    }

    fn discover_files(&self) -> Result<Option<Vec<(PathBuf, FragmentKind)>>, SourceError> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(err) if self.optional && is_true_not_found(&self.dir, &err) => return Ok(None),
            Err(_) => return Err(SourceError::unavailable()),
        };

        let mut files: Vec<(String, PathBuf, FragmentKind)> = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|_| SourceError::unavailable())?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(kind) = FragmentKind::from_path(&path) else {
                continue;
            };
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                return Err(SourceError::invalid());
            };
            files.push((name, path, kind));
        }

        files.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(Some(
            files
                .into_iter()
                .map(|(_, path, kind)| (path, kind))
                .collect(),
        ))
    }
}

impl Source for ConfDirSource {
    fn load(&self) -> Result<Value, SourceError> {
        self.load_detailed().map_err(|err| err.to_source_error())
    }

    fn watch_paths(&self) -> Vec<PathBuf> {
        if !self.reload_on_change {
            return Vec::new();
        }
        let mut paths = vec![self.dir.clone()];
        if let Ok(Some(files)) = self.discover_files() {
            for (path, kind) in files {
                if kind == FragmentKind::Ucl {
                    paths.extend(self.ucl_source(&path).watch_paths());
                }
                if !paths.contains(&path) {
                    paths.push(path);
                }
            }
        }
        paths.sort();
        paths.dedup();
        // The directory remains first for callers using it as the primary watch root.
        paths.retain(|p| p != &self.dir);
        paths.insert(0, self.dir.clone());
        paths
    }
}

fn load_fragment(path: &Path, kind: FragmentKind) -> Result<Value, SourceError> {
    match kind {
        FragmentKind::Ucl => UclSource::new(path).load(),
        FragmentKind::Toml => TomlFile::new(path).load(),
        FragmentKind::Yaml => YamlFile::new(path).load(),
        FragmentKind::Json => JsonFile::new(path).load(),
        FragmentKind::Ini => IniFile::new(path).load(),
        FragmentKind::Env => load_dotenv_map(path),
    }
}

fn load_dotenv_map(path: &Path) -> Result<Value, SourceError> {
    let bytes = fs::read(path).map_err(|_| SourceError::unavailable())?;
    let text = String::from_utf8(bytes).map_err(|_| SourceError::invalid())?;
    let doc = neotales_dotenv::parse(&text);
    if doc.first_invalid().is_some() {
        return Err(SourceError::invalid());
    }
    let map = doc
        .iter()
        .map(|(k, v)| (k.to_owned(), Value::String(v.to_owned())))
        .collect();
    Ok(Value::Map(map))
}

#[cfg(test)]
mod tests {
    use super::*;
    use neotales_config::Builder;
    use tempfile::tempdir;

    #[test]
    fn merges_all_supported_formats_lexicographically() {
        let dir = tempdir().unwrap();
        let conf_d = dir.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();

        fs::write(
            conf_d.join("00-base.ucl"),
            "version = 1\nservices \"api\" { connect_timeout = 5s }\n",
        )
        .unwrap();
        fs::write(
            conf_d.join("10-routes.toml"),
            "[routes.api]\nservice = \"api\"\npaths = [\"/api/{*rest}\"]\n",
        )
        .unwrap();
        fs::write(
            conf_d.join("20-services.yaml"),
            "services:\n  api:\n    lb: least_conn\n    upstreams:\n      - address: \"127.0.0.1:8080\"\n",
        )
        .unwrap();
        fs::write(
            conf_d.join("30-tls.json"),
            r#"{"tls": {"fallback_self_signed": true}}"#,
        )
        .unwrap();
        fs::write(
            conf_d.join("40-obs.ini"),
            "[observability]\nlog_level = debug\n",
        )
        .unwrap();
        fs::write(conf_d.join("50-extra.env"), "state_dir=/tmp/vaelway-env\n").unwrap();
        // Ignored non-config file
        fs::write(conf_d.join("README.md"), "ignored").unwrap();

        let src = ConfDirSource::new(&conf_d);
        let watch = src.watch_paths();
        assert_eq!(watch.len(), 7);
        assert_eq!(watch[0], conf_d);

        let cfg = Builder::new().source("conf.d", src).build().unwrap();
        assert_eq!(cfg.get::<i64>("version").unwrap(), 1);
        assert_eq!(cfg.get::<String>("services.api.lb").unwrap(), "least_conn");
        assert_eq!(
            cfg.get::<String>("services.api.connect_timeout").unwrap(),
            "5s"
        );
        assert_eq!(cfg.get::<String>("routes.api.service").unwrap(), "api");
        assert!(cfg.get::<bool>("tls.fallback_self_signed").unwrap());
        assert_eq!(
            cfg.get::<String>("observability.log_level").unwrap(),
            "debug"
        );
        assert_eq!(cfg.get::<String>("state_dir").unwrap(), "/tmp/vaelway-env");
    }

    #[test]
    fn optional_missing_dir_returns_empty_map_and_required_fails() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("no-such-conf.d");

        let required = ConfDirSource::new(&missing).optional(false);
        assert_eq!(required.load().unwrap_err(), SourceError::unavailable());

        let optional = ConfDirSource::new(&missing).optional(true);
        let val = optional.load().unwrap();
        assert_eq!(val, Value::Map(BTreeMap::new()));
        assert_eq!(optional.watch_paths(), vec![missing]);
    }
}
