//! Offline systemd unit selection: vendor units, ordered overrides, drop-ins,
//! and masks. Reads files only; never talks to or reloads the host manager.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::unit_policy::{EffectivePolicy, UnitFragment, UnitParseError};

/// Origin of a selected unit fragment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitOrigin {
    /// The main unit file selected from the highest-precedence search dir.
    UnitFile,
    /// A `<unit>.d/*.conf` drop-in.
    DropIn,
    /// An empty unit file or `/dev/null` symlink mask.
    Mask,
}

/// Selected fragment plus its origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedFragment {
    /// Fragment source path.
    pub path: PathBuf,
    /// Whether this is the unit file, a drop-in, or a mask.
    pub origin: UnitOrigin,
    /// Loaded text (`None` for a mask).
    pub text: Option<String>,
}

/// Result of offline unit resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedUnit {
    /// Requested unit name.
    pub name: String,
    /// Selected fragments in systemd application order.
    pub fragments: Vec<SelectedFragment>,
    /// Whether a mask prevented loading.
    pub masked: bool,
    /// Whether no unit file existed in any search directory.
    pub missing: bool,
}

/// Ordered systemd unit search directories (highest precedence first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitSearchPaths {
    dirs: Vec<PathBuf>,
}

impl UnitSearchPaths {
    /// Default system unit search paths, highest precedence first.
    #[must_use]
    pub fn system() -> Self {
        Self {
            dirs: vec![
                PathBuf::from("/etc/systemd/system"),
                PathBuf::from("/run/systemd/system"),
                PathBuf::from("/usr/local/lib/systemd/system"),
                PathBuf::from("/usr/lib/systemd/system"),
            ],
        }
    }

    /// Default per-user systemd unit search paths, highest precedence first.
    ///
    /// Uses `XDG_CONFIG_HOME`/`HOME` and `XDG_DATA_HOME` when set, then the
    /// standard system-wide user unit directories. Reads environment values
    /// only; never queries or reloads the user manager.
    #[must_use]
    pub fn user() -> Self {
        use std::env;
        let non_empty = |key: &str| env::var_os(key).filter(|value| !value.is_empty());
        let config_home = non_empty("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| non_empty("HOME").map(|home| PathBuf::from(home).join(".config")));
        let data_home = non_empty("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| non_empty("HOME").map(|home| PathBuf::from(home).join(".local/share")));
        let mut dirs = Vec::new();
        if let Some(home) = config_home {
            dirs.push(home.join("systemd/user"));
        }
        dirs.push(PathBuf::from("/etc/systemd/user"));
        dirs.push(PathBuf::from("/run/systemd/user"));
        if let Some(runtime) = non_empty("XDG_RUNTIME_DIR") {
            dirs.push(PathBuf::from(runtime).join("systemd/user"));
        }
        if let Some(home) = data_home {
            dirs.push(home.join("systemd/user"));
        }
        dirs.push(PathBuf::from("/usr/local/lib/systemd/user"));
        dirs.push(PathBuf::from("/usr/lib/systemd/user"));
        Self { dirs }
    }

    /// Explicit ordered search paths, highest precedence first.
    #[must_use]
    pub const fn new(dirs: Vec<PathBuf>) -> Self {
        Self { dirs }
    }

    /// Search directories in precedence order.
    #[must_use]
    pub fn dirs(&self) -> &[PathBuf] {
        &self.dirs
    }
}

fn is_mask(path: &Path) -> bool {
    if let Ok(target) = std::fs::read_link(path) {
        if target == Path::new("/dev/null") {
            return true;
        }
    }
    std::fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() == 0)
}

fn read_utf8(path: &Path) -> Result<String, String> {
    crate::safe_io::read_regular_file_to_string(path, crate::safe_io::MAX_UNIT_BYTES, true)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))
}

fn collect_dropins(dirs: &[PathBuf], unit: &str) -> Vec<(PathBuf, String)> {
    let subdir = format!("{unit}.d");
    let mut by_name: BTreeMap<String, PathBuf> = BTreeMap::new();
    for dir in dirs {
        let dropin_dir = dir.join(&subdir);
        let Ok(entries) = std::fs::read_dir(&dropin_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if !Path::new(name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("conf"))
                || !path.is_file()
            {
                continue;
            }
            // Highest-precedence directory wins for duplicate drop-in names.
            by_name.entry(name.to_owned()).or_insert(path);
        }
    }
    by_name
        .into_values()
        .filter_map(|path| read_utf8(&path).ok().map(|text| (path, text)))
        .collect()
}

/// Resolve one unit name against explicit search paths.
///
/// # Errors
/// Returns a stable message when a selected fragment cannot be read or is not
/// valid UTF-8.
pub fn resolve_unit(name: &str, search_paths: &UnitSearchPaths) -> Result<ResolvedUnit, String> {
    let mut selected: Option<PathBuf> = None;
    for dir in search_paths.dirs() {
        let candidate = dir.join(name);
        if candidate.exists() || candidate.symlink_metadata().is_ok() {
            selected = Some(candidate);
            break;
        }
    }
    let Some(path) = selected else {
        return Ok(ResolvedUnit {
            name: name.to_owned(),
            fragments: Vec::new(),
            masked: false,
            missing: true,
        });
    };
    if is_mask(&path) {
        return Ok(ResolvedUnit {
            name: name.to_owned(),
            fragments: vec![SelectedFragment {
                path,
                origin: UnitOrigin::Mask,
                text: None,
            }],
            masked: true,
            missing: false,
        });
    }
    let text = read_utf8(&path)?;
    let mut fragments = vec![SelectedFragment {
        path,
        origin: UnitOrigin::UnitFile,
        text: Some(text),
    }];
    for (dropin_path, dropin_text) in collect_dropins(search_paths.dirs(), name) {
        fragments.push(SelectedFragment {
            path: dropin_path,
            origin: UnitOrigin::DropIn,
            text: Some(dropin_text),
        });
    }
    Ok(ResolvedUnit {
        name: name.to_owned(),
        fragments,
        masked: false,
        missing: false,
    })
}

impl ResolvedUnit {
    /// Effective policy parsed from all selected fragments in order.
    ///
    /// # Errors
    /// Returns [`UnitParseError`] for malformed fragment syntax.
    pub fn effective_policy(&self) -> Result<EffectivePolicy, UnitParseError> {
        let fragments: Vec<UnitFragment> = self
            .fragments
            .iter()
            .filter_map(|fragment| {
                fragment.text.as_ref().map(|text| UnitFragment {
                    label: fragment
                        .path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .map_or_else(|| fragment.path.display().to_string(), str::to_owned),
                    text: text.clone(),
                })
            })
            .collect();
        EffectivePolicy::parse(&fragments)
    }

    /// Source labels in application order.
    #[must_use]
    pub fn source_labels(&self) -> Vec<String> {
        self.fragments
            .iter()
            .map(|fragment| fragment.path.display().to_string())
            .collect()
    }
}
