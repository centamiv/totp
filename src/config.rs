//! Reads the INI configuration file holding the secrets.

use crate::otp::{self, Algorithm};
use ini::Ini;
use std::path::{Path, PathBuf};

pub struct Entry {
    pub issuer: String,
    pub user: String,
    pub key: Result<Vec<u8>, String>,
    pub digits: u32,
    pub period: u64,
    pub algorithm: Algorithm,
}

pub fn default_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config").join("totp").join("totp.ini"))
}

fn get<'a>(props: &'a ini::Properties, keys: &[&str]) -> Option<&'a str> {
    // Keys are case-insensitive.
    props
        .iter()
        .find(|(k, _)| keys.iter().any(|w| k.eq_ignore_ascii_case(w)))
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty())
}

pub fn load(path: &Path) -> Result<Vec<Entry>, String> {
    let ini = Ini::load_from_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut entries = Vec::new();

    for (section, props) in ini.iter() {
        let Some(section) = section else { continue };

        let mut errors = Vec::new();
        let key = match get(props, &["secret"]) {
            Some(s) => otp::decode_secret(s),
            None => Err("missing 'secret'".to_string()),
        };

        let digits = match get(props, &["digits"]) {
            None => 6,
            Some(v) => match v.parse::<u32>() {
                Ok(d @ 6..=10) => d,
                _ => {
                    errors.push(format!("invalid digits '{v}' (6-10)"));
                    6
                }
            },
        };
        let period = match get(props, &["period"]) {
            None => 30,
            Some(v) => match v.parse::<u64>() {
                Ok(p) if p > 0 => p,
                _ => {
                    errors.push(format!("invalid period '{v}'"));
                    30
                }
            },
        };
        let algorithm = match get(props, &["algorithm", "algo"]) {
            None => Algorithm::Sha1,
            Some(v) => Algorithm::parse(v).unwrap_or_else(|| {
                errors.push(format!("invalid algorithm '{v}'"));
                Algorithm::Sha1
            }),
        };

        let key = match (key, errors.is_empty()) {
            (Ok(k), true) => Ok(k),
            (Ok(_), false) => Err(errors.join("; ")),
            (Err(e), _) => Err(std::iter::once(e).chain(errors).collect::<Vec<_>>().join("; ")),
        };

        entries.push(Entry {
            issuer: get(props, &["issuer"]).unwrap_or(section).to_string(),
            user: get(props, &["user", "username", "account", "login"])
                .unwrap_or("")
                .to_string(),
            key,
            digits,
            period,
            algorithm,
        });
    }
    Ok(entries)
}

/// Warns if group or others can read the file (it holds secrets).
#[cfg(unix)]
pub fn permission_warning(path: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).ok()?.permissions().mode();
    (mode & 0o077 != 0).then(|| {
        format!(
            "warning: {} has permissions {:o}; recommended: chmod 600",
            path.display(),
            mode & 0o777
        )
    })
}

#[cfg(not(unix))]
pub fn permission_warning(_: &Path) -> Option<String> {
    None
}
