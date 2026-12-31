//! `totp --add`: new entries from a QR code image or an otpauth:// URI.
//!
//! Secrets must never be printed, not even in error messages.

use crate::config;
use crate::otp::{self, Algorithm};
use ini::Ini;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

/// Entry read from an otpauth://totp/... URI or a Google Authenticator export.
pub struct NewAccount {
    pub issuer: String,
    pub user: String,
    secret: String,
    key: Vec<u8>,
    digits: u32,
    period: u64,
    algorithm: Algorithm,
}

impl NewAccount {
    /// Current code and seconds left (to confirm the setup on the website).
    pub fn code(&self, now: u64) -> (String, u64) {
        let code = otp::totp(self.algorithm, &self.key, now, self.period, self.digits);
        (code, self.period - now % self.period)
    }
}

pub struct Added {
    pub account: NewAccount,
    /// false if the secret was already in the file, which was left untouched.
    pub written: bool,
}

/// What one or more URIs yield, before the file is written.
#[derive(Default)]
struct Import {
    accounts: Vec<NewAccount>,
    /// Notices to show: skipped entries, incomplete exports.
    notes: Vec<String>,
}

pub struct Report {
    pub added: Vec<Added>,
    pub notes: Vec<String>,
}

/// Adds to `config_path` the entries found in `source` (URI or image).
pub fn add(source: &str, config_path: &Path) -> Result<Report, String> {
    let import = if is_otpauth(source) {
        parse_any(source)?
    } else if Path::new(source).is_file() {
        accounts_from_image(Path::new(source))?
    } else {
        return Err("the --add argument is neither an existing image file \
                    nor an otpauth:// URI (put the URI in quotes)"
            .into());
    };
    if import.accounts.is_empty() {
        return Err(format!("no account to add. {}", import.notes.join("; ")));
    }
    let added = import
        .accounts
        .into_iter()
        .map(|a| save(a, config_path))
        .collect::<Result<_, _>>()?;
    Ok(Report { added, notes: import.notes })
}

/// A URI holds one account (otpauth) or many (otpauth-migration).
fn parse_any(uri: &str) -> Result<Import, String> {
    let is_migration = uri
        .trim()
        .split_once("://")
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("otpauth-migration"));
    if is_migration {
        parse_migration(uri.trim())
    } else {
        Ok(Import { accounts: vec![parse_uri(uri)?], notes: Vec::new() })
    }
}

/// Value of a protobuf field (only integers and byte strings are needed).
enum Field<'a> {
    Int(u64),
    Bytes(&'a [u8]),
}

fn varint(data: &mut &[u8]) -> Option<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = data.split_first()?;
        *data = rest;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// Splits a protobuf message into (field number, value) pairs.
fn fields(mut data: &[u8]) -> Option<Vec<(u64, Field<'_>)>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let tag = varint(&mut data)?;
        let value = match tag & 7 {
            0 => Field::Int(varint(&mut data)?),
            2 => {
                let len = usize::try_from(varint(&mut data)?).ok()?;
                let (bytes, rest) = data.split_at_checked(len)?;
                data = rest;
                Field::Bytes(bytes)
            }
            _ => return None,
        };
        out.push((tag >> 3, value));
    }
    Some(out)
}

/// Reads `otpauth-migration://offline?data=...`, the Google Authenticator export.
fn parse_migration(uri: &str) -> Result<Import, String> {
    const BAD: &str = "unreadable Google Authenticator export";
    let data = uri
        .split_once('?')
        .and_then(|(_, query)| query.split('&').find_map(|p| p.strip_prefix("data=")))
        .ok_or(BAD)?;
    let data: String = percent_decode(data).chars().filter(|c| *c != '=').collect();
    let payload = data_encoding::BASE64_NOPAD.decode(data.as_bytes()).map_err(|_| BAD)?;

    let mut import = Import::default();
    let (mut batch_size, mut batch_index) = (1, 0);
    for (number, value) in fields(&payload).ok_or(BAD)? {
        match (number, value) {
            (1, Field::Bytes(account)) => {
                match migration_account(&fields(account).ok_or(BAD)?) {
                    Ok(a) => import.accounts.push(a),
                    Err(note) => import.notes.push(note),
                }
            }
            (3, Field::Int(n)) => batch_size = n,
            (4, Field::Int(n)) => batch_index = n,
            _ => {}
        }
    }
    if batch_size > 1 {
        import.notes.push(format!(
            "this is QR code {} of {batch_size} in the export: add the others too",
            batch_index.saturating_add(1)
        ));
    }
    Ok(import)
}

/// One exported entry; the error is the notice to show if it is skipped.
fn migration_account(account: &[(u64, Field)]) -> Result<NewAccount, String> {
    let (mut key, mut name, mut issuer) = (Vec::new(), String::new(), String::new());
    let (mut algorithm, mut digits, mut kind) = (0, 0, 0);
    for (number, value) in account {
        match (number, value) {
            (1, Field::Bytes(b)) => key = b.to_vec(),
            (2, Field::Bytes(b)) => name = String::from_utf8_lossy(b).into_owned(),
            (3, Field::Bytes(b)) => issuer = String::from_utf8_lossy(b).into_owned(),
            (4, Field::Int(n)) => algorithm = *n,
            (5, Field::Int(n)) => digits = *n,
            (6, Field::Int(n)) => kind = *n,
            _ => {}
        }
    }
    let (issuer, user) = names(&issuer, &name);
    let skip = |why: &str| Err(format!("skipped {issuer}: {why}"));
    if kind == 1 {
        return skip("it is HOTP, not TOTP");
    }
    let algorithm = match algorithm {
        0 | 1 => Algorithm::Sha1,
        2 => Algorithm::Sha256,
        3 => Algorithm::Sha512,
        _ => return skip("unsupported algorithm"),
    };
    if key.is_empty() {
        return skip("missing secret");
    }
    let secret = data_encoding::BASE32_NOPAD.encode(&key);
    let digits = if digits == 2 { 8 } else { 6 };
    Ok(NewAccount { issuer, user, secret, key, digits, period: 30, algorithm })
}

/// Gets (issuer, user) from the issuer parameter and the "Issuer:user" label.
fn names(issuer: &str, label: &str) -> (String, String) {
    let (label_issuer, user) = label.split_once(':').unwrap_or(("", label));
    let user = clean(user);
    let issuer = [clean(issuer), clean(label_issuer), user.clone()]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| "Unnamed".into());
    (issuer, user)
}

fn is_otpauth(s: &str) -> bool {
    s.trim_start().to_ascii_lowercase().starts_with("otpauth")
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |j: usize| bytes.get(j).and_then(|b| (*b as char).to_digit(16));
        match (bytes[i], hex(i + 1), hex(i + 2)) {
            (b'%', Some(hi), Some(lo)) => {
                out.push((hi * 16 + lo) as u8);
                i += 3;
            }
            (b, _, _) => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Drops control characters, which would break the INI file or the table.
fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect::<String>().trim().to_string()
}

pub fn parse_uri(uri: &str) -> Result<NewAccount, String> {
    let uri = uri.trim();
    let (scheme, rest) = uri.split_once("://").ok_or("invalid otpauth:// URI")?;
    if !scheme.eq_ignore_ascii_case("otpauth") {
        return Err("invalid otpauth:// URI".into());
    }
    let (path, query) = rest.split_once('?').ok_or("URI without parameters: missing 'secret'")?;
    let (kind, label) = path.split_once('/').unwrap_or((path, ""));
    if !kind.eq_ignore_ascii_case("totp") {
        return Err("only otpauth://totp/ URIs are supported (no HOTP)".into());
    }

    let mut secret = None;
    let mut issuer = None;
    let mut digits = 6;
    let mut period = 30;
    let mut algorithm = Algorithm::Sha1;
    for pair in query.split('&') {
        let Some((name, value)) = pair.split_once('=') else { continue };
        match name.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(clean(&percent_decode(value))),
            "issuer" => issuer = Some(clean(&percent_decode(&value.replace('+', " ")))),
            "digits" => {
                digits = match value.parse() {
                    Ok(d @ 6..=10) => d,
                    _ => return Err("invalid 'digits' parameter (6-10)".into()),
                }
            }
            "period" => {
                period = match value.parse() {
                    Ok(p) if p > 0 => p,
                    _ => return Err("invalid 'period' parameter".into()),
                }
            }
            "algorithm" => {
                algorithm = Algorithm::parse(value).ok_or("invalid 'algorithm' parameter")?
            }
            _ => {}
        }
    }

    let secret = secret.filter(|s| !s.is_empty()).ok_or("the URI has no 'secret'")?;
    let key = otp::decode_secret(&secret)?;
    let (issuer, user) = names(&issuer.unwrap_or_default(), &percent_decode(label));

    Ok(NewAccount { issuer, user, secret, key, digits, period, algorithm })
}

/// Looks for QR codes in an image (full screenshot or crop).
fn accounts_from_image(path: &Path) -> Result<Import, String> {
    let img = image::ImageReader::open(path)
        .and_then(|r| r.with_guessed_format())
        .map_err(|e| format!("{}: {e}", path.display()))?
        .decode()
        .map_err(|e| format!("{}: unreadable image (PNG or JPEG): {e}", path.display()))?;

    // Transparent areas (window screenshots) are treated as white.
    let rgba = img.to_rgba8();
    let gray = image::GrayImage::from_fn(rgba.width(), rgba.height(), |x, y| {
        let [r, g, b, a] = rgba.get_pixel(x, y).0;
        let luma = (r as u32 * 299 + g as u32 * 587 + b as u32 * 114) / 1000;
        image::Luma([((luma * a as u32 + 255 * (255 - a as u32)) / 255) as u8])
    });

    let texts = scan(&gray);
    if texts.is_empty() {
        return Err(format!(
            "{}: no readable QR code. Try cropping the image around the code, \
             leaving some white margin",
            path.display()
        ));
    }
    let uris: Vec<&String> = texts.iter().filter(|t| is_otpauth(t)).collect();
    if uris.is_empty() {
        return Err(format!("{}: the QR code holds no otpauth:// URI", path.display()));
    }
    let mut import = Import::default();
    for uri in uris {
        let one = parse_any(uri)?;
        import.accounts.extend(one.accounts);
        import.notes.extend(one.notes);
    }
    Ok(import)
}

/// Tries the image as it is, then resized and with inverted colours.
fn scan(gray: &image::GrayImage) -> Vec<String> {
    for scale in [1.0_f32, 2.0, 0.5] {
        let (w, h) = ((gray.width() as f32 * scale) as u32, (gray.height() as f32 * scale) as u32);
        // Avoid huge images when upscaling.
        if w == 0 || h == 0 || w as u64 * h as u64 > 40_000_000 {
            continue;
        }
        let mut scaled = if scale == 1.0 {
            gray.clone()
        } else {
            image::imageops::resize(gray, w, h, image::imageops::FilterType::Triangle)
        };
        for inverted in [false, true] {
            if inverted {
                image::imageops::invert(&mut scaled);
            }
            let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(
                w as usize,
                h as usize,
                |x, y| scaled.get_pixel(x as u32, y as u32).0[0],
            );
            let mut found: Vec<String> = Vec::new();
            for grid in prepared.detect_grids() {
                if let Ok((_, text)) = grid.decode()
                    && !found.contains(&text)
                {
                    found.push(text);
                }
            }
            if !found.is_empty() {
                return found;
            }
        }
    }
    Vec::new()
}

/// Appends the entry without rewriting the file, so comments and layout survive.
fn save(account: NewAccount, path: &Path) -> Result<Added, String> {
    let io_err = |e: std::io::Error| format!("{}: {e}", path.display());
    let existing = if path.exists() { config::load(path)? } else { Vec::new() };
    if existing.iter().any(|e| e.key.as_ref() == Ok(&account.key)) {
        return Ok(Added { account, written: false });
    }

    let sections: Vec<String> = if path.exists() {
        let ini = Ini::load_from_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
        ini.sections().flatten().map(str::to_string).collect()
    } else {
        Vec::new()
    };
    // Square brackets are not allowed in a section name.
    let base = account.issuer.replace('[', "(").replace(']', ")");
    let mut section = base.clone();
    let mut n = 2;
    while sections.contains(&section) {
        section = format!("{base} {n}");
        n += 1;
    }

    let mut ini = Ini::new();
    {
        let mut s = ini.with_section(Some(section));
        s.set("issuer", account.issuer.as_str());
        if !account.user.is_empty() {
            s.set("user", account.user.as_str());
        }
        s.set("secret", account.secret.as_str());
        if account.digits != 6 {
            s.set("digits", account.digits.to_string());
        }
        if account.period != 30 {
            s.set("period", account.period.to_string());
        }
        match account.algorithm {
            Algorithm::Sha1 => {}
            Algorithm::Sha256 => {
                s.set("algorithm", "SHA256");
            }
            Algorithm::Sha512 => {
                s.set("algorithm", "SHA512");
            }
        }
    }
    let mut block = Vec::new();
    if fs::metadata(path).is_ok_and(|m| m.len() > 0) {
        block.push(b'\n');
    }
    ini.write_to(&mut block).map_err(io_err)?;

    // A new file or folder is readable by its owner only.
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir).map_err(io_err)?;
    }
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path).and_then(|mut f| f.write_all(&block)).map_err(io_err)?;

    Ok(Added { account, written: true })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    // Fake secrets: "1234567890" and "12345678901234567890" in Base32.
    const FAKE: &str = "GEZDGNBVGY3TQOJQ";
    const FAKE2: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("totp-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Fakes a screenshot: a small QR code inside a large image.
    fn screenshot(path: &Path, text: &str, module: u32, inverted: bool) {
        let code = qrcode::QrCode::new(text).unwrap();
        let side = code.width() as u32;
        let colors = code.to_colors();
        let mut img = image::GrayImage::from_fn(1920, 1080, |x, y| {
            image::Luma([if (x / 160 + y / 90) % 2 == 0 { 40 } else { 200 }])
        });
        let quiet = 4;
        for y in 0..(side + 2 * quiet) * module {
            for x in 0..(side + 2 * quiet) * module {
                let (mx, my) = ((x / module).wrapping_sub(quiet), (y / module).wrapping_sub(quiet));
                let dark = mx < side
                    && my < side
                    && colors[(my * side + mx) as usize] == qrcode::Color::Dark;
                img.put_pixel(1100 + x, 300 + y, image::Luma([if dark != inverted { 0 } else { 255 }]));
            }
        }
        img.save(path).unwrap();
    }

    /// Length-delimited protobuf field (always under 128 bytes in tests).
    fn bytes_field(number: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![number << 3 | 2, value.len() as u8];
        out.extend_from_slice(value);
        out
    }

    /// Fake export: (name, issuer, algorithm, digits, type) for each account.
    fn migration(accounts: &[(&str, &str, u8, u8, u8)], batch_size: u8) -> String {
        let mut payload = Vec::new();
        for (i, &(name, issuer, algorithm, digits, kind)) in accounts.iter().enumerate() {
            let mut a = bytes_field(1, format!("fake-secret--{i:07}").as_bytes());
            a.extend(bytes_field(2, name.as_bytes()));
            a.extend(bytes_field(3, issuer.as_bytes()));
            a.extend([4 << 3, algorithm, 5 << 3, digits, 6 << 3, kind]);
            payload.extend(bytes_field(1, &a));
        }
        payload.extend([2 << 3, 1, 3 << 3, batch_size, 4 << 3, 0]);
        let data = data_encoding::BASE64.encode(&payload);
        let data = data.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D");
        format!("otpauth-migration://offline?data={data}")
    }

    #[test]
    fn imports_every_account_of_an_export() {
        let dir = temp_dir("migration");
        let path = dir.join("totp.ini");
        let uri = migration(
            &[
                ("Acme:alice", "Acme", 1, 1, 2),
                ("Acme:bob", "Acme", 2, 2, 2),
                ("counter", "Old", 1, 1, 1),
                ("only@example.com", "", 3, 1, 2),
            ],
            2,
        );
        let report = add(&uri, &path).unwrap();
        assert_eq!(report.added.len(), 3);
        assert_eq!(report.notes.len(), 2, "{:?}", report.notes);

        let entries = config::load(&path).unwrap();
        let got: Vec<_> = entries
            .iter()
            .map(|e| (e.issuer.as_str(), e.user.as_str(), e.digits, e.algorithm))
            .collect();
        assert_eq!(
            got,
            [
                ("Acme", "alice", 6, Algorithm::Sha1),
                ("Acme", "bob", 8, Algorithm::Sha256),
                ("only@example.com", "only@example.com", 6, Algorithm::Sha512),
            ]
        );
        assert_eq!(entries[0].key.as_deref().unwrap(), b"fake-secret--0000000");
        assert!(add(&uri, &path).unwrap().added.iter().all(|a| !a.written));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reads_large_export_qr_from_screenshot() {
        let dir = temp_dir("export-qr");
        let png = dir.join("qr.png");
        let accounts = [("Acme:user@example.com", "Acme", 1, 1, 2); 10];
        screenshot(&png, &migration(&accounts, 1), 4, false);
        assert_eq!(accounts_from_image(&png).unwrap().accounts.len(), 10);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_broken_export() {
        for bad in ["otpauth-migration://offline", "otpauth-migration://offline?data=CgX_"] {
            assert!(parse_any(bad).is_err());
        }
        // Declared length runs past the end of the data.
        assert!(parse_any("otpauth-migration://offline?data=Cn8B").is_err());
    }

    #[test]
    fn parses_uri() {
        let a = parse_uri(&format!(
            "otpauth://totp/Old%3Ajane%40example.com?secret={FAKE}&issuer=Acme+Corp\
             &digits=8&period=60&algorithm=SHA256"
        ))
        .unwrap();
        assert_eq!((a.issuer.as_str(), a.user.as_str()), ("Acme Corp", "jane@example.com"));
        assert_eq!((a.digits, a.period, a.algorithm), (8, 60, Algorithm::Sha256));
    }

    #[test]
    fn rejects_bad_input_without_echoing_it() {
        for bad in [
            format!("otpauth://hotp/x?secret={FAKE}"),
            "otpauth://totp/x?issuer=y".to_string(),
            format!("otpauth://totp/x?secret={FAKE}&digits=3"),
            FAKE.to_string(),
        ] {
            let err = add(&bad, Path::new("/nonexistent/totp.ini")).err().unwrap();
            assert!(!err.contains(FAKE), "{err}");
        }
    }

    #[test]
    fn appends_keeping_comments_and_skips_duplicates() {
        let dir = temp_dir("append");
        let path = dir.join("totp.ini");
        let before = format!("; comment\n[Acme]\nsecret = {FAKE}\n");
        fs::write(&path, &before).unwrap();

        let uri = format!("otpauth://totp/Acme:a%3Bb%5Cc%20%C3%A8?secret={FAKE2}&issuer=Acme");
        assert!(add(&uri, &path).unwrap().added[0].written);
        assert!(!add(&uri, &path).unwrap().added[0].written);

        let after = fs::read_to_string(&path).unwrap();
        assert!(after.starts_with(&before));
        assert!(after.contains("[Acme 2]"));
        let entries = config::load(&path).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].issuer, "Acme");
        assert_eq!(entries[1].user, "a;b\\c è");
        assert_eq!(entries[1].key.as_deref().unwrap(), b"12345678901234567890");
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn new_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("perms");
        let path = dir.join("new").join("totp.ini");
        add(&format!("otpauth://totp/x?secret={FAKE}"), &path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reads_qr_from_screenshot() {
        let dir = temp_dir("qr");
        let uri = format!("otpauth://totp/Acme:alice?secret={FAKE}&issuer=Acme");
        for (module, inverted) in [(6, false), (3, false), (6, true)] {
            let png = dir.join("qr.png");
            screenshot(&png, &uri, module, inverted);
            let found = accounts_from_image(&png).unwrap();
            assert_eq!(found.accounts[0].issuer, "Acme", "module {module} inverted {inverted}");
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
