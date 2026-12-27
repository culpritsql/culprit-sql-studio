//! `culprit update`: replace this binary with the latest published release's, verified against that release's
//! signed SHA256SUMS.txt. It runs only when asked: no other command checks for updates or goes online for them, so an agent
//! running `culprit scan` never makes a call it didn't ask for.

use std::cmp::Ordering;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Args;
use culprit_model::{
    error::{Error, ErrorCode, Result},
    t,
};
use serde_json::{Value, json};

use crate::output::{Format, Out};

mod signature;

const REPO: &str = "culpritsql/culprit-sql-studio";
const CURRENT: &str = env!("CARGO_PKG_VERSION");
const UPDATER_KEY: &str = env!("CULPRIT_UPDATER_PUBLIC_KEY");
const CHECKSUMS: &str = "SHA256SUMS.txt";
const CHECKSUM_SIGNATURE: &str = "SHA256SUMS.txt.sig";
const MAX_SIGNATURE_BYTES: u64 = 4 * 1024;
const MAX_CHECKSUM_BYTES: u64 = 1024 * 1024;
const MAX_RELEASE_METADATA_BYTES: u64 = 1024 * 1024;
const MAX_RELEASE_TAG_BYTES: usize = 64;
/// Far above any release binary, so a wrong or hostile response can't fill memory.
const MAX_DOWNLOAD: u64 = 256 * 1024 * 1024;

#[derive(Args)]
pub struct UpdateArgs {
    /// Only say whether a newer release exists; change nothing.
    #[arg(long)]
    check: bool,
}

/// A release version: `x.y.z`, with an optional pre-release tag that sorts below the release it precedes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Version {
    numbers: [u64; 3],
    pre: Option<String>,
}

impl Version {
    /// `0.2.0`, `v0.2.0` or `0.2.1-beta.1`. Build metadata (`+…`) is ignored.
    pub(crate) fn parse(text: &str) -> Option<Version> {
        let text = text.strip_prefix('v').unwrap_or(text);
        let text = match text.split_once('+') {
            Some((version, metadata)) if valid_version_suffix(metadata) => version,
            Some(_) => return None,
            None => text,
        };
        let (core, pre) = match text.split_once('-') {
            Some((core, pre)) if valid_version_suffix(pre) => (core, Some(pre.to_string())),
            Some(_) => return None,
            None => (text, None),
        };
        let mut parts = core.split('.');
        let mut numbers = [0u64; 3];
        for slot in &mut numbers {
            let number = parts.next()?;
            if !number.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            *slot = number.parse().ok()?;
        }
        parts.next().is_none().then_some(Version { numbers, pre })
    }
}

/// The exact validated path component is also bound by the signed release manifest.
struct ReleaseTag {
    name: String,
    version: Version,
}

impl ReleaseTag {
    fn parse(name: &str) -> Option<Self> {
        if name.len() > MAX_RELEASE_TAG_BYTES || name.contains('+') {
            return None;
        }
        Some(Self { name: name.to_owned(), version: Version::parse(name)? })
    }

    fn url(&self) -> String {
        format!("https://github.com/{REPO}/releases/tag/{}", self.name)
    }
}

fn valid_version_suffix(text: &str) -> bool {
    text.split('.').all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_alphanumeric()))
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [major, minor, patch] = self.numbers;
        write!(f, "{major}.{minor}.{patch}")?;
        if let Some(pre) = &self.pre {
            write!(f, "-{pre}")?;
        }
        Ok(())
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.numbers.cmp(&other.numbers).then_with(|| match (&self.pre, &other.pre) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(a), Some(b)) => a.cmp(b),
        })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The release asset holding the bare CLI for this platform, or none where Culprit ships no prebuilt binary.
pub(crate) fn asset_for(os: &str, arch: &str) -> Option<&'static str> {
    match (os, arch) {
        // Apple silicon only.
        ("macos", "aarch64") => Some("culprit-cli-macos"),
        ("linux", "x86_64") => Some("culprit-cli-linux-x86_64"),
        ("windows", "x86_64") => Some("culprit-cli-windows-x64.exe"),
        _ => None,
    }
}

/// The SHA-256 a `sha256sum` listing gives for `name` (`<hex>  <name>`, or `<hex> *<name>` in binary mode).
pub(crate) fn checksum_for(sums: &str, name: &str) -> Option<String> {
    sums.lines().find_map(|line| {
        let (hex, file) = line.trim().split_once(char::is_whitespace)?;
        let file = file.trim_start();
        let file = file.strip_prefix('*').unwrap_or(file);
        (file == name && hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| hex.to_ascii_lowercase())
    })
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(windows)]
fn sibling(target: &Path, suffix: &str) -> io::Result<PathBuf> {
    let name =
        target.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, t!("cli.update.no_file_name")))?;
    let mut name = name.to_os_string();
    name.push(suffix);
    Ok(target.with_file_name(name))
}

/// Writes `bytes` next to `target` through a randomized, exclusively created temp file (`O_NOFOLLOW`, `0o755` set on the
/// file descriptor, `sync_all`) and moves it into place, leaving the old binary untouched and no temp file behind on failure.
#[cfg(not(windows))]
pub(crate) fn replace_file(target: &Path, bytes: &[u8]) -> io::Result<()> {
    culprit_admission::durable_fs::replace_file_with_mode(target, bytes, 0o755)?.sync_parent()
}

/// Writes `bytes` next to `target` through a randomized exclusively created temp file and moves it into place.
#[cfg(windows)]
pub(crate) fn replace_file(target: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let suffix = culprit_admission::durable_fs::random_id().map_err(|_| io::Error::other("random_id failed"))?;
    let staged = sibling(target, &format!(".{suffix}.tmp"))?;
    let written = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&staged)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&staged);
        return Err(e);
    }
    move_into_place(&staged, target).inspect_err(|_| {
        let _ = std::fs::remove_file(&staged);
    })
}

/// Windows won't overwrite a running executable but will rename it: the old one moves aside to `<exe>.old` (removed on
/// the next run) and the new one takes its name.
#[cfg(windows)]
fn move_into_place(staged: &Path, target: &Path) -> io::Result<()> {
    let old = sibling(target, ".old")?;
    let _ = std::fs::remove_file(&old);
    std::fs::rename(target, &old)?;
    std::fs::rename(staged, target).inspect_err(|_| {
        let _ = std::fs::rename(&old, target);
    })
}

/// Removes the `<exe>.old` a previous update on Windows left behind. Best-effort, and a no-op elsewhere.
pub(crate) fn remove_stale_old() {
    #[cfg(windows)]
    if let Ok(exe) = std::env::current_exe()
        && let Ok(old) = sibling(&exe, ".old")
    {
        let _ = std::fs::remove_file(old);
    }
}

fn update_client_options() -> culprit_http::HttpClientOptions {
    culprit_http::HttpClientOptions::direct(Duration::from_secs(300))
        .connect_timeout(Duration::from_secs(15))
        .proxy(culprit_http::ProxyPolicy::Ambient)
        .user_agent(concat!("culprit/", env!("CARGO_PKG_VERSION")))
}

/// API metadata calls may carry `GITHUB_TOKEN`, so they never follow redirects.
fn api_agent() -> ureq::Agent {
    update_client_options().max_redirects(0).build()
}

/// Release downloads redirect from github.com to asset storage and never carry any token.
fn download_agent() -> ureq::Agent {
    update_client_options().max_redirects(5).build()
}

/// A request that didn't reach GitHub: `message` says which.
fn offline(message: String) -> Error {
    Error::new(ErrorCode::ConnectionFailed, message).with_hint(t!("cli.update.offline_hint"))
}

fn rate_limited(response: &ureq::http::Response<ureq::Body>) -> bool {
    let status = response.status().as_u16();
    status == 429
        || (status == 403 && response.headers().get("x-ratelimit-remaining").and_then(|v| v.to_str().ok()) == Some("0"))
}

fn map_check_error(error: &ureq::Error) -> Error {
    offline(t!("cli.update.check_failed", why = culprit_http::safe_error_reason(error)))
}

fn map_read_error(error: &ureq::Error) -> Error {
    Error::new(ErrorCode::ConnectionFailed, t!("cli.update.read_failed", why = culprit_http::safe_error_reason(error)))
}

fn map_download_error(name: &str, error: &ureq::Error, with_offline_hint: bool) -> Error {
    let message = t!("cli.update.download_failed", name = name, why = culprit_http::safe_error_reason(error));
    if with_offline_hint { offline(message) } else { Error::new(ErrorCode::ConnectionFailed, message) }
}

fn github_authorization_header(token: &str) -> Option<zeroize::Zeroizing<String>> {
    let trimmed = token.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    Some(zeroize::Zeroizing::new(format!("Bearer {trimmed}")))
}

/// The latest published release's tag. Drafts and pre-releases are not "latest" on GitHub.
fn latest_tag(agent: &ureq::Agent) -> Result<ReleaseTag> {
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let mut request =
        agent.get(&url).header("Accept", "application/vnd.github+json").header("X-GitHub-Api-Version", "2022-11-28");
    // Only on this call, never on downloads: it lifts the API's rate limit for CI runners that share an address.
    if let Ok(token) = std::env::var("GITHUB_TOKEN").map(zeroize::Zeroizing::new)
        && let Some(bearer) = github_authorization_header(&token)
    {
        request = request.header("Authorization", bearer.as_str());
    }
    let mut response = request.call().map_err(|e| map_check_error(&e))?;
    if rate_limited(&response) {
        return Err(Error::new(ErrorCode::ConnectionFailed, t!("cli.update.rate_limited"))
            .with_hint(t!("cli.update.rate_limited_hint")));
    }
    let status = response.status().as_u16();
    if status == 404 {
        return Err(Error::not_found(t!("cli.update.no_release"))
            .with_hint(t!("cli.update.see", url = format!("https://github.com/{REPO}/releases"))));
    }
    if status != 200 {
        return Err(Error::new(
            ErrorCode::ConnectionFailed,
            t!("cli.update.status_latest", status = status.to_string()),
        ));
    }
    let text =
        culprit_http::read_bounded_string(&mut response, MAX_RELEASE_METADATA_BYTES).map_err(|e| map_read_error(&e))?;
    let body: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    body.get("tag_name")
        .and_then(Value::as_str)
        .and_then(ReleaseTag::parse)
        .ok_or_else(|| Error::internal(t!("cli.update.no_tag")))
}

fn download(agent: &ureq::Agent, release: &ReleaseTag, name: &str) -> Result<Vec<u8>> {
    let tag = release.name.as_str();
    // By tag, never /latest/download: a release published between two downloads can't mix versions.
    let url = format!("https://github.com/{REPO}/releases/download/{tag}/{name}");
    let mut response = agent.get(&url).call().map_err(|e| map_download_error(name, &e, true))?;
    match response.status().as_u16() {
        200 => {}
        404 => {
            return Err(Error::not_found(t!("cli.update.no_asset", tag = tag, name = name))
                .with_hint(t!("cli.update.see", url = release.url())));
        }
        status => {
            return Err(Error::new(
                ErrorCode::ConnectionFailed,
                t!("cli.update.status_asset", status = status.to_string(), name = name),
            ));
        }
    }
    let limit = match name {
        CHECKSUM_SIGNATURE => MAX_SIGNATURE_BYTES,
        CHECKSUMS => MAX_CHECKSUM_BYTES,
        _ => MAX_DOWNLOAD,
    };
    response.body_mut().with_config().limit(limit).read_to_vec().map_err(|e| map_download_error(name, &e, false))
}

/// Where this binary lives, and a refusal when a package manager owns it: replacing its file would leave the
/// manager's records pointing at a binary it didn't install.
fn this_binary() -> Result<PathBuf> {
    let exe = std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .map_err(|e| Error::internal(t!("cli.update.no_binary", why = e.to_string())))?;
    let path = exe.to_string_lossy();
    if path.contains("/Cellar/") || path.contains("/nix/store/") {
        return Err(Error::new(
            ErrorCode::Unsupported,
            t!("cli.update.package_manager", path = exe.display().to_string()),
        )
        .with_hint(t!("cli.update.package_manager_hint")));
    }
    Ok(exe)
}

fn version_of(text: &str) -> Result<Version> {
    Version::parse(text).ok_or_else(|| Error::internal(t!("cli.update.not_a_version", text = text)))
}

pub async fn run(args: UpdateArgs, out: &Out) -> Result<u8> {
    let json = out.format() == Format::Json;
    let language = culprit_model::i18n::LanguageContext::current();
    let outcome = tokio::task::spawn_blocking(move || language.run(|| update(args.check)))
        .await
        .map_err(|e| Error::internal(e.to_string()))??;
    match outcome {
        Outcome::Checked { current, release } => {
            let latest = &release.version;
            let available = latest > &current;
            if json {
                out.value(&json!({
                    "current": current.to_string(),
                    "latest": latest.to_string(),
                    "update_available": available,
                    "url": release.url(),
                }));
            } else if available {
                out.line(format_args!(
                    "{} {}",
                    t!("cli.update.available", latest = latest.to_string(), current = current.to_string()),
                    t!("cli.update.run")
                ));
            } else {
                out.line(format_args!("{}", up_to_date(&current, latest)));
            }
        }
        Outcome::UpToDate { current, latest } => {
            if json {
                out.value(&json!({ "updated": false, "current": current.to_string(), "latest": latest.to_string() }));
            } else {
                out.line(format_args!("{}", up_to_date(&current, &latest)));
            }
        }
        Outcome::Updated { from, to, path } => {
            if json {
                out.value(&json!({
                    "updated": true,
                    "from": from.to_string(),
                    "to": to.to_string(),
                    "path": path.display().to_string(),
                }));
            } else {
                out.line(format_args!(
                    "{}",
                    t!(
                        "cli.update.updated",
                        from = from.to_string(),
                        to = to.to_string(),
                        path = path.display().to_string()
                    )
                ));
            }
        }
    }
    Ok(0)
}

fn up_to_date(current: &Version, latest: &Version) -> String {
    if current == latest {
        t!("cli.update.latest", current = current.to_string())
    } else {
        t!("cli.update.up_to_date", current = current.to_string(), latest = latest.to_string())
    }
}

enum Outcome {
    Checked { current: Version, release: ReleaseTag },
    UpToDate { current: Version, latest: Version },
    Updated { from: Version, to: Version, path: PathBuf },
}

fn update(check_only: bool) -> Result<Outcome> {
    let current = version_of(CURRENT)?;
    let release = latest_tag(&api_agent())?;
    if check_only {
        return Ok(Outcome::Checked { current, release });
    }
    if release.version <= current {
        return Ok(Outcome::UpToDate { current, latest: release.version });
    }
    let asset = asset_for(std::env::consts::OS, std::env::consts::ARCH).ok_or_else(|| {
        Error::new(
            ErrorCode::Unsupported,
            t!("cli.update.no_prebuilt", os = std::env::consts::OS, arch = std::env::consts::ARCH),
        )
        .with_hint(t!("cli.update.from_source", url = format!("https://github.com/{REPO}#get-started")))
    })?;
    let exe = this_binary()?;

    let downloads = download_agent();
    let binary =
        download_verified_binary(&release.name, asset, UPDATER_KEY, |name| download(&downloads, &release, name))?;
    replace_file(&exe, &binary).map_err(|e| {
        let dir = exe.parent().map(|d| d.display().to_string()).unwrap_or_default();
        if e.kind() == io::ErrorKind::PermissionDenied {
            Error::new(
                ErrorCode::PermissionDenied,
                t!("cli.update.cant_replace", path = exe.display().to_string(), dir = dir),
            )
            .with_hint(if cfg!(windows) {
                t!("cli.update.cant_replace_windows")
            } else {
                t!("cli.update.cant_replace_unix")
            })
        } else {
            Error::internal(t!("cli.update.replace_failed", path = exe.display().to_string(), why = e.to_string()))
        }
    })?;
    Ok(Outcome::Updated { from: current, to: release.version, path: exe })
}

fn download_verified_binary(
    tag: &str,
    asset: &str,
    public_key: &str,
    mut download_asset: impl FnMut(&str) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let signature = download_asset(CHECKSUM_SIGNATURE)?;
    let sums = download_asset(CHECKSUMS)?;
    signature::verify_manifest(&sums, &signature, public_key, tag)?;
    let sums = std::str::from_utf8(&sums).map_err(|_| Error::internal(t!("cli.update.sums_not_text")))?;
    let expected = checksum_for(sums, asset)
        .ok_or_else(|| Error::internal(t!("cli.update.sums_missing", tag = tag, asset = asset)))?;
    let binary = download_asset(asset)?;
    let actual = sha256_hex(&binary);
    if actual != expected {
        return Err(Error::new(
            ErrorCode::Internal,
            t!("cli.update.mismatch", asset = asset, tag = tag, expected = &expected, actual = &actual),
        )
        .with_hint(t!("cli.update.mismatch_hint")));
    }
    Ok(binary)
}

#[cfg(test)]
mod tests {
    use culprit_model::{
        error::{Error, ErrorCode},
        t,
    };

    use super::*;

    // Signed with a throwaway key using the pinned `tauri signer sign --app-version 1.2.3`.
    const FIXTURE_KEY: &str = include_str!("../tests/fixtures/update/updater.pub");
    const ASSET: &str = "culprit-cli-linux-x86_64";
    const SUMS: &[u8] = include_bytes!("../tests/fixtures/update/SHA256SUMS.txt");
    const SIGNATURE: &[u8] = include_bytes!("../tests/fixtures/update/SHA256SUMS.txt.sig");

    #[test]
    fn rejects_tampered_checksums_before_requesting_the_binary() {
        let extra_line = [SUMS, b"\n"].concat();
        // Even a missing entry or invalid UTF-8 must fail signature verification before the listing is parsed.
        for altered in [extra_line.as_slice(), b"no checksum", &[0xff]] {
            let result = download_verified_binary("v1.2.3", ASSET, FIXTURE_KEY, |name| match name {
                CHECKSUM_SIGNATURE => Ok(SIGNATURE.to_vec()),
                CHECKSUMS => Ok(altered.to_vec()),
                _ => panic!("unexpected download: {name}"),
            });
            assert_eq!(result.unwrap_err().message, t!("cli.update.invalid_signature"));
        }
    }

    #[test]
    fn a_missing_signature_stops_the_update_before_fetching_checksums() {
        let error = download_verified_binary("v1.2.3", ASSET, FIXTURE_KEY, |name| {
            assert_eq!(name, CHECKSUM_SIGNATURE);
            Err(Error::not_found("fixture asset missing"))
        })
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::NotFound);
    }

    #[test]
    fn refuses_malformed_records_before_requesting_the_binary() {
        use base64::{Engine as _, prelude::BASE64_STANDARD};
        let genuine = String::from_utf8(BASE64_STANDARD.decode(SIGNATURE).unwrap()).unwrap();
        assert!(genuine.ends_with('\n'));
        for malformed in [
            genuine.replacen("untrusted comment: ", "wrong header: ", 1),
            genuine.replace("\ntrusted comment: ", "\nwrong header: "),
            format!("{genuine}extra content\n"),
            format!("{genuine}\n"),
        ] {
            let signature = BASE64_STANDARD.encode(malformed);
            let error = download_verified_binary("v1.2.3", ASSET, FIXTURE_KEY, |name| match name {
                CHECKSUM_SIGNATURE => Ok(signature.as_bytes().to_vec()),
                CHECKSUMS => Ok(SUMS.to_vec()),
                _ => panic!("unexpected download: {name}"),
            })
            .unwrap_err();
            assert_eq!(error.message, t!("cli.update.invalid_signature"));
        }
    }

    #[test]
    fn rejects_a_bad_signature_wrong_key_or_replayed_manifest_before_downloading() {
        for (tag, key, signature) in [
            ("v1.2.3", FIXTURE_KEY, &b"invalid base64"[..]),
            ("v1.2.3", UPDATER_KEY, SIGNATURE),
            ("v1.2.4", FIXTURE_KEY, SIGNATURE),
        ] {
            let error = download_verified_binary(tag, ASSET, key, |name| match name {
                CHECKSUM_SIGNATURE => Ok(signature.to_vec()),
                CHECKSUMS => Ok(SUMS.to_vec()),
                _ => panic!("unexpected download: {name}"),
            })
            .unwrap_err();
            assert_eq!(error.message, t!("cli.update.invalid_signature"));
        }
    }

    #[test]
    fn a_signed_manifest_allows_only_the_matching_binary() {
        let download = |binary: &[u8]| {
            download_verified_binary("v1.2.3", ASSET, FIXTURE_KEY, |name| match name {
                CHECKSUM_SIGNATURE => Ok(SIGNATURE.to_vec()),
                CHECKSUMS => Ok(SUMS.to_vec()),
                ASSET => Ok(binary.to_vec()),
                _ => panic!("unexpected download: {name}"),
            })
        };
        assert_eq!(download(b"fixture CLI").unwrap(), b"fixture CLI");
        assert!(download(b"changed CLI").is_err());
    }

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    #[test]
    fn only_a_bounded_release_tag_can_select_the_download_path() {
        for valid in ["1.0.0", "v0.2.0", "0.2.1-beta.1"] {
            let tag = ReleaseTag::parse(valid).unwrap();
            assert_eq!(tag.version, v(valid));
            assert_eq!(tag.url(), format!("https://github.com/{REPO}/releases/tag/{valid}"));
        }
        let limit = format!("1.2.3-{}", "a".repeat(58));
        assert!(ReleaseTag::parse(&limit).is_some());
        assert!(ReleaseTag::parse(&format!("{limit}a")).is_none());
        for invalid in [
            "v99.0.0+../../another/release",
            "1.0.0+build.7",
            "v1.0.0-beta/path",
            "v1.0.0-beta\\path",
            "1.0.0-rc?private",
            "1.0.0-rc#fragment",
            "1.0.0-beta..1",
            "1.0.0-.",
            "1.0.0-rc%2fother",
            "1.0.0-rc\r\n",
            " 1.0.0",
            "1.0.0-β",
        ] {
            assert!(ReleaseTag::parse(invalid).is_none());
        }
    }

    #[test]
    fn reads_versions_and_orders_them_as_releases() {
        assert_eq!(v("v0.2.0"), v("0.2.0"));
        assert_eq!(v("0.2.0+build.7").to_string(), "0.2.0");
        assert!(v("0.2.1") > v("0.2.0"));
        assert!(v("0.10.0") > v("0.9.9"));
        assert!(v("1.0.0") > v("0.99.99"));
        // A pre-release comes before the release it leads up to.
        assert!(v("0.2.0-beta.1") < v("0.2.0"));
        assert!(v("0.2.0-beta.1") > v("0.1.9"));
        assert_eq!(v("0.2.1-rc.1").to_string(), "0.2.1-rc.1");
        for wrong in ["", "0.2", "0.2.0.1", "x.y.z", "0.2.0-", "v"] {
            assert!(Version::parse(wrong).is_none(), "{wrong}");
        }
    }

    #[test]
    fn picks_the_binary_for_the_platform() {
        assert_eq!(asset_for("macos", "aarch64"), Some("culprit-cli-macos"));
        assert_eq!(asset_for("macos", "x86_64"), None);
        assert_eq!(asset_for("linux", "x86_64"), Some("culprit-cli-linux-x86_64"));
        assert_eq!(asset_for("windows", "x86_64"), Some("culprit-cli-windows-x64.exe"));
        assert_eq!(asset_for("linux", "aarch64"), None);
        assert_eq!(asset_for("freebsd", "x86_64"), None);
    }

    #[test]
    fn reads_a_sha256sum_listing() {
        let a = "a".repeat(64);
        let b = "B".repeat(64);
        let sums =
            format!("{a}  culprit-cli-linux-x86_64\n{b} *culprit-cli-macos\nnot-a-hash  culprit-cli-windows-x64.exe\n");
        assert_eq!(checksum_for(&sums, "culprit-cli-linux-x86_64"), Some(a));
        assert_eq!(checksum_for(&sums, "culprit-cli-macos"), Some("b".repeat(64)));
        assert_eq!(checksum_for(&sums, "culprit-cli-windows-x64.exe"), None);
        assert_eq!(checksum_for(&sums, "culprit-cli-linux-x86_64.tar.gz"), None);
    }

    #[test]
    fn hashes_with_sha256() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn replaces_a_file_whole_and_leaves_nothing_staged() {
        let dir = std::env::temp_dir().join(format!("culprit-update-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("culprit");
        std::fs::write(&target, b"old binary").unwrap();

        replace_file(&target, b"new binary").unwrap();

        assert_eq!(std::fs::read(&target).unwrap(), b"new binary");
        assert!(!dir.join("culprit.new").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o755);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_it_cant_write_leaves_the_binary_as_it_was() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("culprit-update-ro-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("culprit");
        std::fs::write(&target, b"old binary").unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();

        let result = replace_file(&target, b"new binary");

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Root can write anywhere, so the refusal is only observable as another user.
        if std::fs::read(&target).unwrap() == b"old binary" {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            assert!(!dir.join("culprit.new").exists());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn github_token_header_zeroizes_on_drop_and_refuses_blank_or_control_bytes() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<zeroize::Zeroizing<String>>();

        let header = github_authorization_header("  ghp_example123  ").expect("valid token");
        assert_eq!(header.as_str(), "Bearer ghp_example123");
        assert!(github_authorization_header("").is_none());
        assert!(github_authorization_header("   \t  ").is_none());
        assert!(github_authorization_header("ghp_bad\r\nX-Injected: 1").is_none());
    }

    #[test]
    fn token_bearing_api_agent_disables_redirects_while_download_agent_is_https_only() {
        let api = api_agent();
        assert_eq!(api.config().max_redirects(), 0);
        assert!(api.config().https_only());
        assert_eq!(api.config().redirect_auth_headers(), ureq::config::RedirectAuthHeaders::Never);

        let downloads = download_agent();
        assert_eq!(downloads.config().max_redirects(), 5);
        assert!(downloads.config().https_only());
        assert_eq!(downloads.config().redirect_auth_headers(), ureq::config::RedirectAuthHeaders::Never);
    }

    #[test]
    fn update_http_errors_never_leak_raw_transport_details_or_urls() {
        let samples = [
            ureq::Error::Io(io::Error::other("canary-raw-os-socket-detail")),
            ureq::Error::BadUri("https://user:canary-uri-secret@evil.invalid/token".into()),
            ureq::Error::RequireHttpsOnly("http://canary-downgrade.invalid/secret".into()),
        ];
        for sample in &samples {
            for err in [
                map_check_error(sample),
                map_read_error(sample),
                map_download_error(ASSET, sample, true),
                map_download_error(ASSET, sample, false),
            ] {
                let serialized = serde_json::to_string(&err).unwrap();
                assert!(!serialized.contains("canary"), "update error leaked raw transport detail: {serialized}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn replace_file_ignores_preplanted_new_symlink_and_sets_mode_via_descriptor() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("culprit");
        std::fs::write(&target, b"old binary").unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"CANARY_UPDATE_VICTIM").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();

        let preplanted = dir.path().join("culprit.new");
        symlink(&victim, &preplanted).unwrap();

        replace_file(&target, b"new binary").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new binary");
        assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            b"CANARY_UPDATE_VICTIM",
            "update_cmd::replace_file must never overwrite a pre-planted .new symlink target"
        );
        assert_eq!(
            std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o600,
            "update_cmd::replace_file must never chmod a pre-planted .new symlink target"
        );
    }
}
