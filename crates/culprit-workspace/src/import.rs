//! Bring in connections saved by other database tools: Azure Data Studio, VS Code (mssql extension), DBeaver and DataGrip.
//! Only metadata is read (engine, host, port, database, user name, sign-in kind, name). Passwords, keychains and credential
//! stores such as DBeaver's `credentials-config.json` are never opened; imported password connections ask once.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use culprit_model::connection_security::ConnectionReview;
use culprit_model::{
    AuthKind, EngineId, Environment,
    error::{Error, Result},
};
use culprit_model::{ResolvedEngine, Roster, authentication_endpoint::entra_host_allowed_for_suffixes};
use culprit_protocol::ResolvedConnection;
use culprit_protocol::connection::ConnectionSpec;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use ts_rs::TS;

use crate::{connstr, discover, store};

mod pending;
mod tls;
pub use crate::connection_preview::ImportSelection;
use crate::json::Json;
pub(crate) use pending::PendingImports;
use tls::SourceTls;
#[cfg(test)]
mod preview_tests;

/// Why an entry in an external tool's settings file was skipped instead of imported.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ImportSkipReason {
    ConflictingAuthSelector,
    ConflictingUrlEngine {
        url_engine: EngineId,
    },
    EntraHostNotAllowed,
    UnsupportedAuthSelector {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        flow: Option<String>,
    },
    UnsupportedAuthProvider {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        provider: Option<String>,
    },
    UnsupportedEngineAuth {
        auth: AuthKind,
    },
}

/// A connection entry skipped during external-tool import, with a typed notice that carries no raw untrusted file text.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SkippedImport {
    pub alias: String,
    pub origin: String,
    pub source: ImportSource,
    pub file: String,
    pub engine: EngineId,
    pub reason: ImportSkipReason,
    pub message: String,
}

impl SkippedImport {
    fn new(
        source: ImportSource,
        file: &str,
        origin: Option<&str>,
        host: &str,
        database: Option<&str>,
        engine: EngineId,
        reason: ImportSkipReason,
    ) -> Self {
        let origin = origin.map(str::to_string).unwrap_or_else(|| {
            let suffix = database.filter(|d| !d.is_empty()).map(|d| format!("/{d}")).unwrap_or_default();
            format!("{host}{suffix}")
        });
        let alias = alias_from(&origin);
        let message = match &reason {
            ImportSkipReason::ConflictingAuthSelector => {
                culprit_model::t!("engine.import.skipped.conflicting_auth_selector", name = &alias)
            }
            ImportSkipReason::ConflictingUrlEngine { url_engine } => {
                culprit_model::t!(
                    "engine.import.skipped.conflicting_url_engine",
                    name = &alias,
                    url_engine = url_engine.as_str()
                )
            }
            ImportSkipReason::EntraHostNotAllowed => {
                culprit_model::t!("engine.import.skipped.entra_host_not_allowed", name = &alias)
            }
            ImportSkipReason::UnsupportedAuthSelector { flow: Some(flow) } => {
                culprit_model::t!("engine.import.skipped.unsupported_auth_selector_named", name = &alias, flow = flow)
            }
            ImportSkipReason::UnsupportedAuthSelector { flow: None } => {
                culprit_model::t!("engine.import.skipped.unsupported_auth_selector", name = &alias)
            }
            ImportSkipReason::UnsupportedAuthProvider { provider: Some(provider) } => {
                culprit_model::t!(
                    "engine.import.skipped.unsupported_auth_provider_named",
                    name = &alias,
                    provider = provider
                )
            }
            ImportSkipReason::UnsupportedAuthProvider { provider: None } => {
                culprit_model::t!("engine.import.skipped.unsupported_auth_provider", name = &alias)
            }
            ImportSkipReason::UnsupportedEngineAuth { auth } => {
                culprit_model::t!("engine.import.skipped.unsupported_engine_auth", name = &alias, auth = auth.as_str())
            }
        };
        Self { alias, origin, source, file: file.to_string(), engine, reason, message }
    }
}

/// Candidates and typed skip notices produced from scanning external tool settings.
#[derive(Clone, Debug, PartialEq)]
pub struct ImportScan {
    pub candidates: Vec<ImportCandidate>,
    pub skipped: Vec<SkippedImport>,
}

#[derive(Clone)]
pub(crate) struct PreparedImportScan {
    pub(crate) candidates: Vec<PreparedImport>,
    pub(crate) skipped: Vec<SkippedImport>,
}

struct ParsedCandidates {
    candidates: Vec<SourceCandidate>,
    skipped: Vec<SkippedImport>,
}

/// Settings files bigger than this are not connection lists.
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// How deep to look for DataGrip/DBeaver project folders.
const MAX_DEPTH: usize = 4;
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum ImportSource {
    Ads,
    Vscode,
    Dbeaver,
    Datagrip,
}

impl ImportSource {
    pub const ALL: [ImportSource; 4] =
        [ImportSource::Ads, ImportSource::Vscode, ImportSource::Dbeaver, ImportSource::Datagrip];

    pub fn label(self) -> &'static str {
        match self {
            ImportSource::Ads => "Azure Data Studio",
            ImportSource::Vscode => "VS Code",
            ImportSource::Dbeaver => "DBeaver",
            ImportSource::Datagrip => "DataGrip",
        }
    }
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// A connection found in another tool, ready to save under `alias`.
#[derive(Serialize, TS, Clone, Debug, PartialEq)]
pub struct ImportCandidate {
    pub alias: String,
    pub source: ImportSource,
    /// The connection's name in the other tool.
    pub origin: String,
    /// The file it was read from.
    pub file: String,
    pub engine: EngineId,
    pub environment: Environment,
    pub host: String,
    pub port: Option<u16>,
    pub database: Option<String>,
    /// The login name (not a secret).
    pub user: Option<String>,
    pub auth: AuthKind,
    /// TLS settings carried over (`encrypt`, `trustServerCertificate`, `sslmode`, `ssl-mode`, …).
    pub options: BTreeMap<String, String>,
    /// Safe key names of source options that were not imported (names only, never values).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<String>>", optional)]
    pub options_not_imported: Vec<String>,
    /// Count of additional non-imported source option keys whose names were omitted as unsafe or overlong.
    #[serde(skip_serializing_if = "is_zero_u32")]
    #[ts(as = "Option<u32>", optional)]
    pub unnamed_options_not_imported: u32,
    /// Something the person should know before importing it, in plain language.
    pub note: Option<String>,
    /// The saved connection that already points at the same database, if any.
    pub saved_as: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub review: Option<ConnectionReview>,
    /// Opaque selection identifier issued for the desktop's current preview.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub candidate_id: Option<String>,
}

/// Where each tool keeps its connections on this machine. DataGrip also reads `.idea/` in the current directory (project data
/// sources).
pub fn default_files(source: ImportSource) -> Vec<PathBuf> {
    let home = dirs::home_dir();
    let config = dirs::config_dir();
    let mut out = Vec::new();
    match source {
        ImportSource::Ads => out.extend(config.map(|c| c.join("azuredatastudio/User/settings.json"))),
        ImportSource::Vscode => {
            if let Some(c) = config {
                out.push(c.join("Code/User/settings.json"));
                out.push(c.join("Code - Insiders/User/settings.json"));
            }
        }
        ImportSource::Dbeaver => {
            let workspace = if cfg!(target_os = "macos") {
                home.map(|h| h.join("Library/DBeaverData/workspace6"))
            } else {
                dirs::data_dir().map(|d| d.join("DBeaverData/workspace6"))
            };
            if let Some(workspace) = workspace {
                out.extend(find_files(&workspace, 2, |name| {
                    name.starts_with("data-sources") && name.ends_with(".json")
                }));
            }
        }
        ImportSource::Datagrip => {
            if let Some(jetbrains) = config.map(|c| c.join("JetBrains")) {
                for product in read_dir(&jetbrains).filter(|p| file_name(p).starts_with("DataGrip")) {
                    out.extend(find_files(&product, MAX_DEPTH, |name| name == "dataSources.xml"));
                }
            }
            if let Some(projects) = home.map(|h| h.join("DataGripProjects")) {
                out.extend(find_files(&projects, 3, |name| name == "dataSources.xml"));
            }
            if let Ok(cwd) = std::env::current_dir() {
                out.push(cwd.join(".idea/dataSources.xml"));
            }
        }
    }
    out.retain(|p| p.is_file());
    out.sort();
    out.dedup();
    out
}

pub(crate) fn scan_prepared_in(source: Option<ImportSource>, roster: &Roster) -> PreparedImportScan {
    let sources: Vec<ImportSource> = source.map(|s| vec![s]).unwrap_or(ImportSource::ALL.to_vec());
    let files: Vec<(ImportSource, PathBuf)> =
        sources.into_iter().flat_map(|s| default_files(s).into_iter().map(move |f| (s, f))).collect();
    let mut out: Vec<SourceCandidate> = Vec::new();
    let mut skipped: Vec<SkippedImport> = Vec::new();
    for (s, f) in &files {
        if let Ok(parsed) = read_candidates(*s, f, roster) {
            out.extend(parsed.candidates);
            skipped.extend(parsed.skipped);
        }
    }
    dedupe(&mut out);
    PreparedImportScan { candidates: out.into_iter().filter_map(|row| row.finish().ok()).collect(), skipped }
}

/// Read one tool's file. `source` picks the format; `None` guesses it from the file name and contents.
pub fn read_file(source: ImportSource, path: &Path, roster: &Roster) -> Result<Vec<ImportCandidate>> {
    Ok(read_file_with_skipped(source, path, roster)?.candidates)
}

/// Read one tool's file, returning both importable candidates and typed notices for any skipped entries.
pub fn read_file_with_skipped(source: ImportSource, path: &Path, roster: &Roster) -> Result<ImportScan> {
    let scan = read_prepared_file_in(source, path, roster)?;
    Ok(ImportScan {
        candidates: scan.candidates.into_iter().map(PreparedImport::into_candidate).collect(),
        skipped: scan.skipped,
    })
}

pub(crate) fn read_prepared_file_in(source: ImportSource, path: &Path, roster: &Roster) -> Result<PreparedImportScan> {
    let parsed = read_candidates(source, path, roster)?;
    let candidates = parsed.candidates.into_iter().map(SourceCandidate::finish).collect::<Result<Vec<_>>>()?;
    Ok(PreparedImportScan { candidates, skipped: parsed.skipped })
}

fn read_candidates(source: ImportSource, path: &Path, roster: &Roster) -> Result<ParsedCandidates> {
    let text = read_limited(path)?;
    let file = path.display().to_string();
    let mut parsed = match source {
        ImportSource::Ads | ImportSource::Vscode => parse_vscode_settings(source, &text, &file, roster)?,
        ImportSource::Dbeaver => parse_dbeaver(&text, &file, roster)?,
        ImportSource::Datagrip => {
            let local = path.with_file_name("dataSources.local.xml");
            let users = read_limited(&local).ok().map(|t| datagrip_users(&t)).unwrap_or_default();
            parse_datagrip(&text, &file, &users, roster)?
        }
    };
    dedupe(&mut parsed.candidates);
    Ok(parsed)
}

/// Guess which tool wrote `path` (for `--file`) from its name and contents.
pub fn guess_source(path: &Path) -> Result<ImportSource> {
    let name = file_name(path).to_ascii_lowercase();
    if name.ends_with(".xml") {
        return Ok(ImportSource::Datagrip);
    }
    if name.starts_with("data-sources") {
        return Ok(ImportSource::Dbeaver);
    }
    if name.ends_with(".json") {
        let text = read_limited(path)?;
        if text.contains("\"datasource.connections\"") {
            return Ok(ImportSource::Ads);
        }
        if text.contains("\"mssql.connections\"") {
            return Ok(ImportSource::Vscode);
        }
        if text.contains("\"connections\"") && text.contains("\"configuration\"") {
            return Ok(ImportSource::Dbeaver);
        }
    }
    Err(Error::invalid(culprit_model::t!("engine.import.unknown_tool", file = path.display().to_string()))
        .with_hint(culprit_model::t!("engine.import.unknown_tool_hint")))
}

fn read_limited(path: &Path) -> Result<String> {
    use std::io::ErrorKind;
    crate::private_fs::read_regular_string_bounded(path, MAX_FILE_BYTES).map_err(|error| match error.kind() {
        ErrorKind::FileTooLarge => {
            Error::invalid(culprit_model::t!("engine.import.too_large", file = path.display().to_string()))
        }
        ErrorKind::NotFound => Error::file(culprit_model::error::ErrorCode::NotFound, path, &error),
        _ => Error::file(culprit_model::error::ErrorCode::InvalidInput, path, &error),
    })
}

fn file_name(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

fn read_dir(dir: &Path) -> impl Iterator<Item = PathBuf> {
    std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path())
}

/// Files under `root` (not following symlinks) whose name passes `keep`.
fn find_files(root: &Path, depth: usize, keep: fn(&str) -> bool) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0)];
    while let Some((dir, level)) = stack.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let Ok(kind) = entry.file_type() else { continue };
            let path = entry.path();
            if kind.is_dir() && level < depth {
                stack.push((path, level + 1));
            } else if kind.is_file() && keep(&file_name(&path)) {
                out.push(path);
            }
        }
    }
    out
}

// ───────── Azure Data Studio and VS Code (mssql extension) ─────────

enum ExternalAuth {
    Kind(AuthKind),
    Unsupported(Option<&'static str>),
}

fn known_unsupported_external_auth(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "integrated" | "windows" | "windows_integrated" | "sqlserver_integrated" | "sspi" => Some("Integrated"),
        "kerberos" | "sqlserver_kerberos" | "pg_kerberos" | "mysql_kerberos" => Some("Kerberos"),
        "gssapi" => Some("GSSAPI"),
        "activedirectoryintegrated" | "active directory integrated" | "azure-ad-integrated" => {
            Some("ActiveDirectoryIntegrated")
        }
        "activedirectorypassword" | "active directory password" | "azure-ad-password" => {
            Some("ActiveDirectoryPassword")
        }
        "activedirectoryserviceprincipal" | "active directory service principal" | "azure-ad-service-principal" => {
            Some("ActiveDirectoryServicePrincipal")
        }
        "x509" | "cert" | "client-cert" => Some("x509"),
        "okta" => Some("Okta"),
        "ntlm" => Some("NTLM"),
        "ldap" => Some("LDAP"),
        _ => None,
    }
}

fn parse_ads_auth(raw: &str) -> ExternalAuth {
    match raw.trim().to_ascii_lowercase().as_str() {
        "sqllogin" | "password" | "sqlpassword" | "basic" => ExternalAuth::Kind(AuthKind::PASSWORD),
        "integrated" => ExternalAuth::Unsupported(Some("Integrated")),
        "azuremfa"
        | "activedirectoryinteractive"
        | "active directory interactive"
        | "activedirectorydefault"
        | "active directory default"
        | "activedirectorymanagedidentity"
        | "active directory managed identity"
        | "activedirectorymsi"
        | "active directory msi"
        | "activedirectoryworkloadidentity"
        | "active directory workload identity"
        | "activedirectoryazcli"
        | "active directory azcli"
        | "activedirectorydevicecodeflow"
        | "active directory device code flow"
        | "entra"
        | "entraid"
        | "entra id" => ExternalAuth::Kind(AuthKind::ENTRA),
        "aws-iam" | "aws_iam" | "awsiam" | "rds-iam" | "rds_iam" | "aws_rds_iam" => {
            ExternalAuth::Kind(AuthKind::AWS_IAM)
        }
        _ => ExternalAuth::Unsupported(known_unsupported_external_auth(raw)),
    }
}

fn parse_dbeaver_auth(raw: &str) -> ExternalAuth {
    match raw.trim().to_ascii_lowercase().as_str() {
        "native" | "sqlserver_sql" | "password" | "mysql_native_password" | "postgresql_native" => {
            ExternalAuth::Kind(AuthKind::PASSWORD)
        }
        "entra"
        | "sqlserver_ad_mfa"
        | "sqlserver_msi"
        | "azure_mfa"
        | "azure_ad"
        | "activedirectoryinteractive"
        | "activedirectorydefault"
        | "activedirectorymanagedidentity" => ExternalAuth::Kind(AuthKind::ENTRA),
        "aws-iam" | "aws_iam" | "awsiam" | "rds-iam" | "rds_iam" | "aws_rds_iam" | "postgresql_aws_iam"
        | "mysql_aws_iam" => ExternalAuth::Kind(AuthKind::AWS_IAM),
        _ => ExternalAuth::Unsupported(known_unsupported_external_auth(raw)),
    }
}

fn parse_datagrip_auth(raw: &str) -> ExternalAuth {
    match raw.trim().to_ascii_lowercase().as_str() {
        "user-pass" | "password" | "basic" => ExternalAuth::Kind(AuthKind::PASSWORD),
        "entra" | "azure-ad-interactive" | "azure-ad-default" | "azure-ad-msi" | "azure-mfa" => {
            ExternalAuth::Kind(AuthKind::ENTRA)
        }
        "aws-iam" | "aws_iam" | "awsiam" | "rds-iam" | "rds_iam" | "aws_rds_iam" => {
            ExternalAuth::Kind(AuthKind::AWS_IAM)
        }
        _ => ExternalAuth::Unsupported(known_unsupported_external_auth(raw)),
    }
}

fn resolve_import_auth(
    admitted: ResolvedEngine,
    host: &str,
    external: Option<ExternalAuth>,
    url_selector: connstr::ImportAuthSelector,
) -> std::result::Result<AuthKind, ImportSkipReason> {
    let url_auth = match url_selector {
        connstr::ImportAuthSelector::Unseen => None,
        connstr::ImportAuthSelector::Selected(kind) => Some(kind),
        connstr::ImportAuthSelector::Conflicting => return Err(ImportSkipReason::ConflictingAuthSelector),
        connstr::ImportAuthSelector::Unsupported { known_flow } => {
            return Err(ImportSkipReason::UnsupportedAuthSelector { flow: known_flow.map(str::to_owned) });
        }
    };
    let auth = match external {
        Some(ExternalAuth::Unsupported(provider)) => {
            return Err(ImportSkipReason::UnsupportedAuthProvider { provider: provider.map(str::to_owned) });
        }
        Some(ExternalAuth::Kind(ext_kind)) => {
            if let Some(sel_kind) = url_auth
                && sel_kind != ext_kind
            {
                return Err(ImportSkipReason::ConflictingAuthSelector);
            }
            ext_kind
        }
        None => url_auth.unwrap_or(AuthKind::PASSWORD),
    };
    if admitted.spec().require_auth_kind(auth.as_str(), "").is_err() {
        return Err(ImportSkipReason::UnsupportedEngineAuth { auth });
    }
    if auth == AuthKind::ENTRA && !import_entra_host_allowed(admitted, host.trim()) {
        return Err(ImportSkipReason::EntraHostNotAllowed);
    }
    Ok(auth)
}

fn parse_vscode_settings(source: ImportSource, text: &str, file: &str, roster: &Roster) -> Result<ParsedCandidates> {
    let settings: Json = serde_json::from_str(&strip_jsonc(text)).map_err(|e| invalid_json(file, &e))?;
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    // Azure Data Studio: provider + options. VS Code mssql: flat profiles.
    for entry in settings.members("datasource.connections").flat_map(Json::items) {
        let provider = str_at(entry, "providerName");
        let options: Vec<&Json> = entry.members("options").collect();
        let (selected, extra): (&Json, &[&Json]) = match options.split_last() {
            Some((last, rest)) => (*last, rest),
            None => (entry, &[]),
        };
        let tls = json_profile_tls(selected, extra.iter().copied());
        if let Some(c) = ads_profile(source, file, provider, selected, extra, tls, roster, &mut skipped) {
            out.push(c);
        }
    }
    for profile in settings.members("mssql.connections").flat_map(Json::items) {
        if let Some(c) = ads_profile(
            source,
            file,
            None,
            profile,
            &[],
            json_profile_tls(profile, std::iter::empty()),
            roster,
            &mut skipped,
        ) {
            out.push(c);
        }
    }
    Ok(ParsedCandidates { candidates: out, skipped })
}

fn absorb_json_option(classifier: &mut connstr::ImportOptionClassifier, key: &str, value: &Json) {
    match value.scalar() {
        Some(Value::String(text)) => classifier.absorb(key, text),
        Some(Value::Bool(flag)) => classifier.absorb(key, if *flag { "true" } else { "false" }),
        Some(Value::Number(num)) => classifier.absorb(key, &num.to_string()),
        _ => classifier.absorb_non_scalar(key),
    }
}

fn is_ads_structural_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "server"
            | "host"
            | "port"
            | "database"
            | "dbname"
            | "user"
            | "username"
            | "password"
            | "pwd"
            | "connectionstring"
            | "connectionname"
            | "profilename"
            | "databasedisplayname"
            | "authenticationtype"
            | "authentication"
            | "savepassword"
            | "emptypasswordinput"
            | "groupid"
            | "id"
    )
}

fn json_profile_tls<'a>(selected: &'a Json, other: impl Iterator<Item = &'a Json>) -> SourceTls {
    let mut tls = SourceTls::default();
    for options in other.chain(std::iter::once(selected)) {
        tls.json(options);
        for url in options.members("connectionString").filter_map(Json::as_str) {
            tls.combine(SourceTls::from_url(Some(url)));
        }
    }
    tls
}

#[allow(clippy::too_many_arguments)]
fn ads_profile(
    source: ImportSource,
    file: &str,
    provider: Option<&str>,
    o: &Json,
    extra: &[&Json],
    tls: SourceTls,
    roster: &Roster,
    skipped: &mut Vec<SkippedImport>,
) -> Option<SourceCandidate> {
    let profile = match provider {
        Some(name) => connstr::candidate_profiles(Some(roster))
            .find(|p| p.connection_display().ads_providers.iter().any(|known| known.eq_ignore_ascii_case(name)))?,
        None => connstr::candidate_profiles(Some(roster)).find(|p| p.connection_display().ads_default_provider)?,
    };
    let engine = profile.id.clone();
    let origin = first_str(o, &["connectionName", "profileName", "databaseDisplayName"]);
    let (mut spec, mut classifier, admitted) = match str_at(o, "connectionString") {
        Some(cs) => match connstr::parse_for_import_as(cs, Some(engine.clone()), roster).ok()? {
            connstr::ImportUrlParse::Parsed(parsed) => {
                let final_engine = parsed.spec.engine.clone()?;
                let admitted = roster.resolve(&final_engine).ok()?;
                (parsed.spec, parsed.classifier, admitted)
            }
            connstr::ImportUrlParse::ConflictingEngine { host, url_engine } => {
                if roster.resolve(&engine).is_ok() {
                    skipped.push(SkippedImport::new(
                        source,
                        file,
                        origin,
                        &host,
                        None,
                        engine,
                        ImportSkipReason::ConflictingUrlEngine { url_engine },
                    ));
                }
                return None;
            }
        },
        None => {
            let server = first_str(o, &["server", "host"])?;
            let admitted = roster.resolve(&engine).ok()?;
            let (host, parsed_port) = match admitted.spec().connection_display().parse_server_endpoint {
                Some(parse_endpoint) => parse_endpoint(server)?,
                None => {
                    let host = server.trim();
                    (!host.is_empty()).then(|| (host.to_string(), None))?
                }
            };
            let mut spec =
                ConnectionSpec { engine: Some(engine.clone()), host, port: parsed_port, ..Default::default() };
            if let Some(port) = o.get("port").and_then(port_of) {
                spec.port = Some(port);
            }
            spec.database = first_str(o, &["database", "dbname"]).map(str::to_string);
            spec.user = first_str(o, &["user", "userName", "username"]).map(str::to_string);
            (spec, connstr::ImportOptionClassifier::new(Some(admitted.spec())), admitted)
        }
    };
    let engine = admitted.id();
    spec.engine = Some(engine.clone());
    spec.password = None;
    for options in extra.iter().copied().chain(std::iter::once(o)) {
        for (key, value) in options.fields() {
            if !is_ads_structural_key(key) {
                absorb_json_option(&mut classifier, key, value);
            }
        }
    }
    let (auth_selector, options_not_imported, unnamed_options_not_imported) = classifier.apply_to(&mut spec);
    let external = first_str(o, &["authenticationType", "authentication"]).map(parse_ads_auth);
    let auth = match resolve_import_auth(admitted, &spec.host, external, auth_selector) {
        Ok(resolved) => resolved,
        Err(reason) => {
            skipped.push(SkippedImport::new(
                source,
                file,
                origin,
                &spec.host,
                spec.database.as_deref(),
                engine,
                reason,
            ));
            return None;
        }
    };
    spec.auth = auth;
    candidate(
        ImportLocation { source, file, origin },
        spec,
        None,
        tls,
        (options_not_imported, unnamed_options_not_imported),
        roster,
    )
}

/// VS Code settings allow comments and trailing commas; JSON does not.
fn strip_jsonc(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut in_string = false;
    while i < chars.len() {
        let c = chars[i];
        if in_string {
            out.push(c);
            if c == '\\' && i + 1 < chars.len() {
                out.push(chars[i + 1]);
                i += 2;
                continue;
            }
            in_string = c != '"';
            i += 1;
            continue;
        }
        match (c, chars.get(i + 1)) {
            ('"', _) => {
                in_string = true;
                out.push(c);
                i += 1;
            }
            ('/', Some('/')) => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            ('/', Some('*')) => {
                i += 2;
                while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                    i += 1;
                }
                i += 2;
            }
            (',', _) => {
                let next = chars[i + 1..].iter().find(|c| !c.is_whitespace());
                if !matches!(next, Some('}') | Some(']')) {
                    out.push(c);
                }
                i += 1;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

// ───────── DBeaver ─────────

fn select_driver_engine(
    driver: &str,
    roster: &Roster,
    matches: impl Fn(&culprit_model::Profile, &str) -> bool,
) -> Option<EngineId> {
    let matched: Vec<_> =
        connstr::candidate_profiles(Some(roster)).filter(|profile| matches(profile, driver)).collect();
    let chosen = matched
        .iter()
        .copied()
        .find(|candidate| matched.iter().any(|other| candidate.accepts_wire_engine(other.id)))
        .or_else(|| matched.first().copied())?;
    Some(chosen.id.clone())
}

fn jtds_url(url: &str, roster: &Roster) -> bool {
    connstr::candidate_profiles(Some(roster)).any(|p| {
        p.connection_display()
            .jtds_jdbc_schemes
            .iter()
            .any(|scheme| url.get(..scheme.len()).is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme)))
    })
}

fn parse_dbeaver(text: &str, file: &str, roster: &Roster) -> Result<ParsedCandidates> {
    let doc: Json = serde_json::from_str(text).map_err(|e| invalid_json(file, &e))?;
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    let mut profiles: Vec<_> = doc.members("connections").flat_map(Json::fields).collect();
    profiles.sort_by_key(|(id, _)| id);
    for (_, c) in profiles {
        let provider_id = str_at(c, "provider");
        let driver_id = str_at(c, "driver");
        let provider = format!("{} {}", provider_id.unwrap_or(""), driver_id.unwrap_or("")).to_ascii_lowercase();
        let Some(engine) = select_driver_engine(&provider, roster, |profile, text| {
            (profile.connection_display().dbeaver_matches_driver)(text)
        }) else {
            continue;
        };
        let Some(cfg) = c.get("configuration") else { continue };
        let manual = str_at(cfg, "configurationType").is_none_or(|t| !t.eq_ignore_ascii_case("url"));
        let url = str_at(cfg, "url").filter(|_| !manual);
        let (mut spec, mut classifier, admitted) = match url {
            Some(url) if jtds_url(url, roster) => match datagrip_url(url, Some(engine.clone()), roster) {
                Some(connstr::ImportUrlParse::Parsed(parsed)) => {
                    let Some(final_engine) = parsed.spec.engine.clone() else { continue };
                    let Ok(admitted) = roster.resolve(&final_engine) else { continue };
                    (parsed.spec, parsed.classifier, admitted)
                }
                Some(connstr::ImportUrlParse::ConflictingEngine { host, url_engine }) => {
                    if roster.resolve(&engine).is_ok() {
                        skipped.push(SkippedImport::new(
                            ImportSource::Dbeaver,
                            file,
                            str_at(c, "name"),
                            &host,
                            None,
                            engine,
                            ImportSkipReason::ConflictingUrlEngine { url_engine },
                        ));
                    }
                    continue;
                }
                None => continue,
            },
            Some(url) => match connstr::parse_for_import_as(url, Some(engine.clone()), roster) {
                Ok(connstr::ImportUrlParse::Parsed(parsed)) => {
                    let Some(final_engine) = parsed.spec.engine.clone() else { continue };
                    let Ok(admitted) = roster.resolve(&final_engine) else { continue };
                    (parsed.spec, parsed.classifier, admitted)
                }
                Ok(connstr::ImportUrlParse::ConflictingEngine { host, url_engine }) => {
                    if roster.resolve(&engine).is_ok() {
                        skipped.push(SkippedImport::new(
                            ImportSource::Dbeaver,
                            file,
                            str_at(c, "name"),
                            &host,
                            None,
                            engine,
                            ImportSkipReason::ConflictingUrlEngine { url_engine },
                        ));
                    }
                    continue;
                }
                Err(_) => continue,
            },
            _ => {
                let Some(host) = str_at(cfg, "host") else { continue };
                let Ok(admitted) = roster.resolve(&engine) else { continue };
                (
                    ConnectionSpec {
                        engine: Some(engine.clone()),
                        host: host.trim().to_string(),
                        port: cfg.get("port").and_then(port_of),
                        database: str_at(cfg, "database").map(str::to_string),
                        ..Default::default()
                    },
                    connstr::ImportOptionClassifier::new(Some(admitted.spec())),
                    admitted,
                )
            }
        };
        let engine = admitted.id();
        spec.engine = Some(engine.clone());
        spec.password = None;
        if let Some(user) = str_at(cfg, "user") {
            spec.user = Some(user.to_string());
        }
        let tls = dbeaver_tls(c, !manual);
        for properties in cfg.members("properties") {
            for (key, value) in properties.fields() {
                absorb_json_option(&mut classifier, key, value);
            }
        }
        for (_, handler) in cfg.members("handlers").flat_map(Json::fields) {
            if handler.get("enabled").and_then(Json::as_bool) == Some(true) {
                for properties in handler.members("properties") {
                    for (key, value) in properties.fields() {
                        absorb_json_option(&mut classifier, key, value);
                    }
                }
            }
        }
        let (auth_selector, options_not_imported, unnamed_options_not_imported) = classifier.apply_to(&mut spec);
        let external = str_at(cfg, "auth-model").map(parse_dbeaver_auth);
        let auth = match resolve_import_auth(admitted, &spec.host, external, auth_selector) {
            Ok(resolved) => resolved,
            Err(reason) => {
                skipped.push(SkippedImport::new(
                    ImportSource::Dbeaver,
                    file,
                    str_at(c, "name"),
                    &spec.host,
                    spec.database.as_deref(),
                    engine,
                    reason,
                ));
                continue;
            }
        };
        spec.auth = auth;
        let environment = match str_at(cfg, "type").map(str::to_ascii_lowercase).as_deref() {
            Some("prod") => Some(Environment::Production),
            Some("test") => Some(Environment::Staging),
            Some("dev") => Some(Environment::Development),
            _ => None,
        };
        if let Some(found) = candidate(
            ImportLocation { source: ImportSource::Dbeaver, file, origin: str_at(c, "name") },
            spec,
            environment,
            tls,
            (options_not_imported, unnamed_options_not_imported),
            roster,
        ) {
            out.push(found);
        }
    }
    Ok(ParsedCandidates { candidates: out, skipped })
}

fn dbeaver_tls(profile: &Json, selected_url_active: bool) -> SourceTls {
    let mut tls = SourceTls::default();
    for cfg in profile.members("configuration") {
        tls.json(cfg);
        let url_active =
            str_at(cfg, "configurationType").map_or(selected_url_active, |kind| kind.eq_ignore_ascii_case("url"));
        if url_active {
            for url in cfg.members("url").filter_map(Json::as_str) {
                tls.combine(SourceTls::from_url(Some(url)));
            }
        }
        for properties in cfg.members("properties") {
            tls.json(properties);
        }
        for (_, handler) in cfg.members("handlers").flat_map(Json::fields) {
            if handler.get("enabled").and_then(Json::as_bool) == Some(true) {
                for properties in handler.members("properties") {
                    tls.json(properties);
                }
            }
        }
    }
    tls
}

// ───────── DataGrip ─────────

/// Bounded non-recursive XML pre-check and 32 MiB stack-guarded `roxmltree` reader (`W2`), rejecting DTDs,
/// documents exceeding [`culprit_model::plan::MAX_PLAN_BYTES`], nesting deeper than 1,024 levels, or >500k attributes.
fn read_bounded_xml<T: Send>(
    text: &str,
    walk: impl FnOnce(std::result::Result<roxmltree::Document<'_>, culprit_model::i18n::Message>) -> T + Send,
) -> T {
    const MAX_DEPTH: usize = 1024;
    const MAX_ATTRS_PER_ELEMENT: usize = 256;
    const MAX_TOTAL_ATTRS: usize = 500_000;
    const XML_STACK_BYTES: usize = 32 * 1024 * 1024;

    fn check_limits(text: &str) -> std::result::Result<(), culprit_model::i18n::Message> {
        if text.len() > culprit_model::plan::MAX_PLAN_BYTES {
            return Err(culprit_model::message!("plans.parse.xml_limit"));
        }
        let b = text.as_bytes();
        let mut depth = 0usize;
        let mut total_attrs = 0usize;
        let mut i = 0;
        let skip_to = |from: usize, end: &[u8]| -> usize {
            b[from..].windows(end.len()).position(|w| w == end).map_or(b.len(), |p| from + p + end.len())
        };
        while i < b.len() {
            if b[i] != b'<' {
                i += 1;
                continue;
            }
            let rest = &b[i..];
            if rest.starts_with(b"<!--") {
                i = skip_to(i + 4, b"-->");
            } else if rest.starts_with(b"<![CDATA[") {
                i = skip_to(i + 9, b"]]>");
            } else if rest.starts_with(b"<?") {
                i = skip_to(i + 2, b"?>");
            } else if rest.starts_with(b"</") {
                depth = depth.saturating_sub(1);
                i = skip_to(i + 2, b">");
            } else if rest.starts_with(b"<!") {
                return Err(culprit_model::message!("plans.parse.xml_dtd"));
            } else {
                let mut j = i + 1;
                let mut quote = None;
                let mut tag_attrs = 0usize;
                while j < b.len() {
                    match (quote, b[j]) {
                        (Some(q), c) if c == q => quote = None,
                        (None, b'"' | b'\'') => quote = Some(b[j]),
                        (None, b'=') => {
                            tag_attrs += 1;
                            total_attrs += 1;
                            if tag_attrs > MAX_ATTRS_PER_ELEMENT || total_attrs > MAX_TOTAL_ATTRS {
                                return Err(culprit_model::message!("plans.parse.xml_limit"));
                            }
                        }
                        (None, b'>') => break,
                        _ => {}
                    }
                    j += 1;
                }
                if b.get(j.wrapping_sub(1)) != Some(&b'/') {
                    depth += 1;
                    if depth > MAX_DEPTH {
                        return Err(culprit_model::message!("plans.parse.xml_depth"));
                    }
                }
                i = j + 1;
            }
        }
        Ok(())
    }

    fn xml_error_message(text: &str, error: roxmltree::Error) -> culprit_model::i18n::Message {
        use roxmltree::Error::*;
        let (category, position) = match error {
            UnexpectedCloseTag(_, _, position) => (culprit_model::message!("plans.parse.xml_tags"), Some(position)),
            InvalidXmlPrefixUri(position)
            | UnexpectedXmlUri(position)
            | UnexpectedXmlnsUri(position)
            | InvalidElementNamePrefix(position)
            | DuplicatedNamespace(_, position)
            | UnknownNamespace(_, position) => (culprit_model::message!("plans.parse.xml_namespace"), Some(position)),
            DuplicatedAttribute(_, position) => (culprit_model::message!("plans.parse.xml_attribute"), Some(position)),
            DtdDetected => (culprit_model::message!("plans.parse.xml_dtd"), None),
            NodesLimitReached | AttributesLimitReached | NamespacesLimitReached => {
                (culprit_model::message!("plans.parse.xml_limit"), None)
            }
            UnclosedRootNode | UnexpectedEndOfStream => (culprit_model::message!("plans.parse.end_of_input"), None),
            NoRootNode => (culprit_model::message!("plans.parse.syntax"), None),
            UnexpectedEntityCloseTag(position)
            | UnknownEntityReference(_, position)
            | MalformedEntityReference(position)
            | InvalidAttributeValue(position)
            | UnexpectedDeclaration(position)
            | InvalidName(position)
            | NonXmlChar(_, position)
            | InvalidChar(_, _, position)
            | InvalidChar2(_, _, position)
            | InvalidString(_, position)
            | InvalidExternalID(position)
            | EntityResolver(position, _)
            | InvalidComment(position)
            | InvalidCharacterData(position)
            | UnknownToken(position) => (culprit_model::message!("plans.parse.syntax"), Some(position)),
            EntityReferenceLoop(position) => (culprit_model::message!("plans.parse.xml_limit"), Some(position)),
        };
        let bare_cr = text.match_indices('\r').any(|(index, _)| text.as_bytes().get(index + 1) != Some(&b'\n'));
        match position.filter(|_| !bare_cr) {
            Some(pos) => culprit_model::message!(
                "plans.parse.position",
                category = category,
                line = pos.row as usize,
                column = pos.col as usize
            ),
            None => category,
        }
    }

    let parse_and_walk = || {
        let doc = check_limits(text).and_then(|()| {
            let options = roxmltree::ParsingOptions { allow_dtd: false, ..roxmltree::ParsingOptions::default() };
            roxmltree::Document::parse_with_options(text, options).map_err(|e| xml_error_message(text, e))
        });
        walk(doc)
    };
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("culprit-import-xml".into())
            .stack_size(XML_STACK_BYTES)
            .spawn_scoped(scope, parse_and_walk)
            .unwrap_or_else(|e| panic!("could not start a thread to read XML: {e}"))
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

fn parse_datagrip(
    text: &str,
    file: &str,
    users: &BTreeMap<String, String>,
    roster: &Roster,
) -> Result<ParsedCandidates> {
    read_bounded_xml(text, |doc| {
        let doc = doc.map_err(|why| {
            Error::invalid(culprit_model::message!("engine.import.invalid_xml", file = file, why = why))
        })?;
        datagrip_sources(&doc, file, users, roster)
    })
}

fn datagrip_sources(
    doc: &roxmltree::Document,
    file: &str,
    users: &BTreeMap<String, String>,
    roster: &Roster,
) -> Result<ParsedCandidates> {
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    for ds in doc.descendants().filter(|n| n.has_tag_name("data-source")) {
        let child = |tag: &str| ds.children().find(|n| n.has_tag_name(tag)).and_then(|n| n.text()).map(str::trim);
        let Some(url) = child("jdbc-url") else { continue };
        let driver = child("driver-ref").unwrap_or("").to_ascii_lowercase();
        let picked = if driver.is_empty() {
            None
        } else {
            let Some(matched) = select_driver_engine(&driver, roster, |profile, text| {
                (profile.connection_display().datagrip_matches_driver)(text)
            }) else {
                continue;
            };
            Some(matched)
        };
        let parsed = match datagrip_url(url, picked.clone(), roster) {
            Some(connstr::ImportUrlParse::Parsed(parsed)) => parsed,
            Some(connstr::ImportUrlParse::ConflictingEngine { host, url_engine }) => {
                if let Some(picked_engine) = picked
                    && roster.resolve(&picked_engine).is_ok()
                {
                    skipped.push(SkippedImport::new(
                        ImportSource::Datagrip,
                        file,
                        ds.attribute("name"),
                        &host,
                        None,
                        picked_engine,
                        ImportSkipReason::ConflictingUrlEngine { url_engine },
                    ));
                }
                continue;
            }
            None => continue,
        };
        let mut spec = parsed.spec;
        let mut classifier = parsed.classifier;
        let driver_matched = (!driver.is_empty())
            .then(|| {
                select_driver_engine(&driver, roster, |profile, text| {
                    (profile.connection_display().datagrip_matches_driver)(text)
                })
            })
            .flatten();
        let engine = match (&spec.engine, &driver_matched) {
            (Some(url_engine), Some(driver_engine))
                if connstr::candidate_profile(Some(roster), driver_engine)
                    .is_some_and(|p| p.accepts_wire_engine(url_engine)) =>
            {
                driver_engine.clone()
            }
            (Some(url_engine), _) => url_engine.clone(),
            (None, Some(driver_engine)) => driver_engine.clone(),
            (None, None) => continue,
        };
        spec.password = None;
        let uuid = ds.attribute("uuid").unwrap_or("");
        if let Some(user) = users.get(uuid).or_else(|| ds.attribute("name").and_then(|n| users.get(n))) {
            spec.user = Some(user.clone());
        }
        let Ok(admitted) = roster.resolve(&engine) else { continue };
        let mut tls = SourceTls::from_url(Some(url));
        for property in ds
            .children()
            .filter(|node| node.has_tag_name("driver-properties"))
            .flat_map(|node| node.children().filter(|node| node.has_tag_name("property")))
        {
            if let Some(key) = property.attribute("name") {
                let value = property.attribute("value").or_else(|| property.text());
                tls.record(key, value);
                match value {
                    Some(v) => classifier.absorb(key, v),
                    None => classifier.absorb_non_scalar(key),
                }
            }
        }
        let (auth_selector, options_not_imported, unnamed_options_not_imported) = classifier.apply_to(&mut spec);
        let external = child("auth-provider").filter(|s| !s.is_empty()).map(parse_datagrip_auth);
        let auth = match resolve_import_auth(admitted, &spec.host, external, auth_selector) {
            Ok(resolved) => resolved,
            Err(reason) => {
                skipped.push(SkippedImport::new(
                    ImportSource::Datagrip,
                    file,
                    ds.attribute("name"),
                    &spec.host,
                    spec.database.as_deref(),
                    engine,
                    reason,
                ));
                continue;
            }
        };
        spec.auth = auth;
        spec.engine = Some(engine);
        if let Some(found) = candidate(
            ImportLocation { source: ImportSource::Datagrip, file, origin: ds.attribute("name") },
            spec,
            None,
            tls,
            (options_not_imported, unnamed_options_not_imported),
            roster,
        ) {
            out.push(found);
        }
    }
    Ok(ParsedCandidates { candidates: out, skipped })
}

/// User names from `dataSources.local.xml`, by data source uuid (and name).
fn datagrip_users(text: &str) -> BTreeMap<String, String> {
    read_bounded_xml(text, |doc| doc.map(|doc| datagrip_user_names(&doc)).unwrap_or_default())
}

fn datagrip_user_names(doc: &roxmltree::Document) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for ds in doc.descendants().filter(|n| n.has_tag_name("data-source")) {
        let user = ds.children().find(|n| n.has_tag_name("user-name")).and_then(|n| n.text()).map(str::trim);
        if let Some(user) = user.filter(|u| !u.is_empty()) {
            for key in [ds.attribute("uuid"), ds.attribute("name")].into_iter().flatten() {
                out.insert(key.to_string(), user.to_string());
            }
        }
    }
    out
}

/// JDBC URLs, including jTDS (`jdbc:jtds:sqlserver://host:port/db;k=v`) which `connstr` parses for import.
fn datagrip_url(url: &str, picked: Option<EngineId>, roster: &Roster) -> Option<connstr::ImportUrlParse> {
    let parsed = if jtds_url(url, roster) {
        connstr::parse_jtds_for_import_as(url, picked, roster).ok()?
    } else {
        connstr::parse_for_import_as(url, picked, roster).ok()?
    };
    match parsed {
        connstr::ImportUrlParse::Parsed(p) if p.spec.engine.is_some() && !p.spec.host.is_empty() => {
            Some(connstr::ImportUrlParse::Parsed(p))
        }
        connstr::ImportUrlParse::ConflictingEngine { host, url_engine } if !host.is_empty() => {
            Some(connstr::ImportUrlParse::ConflictingEngine { host, url_engine })
        }
        _ => None,
    }
}

// ───────── shared ─────────

fn str_at<'a>(v: &'a Json, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Json::as_str).map(str::trim).filter(|s| !s.is_empty())
}

fn first_str<'a>(v: &'a Json, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| str_at(v, k))
}

fn port_of(v: &Json) -> Option<u16> {
    match v.scalar()? {
        Value::Number(n) => n.as_u64().and_then(|p| u16::try_from(p).ok()),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn is_local(host: &str) -> bool {
    matches!(host.to_ascii_lowercase().as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]" | "." | "(local)")
}

struct SourceCandidate {
    row: ImportCandidate,
    tls: SourceTls,
    engine: ResolvedEngine,
}

/// The reviewed route and its display projection from the same preparation.
#[derive(Clone)]
pub(crate) struct PreparedImport {
    pub(crate) row: ImportCandidate,
    stored: store::StoredConnection,
}

impl PreparedImport {
    pub(crate) fn into_candidate(self) -> ImportCandidate {
        self.row
    }
}

impl SourceCandidate {
    fn finish(mut self) -> Result<PreparedImport> {
        let (stored, review) = prepare_with_tls(&self.row, &self.tls, self.engine)?;
        self.row.options = stored.options.clone();
        self.row.review = Some(review);
        Ok(PreparedImport { row: self.row, stored })
    }
}

/// Turn a parsed spec into a candidate: keep only honoured options, refuse Entra outside Azure, infer the environment and alias.
struct ImportLocation<'a> {
    source: ImportSource,
    file: &'a str,
    origin: Option<&'a str>,
}

fn candidate(
    ImportLocation { source, file, origin }: ImportLocation<'_>,
    spec: ConnectionSpec,
    environment: Option<Environment>,
    tls: SourceTls,
    (options_not_imported, unnamed_options_not_imported): (Vec<String>, u32),
    roster: &Roster,
) -> Option<SourceCandidate> {
    let engine = spec.engine?;
    let host = spec.host.trim().to_string();
    if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let admitted = roster.resolve(&engine).ok()?;
    let auth = spec.auth;
    if auth == AuthKind::ENTRA && !import_entra_host_allowed(admitted, &host) {
        return None;
    }
    let options = tls::honoured_options(admitted.spec(), &spec.options);
    let origin = origin
        .map(str::to_string)
        .unwrap_or_else(|| format!("{host}{}", spec.database.as_deref().map(|d| format!("/{d}")).unwrap_or_default()));
    let environment = environment.unwrap_or_else(|| {
        if is_local(&host) {
            Environment::Local
        } else {
            discover::infer_environment(&format!("{origin} {host} {}", spec.database.as_deref().unwrap_or("")))
        }
    });
    let user =
        if auth == AuthKind::ENTRA && !admitted.spec().entra_keeps_imported_user() { None } else { spec.user.clone() };
    let row = ImportCandidate {
        alias: alias_from(&origin),
        source,
        origin,
        file: file.to_string(),
        engine,
        environment,
        host,
        port: spec.port,
        database: spec.database.clone().filter(|d| !d.is_empty()),
        user,
        auth,
        options,
        options_not_imported,
        unnamed_options_not_imported,
        note: None,
        saved_as: None,
        review: None,
        candidate_id: None,
    };
    Some(SourceCandidate { row, tls, engine: admitted })
}

/// `Shop (staging)` becomes `shop-staging`.
pub fn alias_from(text: &str) -> String {
    let mut alias = String::new();
    for c in text.trim().to_ascii_lowercase().chars() {
        let c = if c.is_ascii_alphanumeric() || c == '.' || c == '_' { c } else { '-' };
        if c == '-' && (alias.is_empty() || alias.ends_with('-')) {
            continue;
        }
        alias.push(c);
    }
    let alias: String = alias.trim_matches(|c| c == '-' || c == '.').chars().take(64).collect();
    let alias = alias.trim_end_matches(['-', '.']).to_string();
    if alias.is_empty() { "imported".to_string() } else { alias }
}

/// The same database listed twice (two tools, a project and a global list) shows once. Listings merge: the most cautious
/// environment wins (marked production anywhere stays production) and a missing user or TLS setting is filled in.
fn dedupe(list: &mut Vec<SourceCandidate>) {
    let caution = |e: Environment| match e {
        Environment::Production => 3,
        Environment::Staging => 2,
        Environment::Development => 1,
        Environment::Local => 0,
    };
    let mut kept: Vec<SourceCandidate> = Vec::with_capacity(list.len());
    for SourceCandidate { row: c, tls, engine } in list.drain(..) {
        let port = engine.spec().default_port();
        let key = target_key_in(&c.engine, &c.host, c.port.or(port), c.database.as_deref(), None);
        let twin = kept.iter_mut().find(|k| {
            k.row.engine == c.engine
                && target_key_in(&k.row.engine, &k.row.host, k.row.port.or(port), k.row.database.as_deref(), None)
                    == key
                && (k.row.user.is_none() || c.user.is_none() || k.row.user == c.user)
        });
        match twin {
            None => kept.push(SourceCandidate { row: c, tls, engine }),
            Some(k) => {
                if caution(c.environment) > caution(k.row.environment) {
                    k.row.environment = c.environment;
                }
                k.row.user = k.row.user.take().or(c.user);
                k.row.note = k.row.note.take().or(c.note);
                k.tls.combine(tls);
                for key in c.options_not_imported {
                    if !k.row.options_not_imported.iter().any(|existing| existing.eq_ignore_ascii_case(&key)) {
                        k.row.options_not_imported.push(key);
                    }
                }
                let mut conflicted_keys = Vec::new();
                for (key, value) in c.options {
                    let already_not_imported =
                        k.row.options_not_imported.iter().any(|existing| existing.eq_ignore_ascii_case(&key));
                    if already_not_imported {
                        conflicted_keys.push(key);
                        continue;
                    }
                    match k.row.options.get(&key) {
                        None => {
                            k.row.options.insert(key, value);
                        }
                        Some(existing) if existing.trim() == value.trim() => {}
                        Some(_) => {
                            conflicted_keys.push(key);
                        }
                    }
                }
                let dropped_from_existing: Vec<String> = k
                    .row
                    .options
                    .keys()
                    .filter(|key| k.row.options_not_imported.iter().any(|existing| existing.eq_ignore_ascii_case(key)))
                    .cloned()
                    .collect();
                for key in conflicted_keys.into_iter().chain(dropped_from_existing) {
                    k.row.options.remove(&key);
                    if !k.row.options_not_imported.iter().any(|existing| existing.eq_ignore_ascii_case(&key)) {
                        k.row.options_not_imported.push(key);
                    }
                }
                k.row.unnamed_options_not_imported =
                    k.row.unnamed_options_not_imported.saturating_add(c.unnamed_options_not_imported);
            }
        }
    }
    *list = kept;
}

#[cfg(test)]
fn target_key(engine: EngineId, host: &str, port: Option<u16>, db: Option<&str>, user: Option<&str>) -> String {
    target_key_in(
        &engine,
        host,
        port.or_else(|| crate::fixture_admission::fixture_roster().require(&engine).unwrap().spec().default_port()),
        db,
        user,
    )
}

fn target_key_in(engine: &EngineId, host: &str, port: Option<u16>, db: Option<&str>, user: Option<&str>) -> String {
    let port = port.unwrap_or(0);
    format!(
        "{engine}|{}|{port}|{}|{}",
        host.to_ascii_lowercase(),
        db.unwrap_or("").to_ascii_lowercase(),
        user.unwrap_or("").to_ascii_lowercase()
    )
}

/// Mark candidates that match a saved connection and give the rest aliases that are unique and not taken.
#[cfg(test)]
pub(crate) fn reconcile<'a>(
    list: impl IntoIterator<Item = &'a mut ImportCandidate>,
    saved: &[(String, store::StoredConnection)],
) {
    reconcile_in(list, saved, crate::fixture_admission::fixture_roster());
}

pub(crate) fn reconcile_in<'a>(
    list: impl IntoIterator<Item = &'a mut ImportCandidate>,
    saved: &[(String, store::StoredConnection)],
    roster: &Roster,
) {
    let mut taken: std::collections::HashSet<String> = saved.iter().map(|(n, _)| n.clone()).collect();
    for c in list {
        let default_port = roster.resolve(&c.engine).ok().and_then(|owner| owner.spec().default_port());
        let this = target_key_in(&c.engine, &c.host, c.port.or(default_port), c.database.as_deref(), None);
        c.saved_as = saved
            .iter()
            .find(|(_, s)| {
                s.engine == c.engine
                    && target_key_in(&s.engine, &s.host, s.port.or(default_port), s.database.as_deref(), None) == this
            })
            .map(|(n, _)| n.clone());
        if c.saved_as.is_some() {
            continue;
        }
        let base = c.alias.clone();
        let mut n = 2;
        while taken.contains(&c.alias) {
            c.alias = format!("{}-{n}", base.chars().take(60).collect::<String>());
            n += 1;
        }
        taken.insert(c.alias.clone());
    }
}

/// `file` doesn't read as JSON, for the reason `e` gives.
fn invalid_json(file: &str, e: &serde_json::Error) -> Error {
    Error::invalid(culprit_model::t!("engine.import.invalid_json", file = file, why = e.to_string()))
}

/// Validate the candidate and keep the exact row that a preview or a save would use.
pub(crate) fn prepare_in(c: &ImportCandidate, roster: &Roster) -> Result<(store::StoredConnection, ConnectionReview)> {
    prepare_with_tls(c, &SourceTls::from(&c.options), roster.require(&c.engine)?)
}

fn prepare_with_tls(
    c: &ImportCandidate,
    tls: &SourceTls,
    admitted: ResolvedEngine,
) -> Result<(store::StoredConnection, ConnectionReview)> {
    let (mut stored, admitted) = to_stored_in(c, admitted)?;
    let mut spec = stored.spec();
    let policy = tls.apply_for_profile(&mut spec, admitted.spec());
    stored.options = spec.options.clone();
    let review = ResolvedConnection::open(&spec, admitted)?.review(policy.imported_mode, policy.omitted)?;
    Ok((stored, review))
}

fn import_entra_host_allowed(admitted: ResolvedEngine, host: &str) -> bool {
    entra_host_allowed_for_suffixes(host, admitted.spec().entra_allowed_host_suffixes())
}

#[cfg(test)]
fn to_stored(c: &ImportCandidate) -> Result<store::StoredConnection> {
    to_stored_in(c, crate::fixture_admission::fixture_roster().require(&c.engine)?).map(|(stored, _)| stored)
}

fn to_stored_in(c: &ImportCandidate, admitted: ResolvedEngine) -> Result<(store::StoredConnection, ResolvedEngine)> {
    store::validate_name(&c.alias)?;
    let host = c.host.trim();
    if host.is_empty() || host.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err(Error::invalid(culprit_model::t!("engine.import.no_host", alias = &c.alias)));
    }
    if admitted.id() != c.engine {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    admitted.spec().require_auth_kind(c.auth.as_str(), &culprit_model::t!("engine.credentials.auth_unavailable"))?;
    let auth = match c.auth.as_str() {
        "entra" if !import_entra_host_allowed(admitted, host) => {
            return Err(Error::invalid(culprit_model::t!(
                "engine.import.entra_refused",
                alias = &c.alias,
                host = host
            )));
        }
        _ => c.auth.clone(),
    };
    let stored = store::StoredConnection {
        id: String::new(),
        generation: String::new(),
        engine: c.engine.clone(),
        environment: c.environment,
        host: host.to_string(),
        port: c.port,
        database: c.database.clone().filter(|d| !d.is_empty()),
        user: c.user.clone().filter(|u| !u.is_empty()),
        auth,
        password_env: None,
        password_account: None,
        options: tls::honoured_options(admitted.spec(), &c.options),
        ssh: None,
        agent: None,
        query_log: None,
        no_query_log: false,
    };
    Ok((stored, admitted))
}

#[cfg(test)]
mod tests {
    use culprit_model::{AuthKind, EngineId, Environment, error::Result};
    use culprit_portable_roster::engine_ids;

    use super::*;

    #[test]
    fn scoped_import_admits_source_engines_before_preparing_tls() {
        let input = r#"{"datasource.connections":[
            {"providerName":"PGSQL","options":{"server":"db.example","sslmode":"verify-full"}},
            {"providerName":"MYSQL","options":{"server":"db.example","sslMode":"VERIFY_IDENTITY"}}
        ]}"#;
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
        let rows = super::parse_vscode_settings(ImportSource::Ads, input, "settings.json", &roster).unwrap();
        let rows = finish(rows.candidates).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].engine, engine_ids::POSTGRES);
        assert_eq!(rows[0].options.get("sslmode").map(String::as_str), Some("verify-full"));
        assert!(rows[0].review.is_some());
    }

    fn finish(mut rows: Vec<SourceCandidate>) -> Result<Vec<ImportCandidate>> {
        dedupe(&mut rows);
        rows.into_iter().map(|row| row.finish().map(PreparedImport::into_candidate)).collect()
    }

    fn parse_vscode_settings(source: ImportSource, text: &str, file: &str) -> Result<Vec<ImportCandidate>> {
        finish(super::parse_vscode_settings(source, text, file, crate::fixture_admission::fixture_roster())?.candidates)
    }

    fn parse_dbeaver(text: &str, file: &str) -> Result<Vec<ImportCandidate>> {
        finish(super::parse_dbeaver(text, file, crate::fixture_admission::fixture_roster())?.candidates)
    }

    fn parse_datagrip(text: &str, file: &str, users: &BTreeMap<String, String>) -> Result<Vec<ImportCandidate>> {
        finish(super::parse_datagrip(text, file, users, crate::fixture_admission::fixture_roster())?.candidates)
    }

    const ADS: &str = r#"{
        // Azure Data Studio keeps comments and trailing commas
        "workbench.colorTheme": "Default Dark",
        "datasource.connections": [
            {
                "options": {
                    "server": "tcp:shop-sql-stg.database.windows.net,1433",
                    "database": "shop",
                    "authenticationType": "AzureMFA",
                    "user": "dev@example.com",
                    "password": "never-read-this",
                    "connectionName": "Shop (staging)",
                    "encrypt": "Mandatory",
                    "trustServerCertificate": false,
                },
                "groupId": "C777F06B-202E-4480-B475-FA416154D458",
                "providerName": "MSSQL",
                "savePassword": true,
            },
            {
                "options": { "host": "localhost", "port": "5433", "dbname": "orders", "user": "app", "sslmode": "disable",
                             "authenticationType": "SqlLogin", "connectionName": "orders local" },
                "providerName": "PGSQL"
            },
            {
                "options": { "server": "10.0.0.5\\REPORTING", "database": "reports", "authenticationType": "Integrated" },
                "providerName": "MSSQL"
            },
            { "options": { "server": "cosmos" }, "providerName": "COSMOS" }
        ],
        "mssql.connections": [
            { "server": "tcp:shop-sql-prd.database.windows.net,1433", "database": "shop", "authenticationType": "AzureMFA",
              "profileName": "shop prod" },
            { "server": "build-box,1533", "database": "ci", "authenticationType": "SqlLogin", "user": "ci",
              "password": "never-read-this", "encrypt": false, "trustServerCertificate": true, "profileName": "CI box" },
            { "server": "", "profileName": "broken" }
        ]
    }"#;

    #[test]
    fn azure_data_studio_settings() {
        let parsed = super::parse_vscode_settings(
            ImportSource::Ads,
            ADS,
            "settings.json",
            crate::fixture_admission::fixture_roster(),
        )
        .unwrap();
        let list = finish(parsed.candidates).unwrap();
        let names: Vec<&str> = list.iter().map(|c| c.alias.as_str()).collect();
        assert_eq!(names, vec!["shop-staging", "orders-local", "shop-prod", "ci-box"]);

        let shop = &list[0];
        assert_eq!(
            (shop.engine.clone(), shop.auth.clone(), shop.port),
            (engine_ids::MSSQL, AuthKind::ENTRA, Some(1433))
        );
        assert_eq!(shop.host, "shop-sql-stg.database.windows.net");
        assert_eq!(shop.user, None, "Entra ID uses the signed-in account");
        assert_eq!(shop.environment, Environment::Staging);
        assert_eq!(shop.options.get("encrypt").map(String::as_str), Some("true"));

        let orders = &list[1];
        assert_eq!(
            (orders.engine.clone(), orders.port, orders.database.as_deref()),
            (engine_ids::POSTGRES, Some(5433), Some("orders"))
        );
        assert_eq!((orders.environment, orders.user.as_deref()), (Environment::Local, Some("app")));
        assert_eq!(orders.options.get("sslmode").map(String::as_str), Some("disable"));

        assert!(
            !list.iter().any(|c| c.alias == "10.0.0.5-reports" || c.host == "10.0.0.5"),
            "Integrated auth entry must be skipped, never coerced to PASSWORD: {list:?}"
        );
        assert_eq!(parsed.skipped.len(), 1, "{:?}", parsed.skipped);
        let reporting_skipped = &parsed.skipped[0];
        assert_eq!(reporting_skipped.alias, "10.0.0.5-reports");
        assert_eq!(
            reporting_skipped.reason,
            ImportSkipReason::UnsupportedAuthProvider { provider: Some("Integrated".into()) }
        );
        assert!(reporting_skipped.message.contains("Integrated"));

        assert_eq!(list[2].environment, Environment::Production);
        let ci = &list[3];
        assert_eq!((ci.host.as_str(), ci.port, ci.user.as_deref()), ("build-box", Some(1533), Some("ci")));
        assert_eq!(ci.options.get("trustServerCertificate").map(String::as_str), Some("true"));
        assert_eq!(ci.options.get("encrypt").map(String::as_str), Some("false"));

        let json = serde_json::to_string(&list).unwrap();
        assert!(!json.contains("never-read-this"), "passwords in settings files are never carried");
    }

    const DBEAVER: &str = r#"{
        "folders": {},
        "connections": {
            "postgres-jdbc-1": {
                "provider": "postgresql", "driver": "postgres-jdbc", "name": "Shop Prod", "save-password": true,
                "configuration": { "host": "shop-db.internal.example", "port": "5432", "database": "shop",
                    "url": "jdbc:postgresql://shop-db.internal.example:5432/shop", "configurationType": "MANUAL",
                    "type": "prod", "auth-model": "native",
                    "handlers": { "postgre_ssl": { "enabled": true, "properties": { "sslMode": "verify-full" } } } }
            },
            "mysql8-2": {
                "provider": "mysql", "driver": "mysql8", "name": "events",
                "configuration": { "url": "jdbc:mysql://events.example:3306/events?user=x&password=never-read-this",
                    "configurationType": "URL", "type": "dev", "user": "events_ro" }
            },
            "mssql-3": {
                "provider": "sqlserver", "driver": "microsoft", "name": "Billing (Azure)",
                "configuration": { "host": "billing.database.windows.net", "port": "1433", "database": "billing",
                    "configurationType": "MANUAL", "type": "test", "auth-model": "sqlserver_ad_mfa",
                    "properties": { "encrypt": "true", "password": "never-read-this" } }
            },
            "oracle-4": { "provider": "oracle", "name": "ledger", "configuration": { "host": "ledger" } },
            "postgres-5": { "provider": "postgresql", "name": "dup", "configuration": { "host": "shop-db.internal.example",
                "port": "5432", "database": "shop" } }
        }
    }"#;

    #[test]
    fn dbeaver_data_sources() {
        let list = parse_dbeaver(DBEAVER, "data-sources.json").unwrap();
        let names: Vec<&str> = list.iter().map(|c| c.alias.as_str()).collect();
        assert_eq!(names.len(), 3, "{names:?}");
        let shop = list.iter().find(|c| c.engine == engine_ids::POSTGRES).unwrap();
        assert_eq!(shop.environment, Environment::Production, "listed twice; the production marking wins");
        assert_eq!(shop.options.get("sslmode").map(String::as_str), Some("verify-full"));
        let events = list.iter().find(|c| c.alias == "events").unwrap();
        assert_eq!(
            (events.engine.clone(), events.host.as_str(), events.user.as_deref()),
            (engine_ids::MYSQL, "events.example", Some("events_ro"))
        );
        assert_eq!(events.environment, Environment::Development);
        let billing = list.iter().find(|c| c.alias == "billing-azure").unwrap();
        assert_eq!(
            (billing.engine.clone(), billing.auth.clone(), billing.environment),
            (engine_ids::MSSQL, AuthKind::ENTRA, Environment::Staging)
        );
        assert_eq!(billing.options.get("encrypt").map(String::as_str), Some("true"));
        assert!(!serde_json::to_string(&list).unwrap().contains("never-read-this"));
    }

    const DATAGRIP: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<project version="4">
  <component name="DataSourceManagerImpl" format="xml" multifile-model="true">
    <data-source source="LOCAL" name="shop@localhost" uuid="a1">
      <driver-ref>postgresql</driver-ref>
      <jdbc-driver>org.postgresql.Driver</jdbc-driver>
      <jdbc-url>jdbc:postgresql://localhost:55432/shop</jdbc-url>
    </data-source>
    <data-source source="LOCAL" name="reports" uuid="b2">
      <driver-ref>sqlserver.jb</driver-ref>
      <jdbc-url>jdbc:jtds:sqlserver://reports.example:1433/reports</jdbc-url>
    </data-source>
    <data-source source="LOCAL" name="catalog" uuid="c3">
      <driver-ref>sqlserver.ms</driver-ref>
      <jdbc-url>jdbc:sqlserver://catalog.example:1433;database=catalog;encrypt=true;trustServerCertificate=true</jdbc-url>
    </data-source>
    <data-source source="LOCAL" name="cache" uuid="d4">
      <driver-ref>redis</driver-ref>
      <jdbc-url>jdbc:redis://localhost:6379/0</jdbc-url>
    </data-source>
  </component>
</project>"#;

    const DATAGRIP_LOCAL: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<project version="4">
  <component name="dataSourceStorageLocal">
    <data-source name="shop@localhost" uuid="a1">
      <secret-storage>master_key</secret-storage>
      <user-name>postgres</user-name>
    </data-source>
  </component>
</project>"#;

    #[test]
    fn datagrip_parse_failure_keeps_the_xml_position_without_the_element_name() {
        let xml = "<dataSources>\n<marker-plan value='marker-plan'></wrong></dataSources>";
        let error = parse_datagrip(xml, "dataSources.xml", &BTreeMap::new()).unwrap_err();
        assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
        assert!(error.message.contains("mismatched XML tags at line 2, column 34"), "{error}");
        assert!(!format!("{error:?}").contains("marker-plan"), "{error:?}");
        assert!(!serde_json::to_string(&error).unwrap().contains("marker-plan"), "{error:?}");
    }

    #[test]
    fn datagrip_data_sources() {
        let users = datagrip_users(DATAGRIP_LOCAL);
        let list = parse_datagrip(DATAGRIP, "dataSources.xml", &users).unwrap();
        let names: Vec<&str> = list.iter().map(|c| c.alias.as_str()).collect();
        assert_eq!(names, vec!["shop-localhost", "reports", "catalog"]);
        assert_eq!(
            (list[0].port, list[0].user.as_deref(), list[0].environment),
            (Some(55432), Some("postgres"), Environment::Local)
        );
        assert_eq!(
            (list[1].engine.clone(), list[1].host.as_str(), list[1].database.as_deref()),
            (engine_ids::MSSQL, "reports.example", Some("reports"))
        );
        assert_eq!(list[2].options.get("trustServerCertificate").map(String::as_str), Some("true"));
    }

    #[test]
    fn source_fixtures_pin_stored_login_options_and_mode() {
        type StoredPolicy<'a> = (&'a str, Option<&'a str>, &'a [(&'a str, &'a str)], &'a str);
        fn pin(candidates: Vec<ImportCandidate>, expected: &[StoredPolicy<'_>]) {
            assert_eq!(candidates.len(), expected.len());
            for &(alias, login, options, effective_mode) in expected {
                let row = candidates
                    .iter()
                    .find(|row| row.alias == alias)
                    .unwrap_or_else(|| panic!("missing {alias} in {candidates:?}"));
                let (stored, _) = prepare_in(row, crate::fixture_admission::fixture_roster()).unwrap();
                assert_eq!(stored.user.as_deref(), login, "{alias}");
                assert_eq!(
                    stored.options.iter().map(|(key, value)| (key.as_str(), value.as_str())).collect::<Vec<_>>(),
                    options,
                    "{alias}"
                );
                let spec = stored.spec();
                let owner = crate::fixture_admission::fixture_engine(&stored.engine);
                let security = culprit_protocol::ResolvedConnection::open(&spec, owner)
                    .unwrap()
                    .connection_security()
                    .unwrap()
                    .unwrap();
                assert_eq!(security.effective_mode, effective_mode, "{alias}");
            }
        }

        let roster = crate::fixture_admission::fixture_roster();
        for source in [ImportSource::Ads, ImportSource::Vscode] {
            let parsed = super::parse_vscode_settings(source, ADS, "settings.json", roster).unwrap();
            let candidates = finish(parsed.candidates).unwrap();
            assert!(
                !candidates.iter().any(|row| row.alias == "10.0.0.5-reports" || row.host == "10.0.0.5"),
                "Integrated auth entry must not produce a PASSWORD candidate: {candidates:?}"
            );
            assert_eq!(parsed.skipped.len(), 1);
            assert_eq!(parsed.skipped[0].alias, "10.0.0.5-reports");
            assert_eq!(
                parsed.skipped[0].reason,
                ImportSkipReason::UnsupportedAuthProvider { provider: Some("Integrated".into()) }
            );
            pin(
                candidates,
                &[
                    ("shop-staging", None, &[("encrypt", "true")], "true"),
                    ("orders-local", Some("app"), &[("sslmode", "disable")], "disable"),
                    ("shop-prod", None, &[("encrypt", "true")], "true"),
                    ("ci-box", Some("ci"), &[("encrypt", "false"), ("trustServerCertificate", "true")], "false"),
                ],
            );
        }
        pin(
            parse_dbeaver(DBEAVER, "data-sources.json").unwrap(),
            &[
                ("dup", None, &[("sslmode", "verify-full")], "verify-full"),
                ("events", Some("events_ro"), &[], "VERIFY_IDENTITY"),
                ("billing-azure", None, &[("encrypt", "true")], "true"),
            ],
        );
        pin(
            parse_datagrip(DATAGRIP, "dataSources.xml", &datagrip_users(DATAGRIP_LOCAL)).unwrap(),
            &[
                ("shop-localhost", Some("postgres"), &[], "prefer"),
                ("reports", None, &[], "true"),
                ("catalog", None, &[("encrypt", "true"), ("trustServerCertificate", "true")], "true"),
            ],
        );
    }

    #[test]
    fn dtds_are_refused() {
        let xxe = r#"<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>
            <project><component><data-source name="&e;"><jdbc-url>jdbc:postgresql://h/db</jdbc-url></data-source></component></project>"#;
        assert!(parse_datagrip(xxe, "x.xml", &BTreeMap::new()).is_err());
    }

    #[test]
    fn aliases_are_safe_and_unique() {
        assert_eq!(alias_from("Shop (staging)"), "shop-staging");
        assert_eq!(alias_from("  ../../etc/passwd "), "etc-passwd");
        assert_eq!(alias_from("***"), "imported");
        let mut list = parse_vscode_settings(ImportSource::Vscode, ADS, "settings.json").unwrap();
        let ci_index = list.iter().position(|c| c.alias == "ci-box").unwrap();
        let mut existing = to_stored(&list[1]).unwrap();
        existing.port = Some(5433);
        let saved = vec![
            ("orders-local".to_string(), existing),
            ("shop-staging".to_string(), to_stored(&list[ci_index]).unwrap()),
        ];
        reconcile(&mut list, &saved);
        assert_eq!(list[1].saved_as.as_deref(), Some("orders-local"), "same database, already saved");
        assert_eq!(list[0].alias, "shop-staging-2", "the alias is taken by another connection");
        assert_eq!(list[ci_index].saved_as.as_deref(), Some("shop-staging"));
    }

    #[test]
    fn stored_form_is_validated_again() {
        let list = parse_vscode_settings(ImportSource::Ads, ADS, "settings.json").unwrap();
        let mut shop = list[0].clone();
        shop.host = "attacker.example".into();
        assert!(to_stored(&shop).is_err(), "Entra tokens only go to Azure hosts");
        let mut ci = list.iter().find(|c| c.alias == "ci-box").unwrap().clone();
        ci.options.insert("password".into(), "x".into());
        ci.options.insert("sslrootcert".into(), "/tmp/x".into());
        let (stored, _) = prepare_in(&ci, crate::fixture_admission::fixture_roster()).unwrap();
        assert!(!stored.options.contains_key("password") && !stored.options.contains_key("sslrootcert"));
        assert_eq!((stored.auth, stored.password_account), (AuthKind::PASSWORD, None));
        ci.alias = "bad name".into();
        assert!(to_stored(&ci).is_err());
    }

    #[test]
    fn jsonc_keeps_strings_intact() {
        let text = r#"{ "a": "http://x // not a comment", /* gone */ "b": [1, 2,], }"#;
        let v: Value = serde_json::from_str(&strip_jsonc(text)).unwrap();
        assert_eq!(v["a"], "http://x // not a comment");
        assert_eq!(v["b"], serde_json::json!([1, 2]));
    }
    #[test]
    fn native_ysql_client_profiles_keep_the_dedicated_provider_and_default_port() {
        let yb_driver = culprit_portable_roster::builtin_roster()
            .require(&engine_ids::YUGABYTE)
            .unwrap()
            .spec()
            .connection_display()
            .dbeaver_matches_driver;
        assert!(!yb_driver("mysql mysql8"));
        assert!(yb_driver("postgresql ysql-jdbc"));
        let dbeaver = r#"{"connections":{"yb":{"provider":"postgresql","driver":"yugabytedb","name":"YB",
            "configuration":{"url":"jdbc:postgresql://db.example/shop","configurationType":"URL","user":"app"}}}}"#;
        let imported = parse_dbeaver(dbeaver, "dbeaver.json").unwrap();
        assert_eq!(imported[0].engine, engine_ids::YUGABYTE);
        let xml = r#"<project><component><data-source name="YB"><driver-ref>yugabytedb</driver-ref>
            <jdbc-url>jdbc:postgresql://db.example/shop</jdbc-url></data-source></component></project>"#;
        let imported = parse_datagrip(xml, "datasources.xml", &std::collections::BTreeMap::new()).unwrap();
        assert_eq!(imported[0].engine, engine_ids::YUGABYTE);
        assert_eq!(
            target_key(engine_ids::YUGABYTE, "db.example", None, Some("shop"), Some("app")),
            target_key(engine_ids::YUGABYTE, "db.example", Some(5433), Some("shop"), Some("app"))
        );
    }

    #[test]
    fn import_never_coerces_auth_kind_and_enforces_engine_support() {
        let make = |alias: &str, engine: EngineId, host: &str, auth: AuthKind| ImportCandidate {
            alias: alias.into(),
            source: ImportSource::Dbeaver,
            origin: alias.into(),
            file: "data-sources.json".into(),
            engine,
            environment: Environment::Development,
            host: host.into(),
            port: None,
            database: Some("shop".into()),
            user: Some("reader".into()),
            auth,
            options: BTreeMap::new(),
            options_not_imported: Vec::new(),
            unnamed_options_not_imported: 0,
            note: None,
            saved_as: None,
            review: None,
            candidate_id: None,
        };

        // R42b-H7 / R47a-H5: to_stored_in preserves AWS_IAM on supported engines and refuses unsupported auth kinds
        // with each engine's declared refusal code.
        let roster = crate::fixture_admission::fixture_roster();
        let pg_stored = to_stored(&make("pg-iam", engine_ids::POSTGRES, "db.rds.amazonaws.com", AuthKind::AWS_IAM))
            .expect("Postgres supports AWS_IAM");
        assert_eq!(pg_stored.auth, AuthKind::AWS_IAM);
        let my_stored = to_stored(&make("my-iam", engine_ids::MYSQL, "db.rds.amazonaws.com", AuthKind::AWS_IAM))
            .expect("MySQL supports AWS_IAM");
        assert_eq!(my_stored.auth, AuthKind::AWS_IAM);
        for (label, engine, auth) in [
            ("mssql-aws-iam", engine_ids::MSSQL, AuthKind::AWS_IAM),
            ("yb-aws-iam", engine_ids::YUGABYTE, AuthKind::AWS_IAM),
            ("ch-aws-iam", engine_ids::CLICKHOUSE, AuthKind::AWS_IAM),
            ("mssql-none", engine_ids::MSSQL, AuthKind::NONE),
        ] {
            let expected_code =
                roster.require(&engine).unwrap().spec().require_auth_kind(auth.as_str(), "").unwrap_err().code;
            let err = to_stored(&make(label, engine, "db.example", auth))
                .err()
                .unwrap_or_else(|| panic!("{label}: to_stored must refuse unsupported auth"));
            assert_eq!(err.code, expected_code, "{label}");
        }

        // R42b-H7 / R47a-H6: unknown external auth providers are skipped with typed notices, never coerced to PASSWORD.
        // Recognised-but-unsupported spellings are named; hostile/unrecognised values are never echoed.
        let ads_unknown = r#"{"datasource.connections":[
            {"providerName":"MSSQL","options":{"server":"sql.example","authenticationType":"Kerberos","connectionName":"ads-krb"}},
            {"providerName":"MSSQL","options":{"server":"sql.example","authenticationType":"ActiveDirectoryIntegrated","connectionName":"ads-adi"}},
            {"providerName":"PGSQL","options":{"server":"pg.example","authenticationType":"GSSAPI","connectionName":"ads-gss"}},
            {"providerName":"PGSQL","options":{"server":"pg.example","authenticationType":"CANARY_UNKNOWN_ADS","connectionName":"ads-hostile"}}
        ]}"#;
        let ads_parsed = super::parse_vscode_settings(ImportSource::Ads, ads_unknown, "settings.json", roster).unwrap();
        assert!(ads_parsed.candidates.is_empty());
        assert_eq!(ads_parsed.skipped.len(), 4);
        assert_eq!(
            ads_parsed.skipped.iter().find(|s| s.alias == "ads-krb").unwrap().reason,
            ImportSkipReason::UnsupportedAuthProvider { provider: Some("Kerberos".into()) }
        );
        assert_eq!(
            ads_parsed.skipped.iter().find(|s| s.alias == "ads-adi").unwrap().reason,
            ImportSkipReason::UnsupportedAuthProvider { provider: Some("ActiveDirectoryIntegrated".into()) }
        );
        assert_eq!(
            ads_parsed.skipped.iter().find(|s| s.alias == "ads-gss").unwrap().reason,
            ImportSkipReason::UnsupportedAuthProvider { provider: Some("GSSAPI".into()) }
        );
        assert_eq!(
            ads_parsed.skipped.iter().find(|s| s.alias == "ads-hostile").unwrap().reason,
            ImportSkipReason::UnsupportedAuthProvider { provider: None }
        );
        assert!(!serde_json::to_string(&ads_parsed.skipped).unwrap().contains("CANARY_UNKNOWN_ADS"));

        let dbeaver_unknown = r#"{"connections":{
            "a":{"provider":"sqlserver","name":"db-krb","configuration":{"host":"sql.example","auth-model":"sqlserver_kerberos"}},
            "b":{"provider":"postgresql","name":"db-x509","configuration":{"host":"pg.example","auth-model":"x509"}},
            "c":{"provider":"mysql","name":"db-hostile","configuration":{"host":"my.example","auth-model":"CANARY_UNKNOWN_DB"}}
        }}"#;
        let db_parsed = super::parse_dbeaver(dbeaver_unknown, "data-sources.json", roster).unwrap();
        assert!(db_parsed.candidates.is_empty());
        assert_eq!(db_parsed.skipped.len(), 3);
        assert_eq!(
            db_parsed.skipped.iter().find(|s| s.alias == "db-krb").unwrap().reason,
            ImportSkipReason::UnsupportedAuthProvider { provider: Some("Kerberos".into()) }
        );
        assert_eq!(
            db_parsed.skipped.iter().find(|s| s.alias == "db-x509").unwrap().reason,
            ImportSkipReason::UnsupportedAuthProvider { provider: Some("x509".into()) }
        );
        assert_eq!(
            db_parsed.skipped.iter().find(|s| s.alias == "db-hostile").unwrap().reason,
            ImportSkipReason::UnsupportedAuthProvider { provider: None }
        );
        assert!(!serde_json::to_string(&db_parsed.skipped).unwrap().contains("CANARY_UNKNOWN_DB"));

        let datagrip_unknown = r#"<project>
            <data-source name="dg-krb"><driver-ref>postgresql</driver-ref><auth-provider>kerberos</auth-provider>
              <jdbc-url>jdbc:postgresql://pg.example/shop</jdbc-url></data-source>
            <data-source name="dg-okta"><driver-ref>sqlserver</driver-ref><auth-provider>okta</auth-provider>
              <jdbc-url>jdbc:sqlserver://sql.example;database=shop</jdbc-url></data-source>
            <data-source name="dg-hostile"><driver-ref>mysql</driver-ref><auth-provider>CANARY_UNKNOWN_DG</auth-provider>
              <jdbc-url>jdbc:mysql://my.example/shop</jdbc-url></data-source>
        </project>"#;
        let dg_parsed = super::parse_datagrip(datagrip_unknown, "dataSources.xml", &BTreeMap::new(), roster).unwrap();
        assert!(dg_parsed.candidates.is_empty());
        assert_eq!(dg_parsed.skipped.len(), 3);
        assert_eq!(
            dg_parsed.skipped.iter().find(|s| s.alias == "dg-krb").unwrap().reason,
            ImportSkipReason::UnsupportedAuthProvider { provider: Some("Kerberos".into()) }
        );
        assert_eq!(
            dg_parsed.skipped.iter().find(|s| s.alias == "dg-okta").unwrap().reason,
            ImportSkipReason::UnsupportedAuthProvider { provider: Some("Okta".into()) }
        );
        assert_eq!(
            dg_parsed.skipped.iter().find(|s| s.alias == "dg-hostile").unwrap().reason,
            ImportSkipReason::UnsupportedAuthProvider { provider: None }
        );
        assert!(!serde_json::to_string(&dg_parsed.skipped).unwrap().contains("CANARY_UNKNOWN_DG"));

        // R42b-H7: aws-iam maps to AuthKind::AWS_IAM when engine supports it, else skipped with typed notice.
        let dbeaver_iam = r#"{"connections":{
            "pg":{"provider":"postgresql","name":"pg-iam","configuration":{"host":"pg.rds.amazonaws.com","database":"shop","user":"iam_user","auth-model":"aws-iam"}},
            "my":{"provider":"mysql","name":"my-iam","configuration":{"host":"my.rds.amazonaws.com","database":"shop","user":"iam_user","auth-model":"aws_iam"}},
            "ms":{"provider":"sqlserver","name":"ms-iam","configuration":{"host":"ms.rds.amazonaws.com","database":"shop","auth-model":"aws-iam"}},
            "yb":{"provider":"postgresql","driver":"yugabytedb","name":"yb-iam","configuration":{"host":"yb.example","database":"shop","auth-model":"aws-iam"}}
        }}"#;
        let iam_parsed = super::parse_dbeaver(dbeaver_iam, "data-sources.json", roster).unwrap();
        let iam_rows = finish(iam_parsed.candidates).unwrap();
        assert_eq!(iam_rows.len(), 2, "only PG and MySQL support aws-iam: {iam_rows:?}");
        for row in &iam_rows {
            assert_eq!(row.auth, AuthKind::AWS_IAM, "{}", row.alias);
        }
        assert_eq!(iam_parsed.skipped.len(), 2);
        for skipped_alias in ["ms-iam", "yb-iam"] {
            assert_eq!(
                iam_parsed.skipped.iter().find(|s| s.alias == skipped_alias).unwrap().reason,
                ImportSkipReason::UnsupportedEngineAuth { auth: AuthKind::AWS_IAM },
                "{skipped_alias}"
            );
        }

        // R42b-H7 / R47a-H6: Authentication= in embedded connection strings survives parse_for_import,
        // and conflicting (including structured-vs-URL) or unsupported selectors are skipped with typed notices.
        let ads_connstr_auth = r#"{"datasource.connections":[
            {"providerName":"MSSQL","options":{"connectionString":"Server=shop.database.windows.net;Database=shop;Authentication=Active Directory Default","connectionName":"ads-entra-cs"}},
            {"providerName":"MSSQL","options":{"connectionString":"Server=shop.database.windows.net;Database=shop;Authentication=ActiveDirectoryDefault;Authentication=SqlPassword","connectionName":"ads-conflict-cs"}},
            {"providerName":"MSSQL","options":{"authenticationType":"SqlLogin","connectionString":"Server=shop.database.windows.net;Database=shop;Authentication=ActiveDirectoryDefault","connectionName":"ads-struct-vs-url"}},
            {"providerName":"MSSQL","options":{"connectionString":"Server=shop.database.windows.net;Database=shop;Authentication=ActiveDirectoryIntegrated","connectionName":"ads-adi-cs"}},
            {"providerName":"MSSQL","options":{"connectionString":"Server=shop.database.windows.net;Database=shop;Authentication=CANARY_HOSTILE_CS","connectionName":"ads-hostile-cs"}}
        ]}"#;
        let cs_parsed =
            super::parse_vscode_settings(ImportSource::Ads, ads_connstr_auth, "settings.json", roster).unwrap();
        let cs_rows = finish(cs_parsed.candidates).unwrap();
        assert_eq!(cs_rows.len(), 1, "only valid Authentication= survives: {cs_rows:?}");
        assert_eq!(cs_rows[0].alias, "ads-entra-cs");
        assert_eq!(cs_rows[0].auth, AuthKind::ENTRA);
        assert_eq!(cs_parsed.skipped.len(), 4);
        assert_eq!(
            cs_parsed.skipped.iter().find(|s| s.alias == "ads-conflict-cs").unwrap().reason,
            ImportSkipReason::ConflictingAuthSelector
        );
        assert_eq!(
            cs_parsed.skipped.iter().find(|s| s.alias == "ads-struct-vs-url").unwrap().reason,
            ImportSkipReason::ConflictingAuthSelector
        );
        let adi_notice = cs_parsed.skipped.iter().find(|s| s.alias == "ads-adi-cs").unwrap();
        assert_eq!(
            adi_notice.reason,
            ImportSkipReason::UnsupportedAuthSelector { flow: Some("ActiveDirectoryIntegrated".into()) }
        );
        assert!(adi_notice.message.contains("ActiveDirectoryIntegrated"));
        assert_eq!(
            cs_parsed.skipped.iter().find(|s| s.alias == "ads-hostile-cs").unwrap().reason,
            ImportSkipReason::UnsupportedAuthSelector { flow: None }
        );
        assert!(!serde_json::to_string(&cs_parsed.skipped).unwrap().contains("CANARY_HOSTILE_CS"));

        // Final-engine classification: YugabyteDB entry with jdbc:postgresql:// URL classifies options against YUGABYTE.
        let yb_region = r#"<project><data-source name="yb-region"><driver-ref>yugabytedb</driver-ref>
            <jdbc-url>jdbc:postgresql://yb.example/shop?region=us-east-1</jdbc-url></data-source></project>"#;
        let yb_rows = parse_datagrip(yb_region, "dataSources.xml", &BTreeMap::new()).unwrap();
        assert_eq!(yb_rows.len(), 1);
        assert_eq!(yb_rows[0].engine, engine_ids::YUGABYTE);
        assert!(!yb_rows[0].options.contains_key("region"), "YugabyteDB must not honour Postgres-only region option");
        assert!(
            yb_rows[0].options_not_imported.iter().any(|k| k == "region"),
            "region must be reported as not imported under YugabyteDB: {:?}",
            yb_rows[0].options_not_imported
        );
    }

    #[test]
    fn round_47b_no_auth_coercion_integrated_and_non_azure_entra_are_skipped() {
        let roster = crate::fixture_admission::fixture_roster();

        // R47b-H2: structured SqlLogin + URL ActiveDirectoryDefault -> ConflictingAuthSelector;
        // Integrated + URL SqlPassword -> skipped (never PASSWORD);
        // ActiveDirectoryDefault / AzureMFA on non-admitted host -> skipped (never PASSWORD, no raw host leak);
        // Integrated on PostgreSQL -> skipped (never PASSWORD).
        let ads = r#"{"datasource.connections":[
            {"providerName":"MSSQL","options":{
                "connectionName":"sql-vs-entra",
                "authenticationType":"SqlLogin",
                "connectionString":"Server=shop.database.windows.net;Database=shop;Authentication=ActiveDirectoryDefault"
            }},
            {"providerName":"MSSQL","options":{
                "connectionName":"integrated-vs-sql",
                "authenticationType":"Integrated",
                "connectionString":"Server=shop.example;Database=shop;Authentication=SqlPassword"
            }},
            {"providerName":"MSSQL","options":{
                "connectionName":"non-azure-entra-url",
                "connectionString":"jdbc:sqlserver://CANARY_ONPREM_URL.corp.local;database=shop;Authentication=ActiveDirectoryDefault"
            }},
            {"providerName":"MSSQL","options":{
                "connectionName":"non-azure-entra-struct",
                "server":"CANARY_ONPREM_STRUCT.corp.local",
                "database":"shop",
                "authenticationType":"AzureMFA"
            }},
            {"providerName":"PGSQL","options":{
                "connectionName":"pg-integrated",
                "host":"pg.example",
                "dbname":"shop",
                "authenticationType":"Integrated"
            }}
        ]}"#;
        let parsed = super::parse_vscode_settings(ImportSource::Ads, ads, "settings.json", roster).unwrap();
        assert!(
            parsed.candidates.is_empty(),
            "none of these rows may be coerced to PASSWORD or imported: {:?}",
            parsed.candidates.iter().map(|c| (&c.row.alias, &c.row.auth)).collect::<Vec<_>>()
        );
        assert_eq!(parsed.skipped.len(), 5, "all 5 rows must produce typed skip notices: {:?}", parsed.skipped);
        assert_eq!(
            parsed.skipped.iter().find(|s| s.alias == "sql-vs-entra").unwrap().reason,
            ImportSkipReason::ConflictingAuthSelector
        );
        let int_vs_sql = parsed.skipped.iter().find(|s| s.alias == "integrated-vs-sql").unwrap();
        assert!(
            matches!(
                int_vs_sql.reason,
                ImportSkipReason::ConflictingAuthSelector
                    | ImportSkipReason::UnsupportedAuthProvider { provider: Some(_) }
            ),
            "Integrated + SqlPassword must report conflict or unsupported provider: {int_vs_sql:?}"
        );
        let pg_int = parsed.skipped.iter().find(|s| s.alias == "pg-integrated").unwrap();
        assert_eq!(pg_int.reason, ImportSkipReason::UnsupportedAuthProvider { provider: Some("Integrated".into()) });
        for alias in ["non-azure-entra-url", "non-azure-entra-struct"] {
            let notice = parsed
                .skipped
                .iter()
                .find(|s| s.alias == alias)
                .unwrap_or_else(|| panic!("{alias} must emit a typed skip notice: {:?}", parsed.skipped));
            assert_eq!(notice.reason, ImportSkipReason::EntraHostNotAllowed, "{alias}");
        }
        let skipped_json = serde_json::to_string(&parsed.skipped).unwrap();
        assert!(!skipped_json.contains("CANARY_ONPREM_URL"), "skip notice leaked raw host: {skipped_json}");
        assert!(!skipped_json.contains("CANARY_ONPREM_STRUCT"), "skip notice leaked raw host: {skipped_json}");

        // Same non-admitted Entra host check via DataGrip JDBC URL.
        let dg = r#"<project>
            <data-source name="dg-non-azure-entra">
                <driver-ref>sqlserver</driver-ref>
                <jdbc-url>jdbc:sqlserver://CANARY_DG_ONPREM.corp.local;database=shop;Authentication=ActiveDirectoryDefault</jdbc-url>
            </data-source>
        </project>"#;
        let dg_parsed = super::parse_datagrip(dg, "dataSources.xml", &BTreeMap::new(), roster).unwrap();
        assert!(dg_parsed.candidates.is_empty(), "DataGrip non-Azure Entra must not coerce to PASSWORD");
        assert_eq!(dg_parsed.skipped.len(), 1);
        assert_eq!(dg_parsed.skipped[0].alias, "dg-non-azure-entra");
        assert_eq!(dg_parsed.skipped[0].reason, ImportSkipReason::EntraHostNotAllowed);
        assert!(!serde_json::to_string(&dg_parsed.skipped).unwrap().contains("CANARY_DG_ONPREM"));
    }

    #[cfg(unix)]
    #[test]
    fn import_read_limited_refuses_symlinks_and_fifos_without_blocking() {
        use std::os::unix::{ffi::OsStrExt, fs::symlink};

        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("settings.json");
        std::fs::write(&real, ADS).unwrap();
        let link = dir.path().join("settings-link.json");
        symlink(&real, &link).unwrap();
        assert!(
            read_file(ImportSource::Ads, &link, crate::fixture_admission::fixture_roster()).is_err(),
            "import read_limited must refuse symlinked settings file"
        );

        let fifo = dir.path().join("settings.fifo");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let fifo_clone = fifo.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let _ = tx.send(read_file(ImportSource::Ads, &fifo_clone, crate::fixture_admission::fixture_roster()));
        });
        let outcome = match rx.recv_timeout(std::time::Duration::from_secs(2)) {
            Ok(res) => {
                let _ = handle.join();
                res
            }
            Err(_) => {
                let _ = std::fs::OpenOptions::new().read(true).write(true).open(&fifo);
                let _ = handle.join();
                panic!("import::read_file blocked on FIFO");
            }
        };
        assert!(outcome.is_err(), "import read_limited must refuse FIFO");
    }
}

#[cfg(test)]
#[test]
fn export_types() {
    if let Some(dir) = std::env::var_os("TS_RS_EXPORT_DIR") {
        let config = ts_rs::Config::new().with_out_dir(dir);
        <ImportSource as ts_rs::TS>::export(&config).unwrap();
        <ImportCandidate as ts_rs::TS>::export(&config).unwrap();
        <ImportSkipReason as ts_rs::TS>::export(&config).unwrap();
        <SkippedImport as ts_rs::TS>::export(&config).unwrap();
    }
}

#[cfg(test)]
#[test]
fn connstr_and_import_production_code_contains_zero_engine_ids_or_mssql_xml_imports() {
    for (name, source) in [
        ("connstr.rs", include_str!("connstr.rs")),
        ("connstr/properties.rs", include_str!("connstr/properties.rs")),
        ("import.rs", include_str!("import.rs")),
        ("import/tls.rs", include_str!("import/tls.rs")),
    ] {
        let production = source.split("\n#[cfg(test)]").next().unwrap_or(source);
        assert!(!production.contains("engine_ids"), "{name} production code must contain zero engine_ids references");
        assert!(
            !production.contains("culprit_mssql_portable"),
            "{name} production code must not import culprit_mssql_portable"
        );
    }
}
