//! Turns whatever a person pastes (URL, ADO, JDBC, libpq key/value, bare host) into a `ConnectionSpec`.

use culprit_model::{
    AuthKind, EngineId, ResolvedEngine, Roster,
    error::{Error, Result},
    t,
};
use culprit_protocol::connection::ConnectionSpec;

use culprit_model::profile::FileConnection;
use culprit_portable_roster::profile_for_id;

pub(crate) fn candidate_profiles(
    roster: Option<&Roster>,
) -> impl Iterator<Item = &'static culprit_model::Profile> + '_ {
    roster.into_iter().flat_map(|r| r.engines().map(|e| e.spec())).chain(
        culprit_portable_roster::builtin_profiles()
            .iter()
            .copied()
            .filter(move |profile| roster.is_none_or(|r| r.resolve(profile.id).is_err())),
    )
}

pub(crate) fn candidate_profile(roster: Option<&Roster>, id: &EngineId) -> Option<&'static culprit_model::Profile> {
    roster.and_then(|r| r.resolve(id).ok().map(|e| e.spec())).or_else(|| profile_for_id(id))
}

fn candidate_file_connections(
    roster: Option<&Roster>,
) -> impl Iterator<Item = (&'static EngineId, &'static FileConnection)> + '_ {
    candidate_profiles(roster).filter_map(|profile| profile.connection.connect.file.map(|file| (profile.id, file)))
}

fn candidate_libpq_owner(roster: Option<&Roster>) -> Option<EngineId> {
    candidate_profiles(roster).find(|p| p.connection_display().supports_libpq_properties).map(|p| p.id.clone())
}

fn candidate_ado_server_owner(roster: Option<&Roster>) -> Option<EngineId> {
    candidate_profiles(roster).find(|p| p.connection_display().supports_ado_server_properties).map(|p| p.id.clone())
}

fn resolve_wire_compatible_engine(
    roster: Option<&Roster>,
    picked: &EngineId,
    url_engine: &EngineId,
) -> Option<EngineId> {
    if picked == url_engine || candidate_profile(roster, picked).is_some_and(|p| p.accepts_wire_engine(url_engine)) {
        Some(picked.clone())
    } else if candidate_profile(roster, url_engine).is_some_and(|p| p.accepts_wire_engine(picked)) {
        Some(url_engine.clone())
    } else {
        None
    }
}

mod properties;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnectionSyntax {
    Explicit,
    ServerProperties,
    Inferred,
}

struct ParsedInput {
    syntax: ConnectionSyntax,
    spec: Result<ConnectionDraft>,
}

struct ConnectionDraft {
    spec: ConnectionSpec,
    options: Vec<(String, String)>,
    ignored_options: Vec<String>,
    bare_query_flags: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ImportAuthSelector {
    Unseen,
    Selected(AuthKind),
    Conflicting,
    Unsupported { known_flow: Option<&'static str> },
}

enum AuthSelectorState {
    Unseen,
    Single(&'static str, AuthKind),
    Conflicting,
    Unsupported(Option<&'static str>),
}

/// Shared engine-profile option classifier for bulk import across URL parameters, ADS/VS Code JSON
/// options, DBeaver properties/handlers, DataGrip driver-properties, and jTDS `;props`.
pub(crate) struct ImportOptionClassifier {
    profile: Option<&'static culprit_model::Profile>,
    security: Option<culprit_model::connection_security::ConnectionSecuritySpec>,
    honoured: std::collections::BTreeMap<&'static str, Option<String>>,
    auth_selector: AuthSelectorState,
    options_not_imported: Vec<String>,
    unnamed_options_not_imported: u32,
}

impl ImportOptionClassifier {
    pub(crate) fn new(profile: Option<&'static culprit_model::Profile>) -> Self {
        Self {
            profile,
            security: profile.and_then(culprit_model::Profile::connection_security),
            honoured: std::collections::BTreeMap::new(),
            auth_selector: AuthSelectorState::Unseen,
            options_not_imported: Vec::new(),
            unnamed_options_not_imported: 0,
        }
    }

    pub(crate) fn add_unnamed(&mut self, count: u32) {
        self.unnamed_options_not_imported = self.unnamed_options_not_imported.saturating_add(count);
    }

    pub(crate) fn absorb(&mut self, key: &str, value: &str) {
        if let Some(slot) = security_slot(key, self.profile, self.security.as_ref()) {
            if slot == SecuritySlot::Authentication {
                match parse_auth_selector(self.profile, value) {
                    Some((canonical, kind)) => match &self.auth_selector {
                        AuthSelectorState::Unseen => self.auth_selector = AuthSelectorState::Single(canonical, kind),
                        AuthSelectorState::Single(existing, _) if *existing == canonical => {}
                        AuthSelectorState::Single(_, _)
                        | AuthSelectorState::Conflicting
                        | AuthSelectorState::Unsupported(_) => {
                            self.auth_selector = AuthSelectorState::Conflicting;
                        }
                    },
                    None => {
                        let known = self.profile.and_then(|p| p.unsupported_connection_auth_selector(value));
                        self.auth_selector = match &self.auth_selector {
                            AuthSelectorState::Unseen => AuthSelectorState::Unsupported(known),
                            AuthSelectorState::Unsupported(existing) if *existing == known && known.is_some() => {
                                AuthSelectorState::Unsupported(known)
                            }
                            _ => AuthSelectorState::Conflicting,
                        };
                    }
                }
            }
            // TLS slots (Mode, Ca, TrustCertificate, Hostname) are decided by `import::tls::SourceTls`.
            return;
        }
        if let Some(profile) = self.profile {
            if let Some(canonical) = profile.auth_option(key).or_else(|| profile.connection_option(key)) {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    self.honoured.insert(canonical, None);
                    record_not_imported_option(
                        canonical,
                        &mut self.options_not_imported,
                        &mut self.unnamed_options_not_imported,
                    );
                } else {
                    match self.honoured.get(canonical) {
                        None => {
                            self.honoured.insert(canonical, Some(trimmed.to_owned()));
                        }
                        Some(Some(existing)) if existing == trimmed => {}
                        Some(_) => {
                            self.honoured.insert(canonical, None);
                            record_not_imported_option(
                                canonical,
                                &mut self.options_not_imported,
                                &mut self.unnamed_options_not_imported,
                            );
                        }
                    }
                }
                return;
            }
            if profile.is_ignored_connection_option(key) {
                record_not_imported_option(key, &mut self.options_not_imported, &mut self.unnamed_options_not_imported);
                return;
            }
        }
        // Credentials (user/password) are never stored, echoed, or surfaced; only safe key names
        // (<= 64 printable ASCII identifier chars) are carried, others counted.
        if !is_url_credential_key(key) {
            record_not_imported_option(key, &mut self.options_not_imported, &mut self.unnamed_options_not_imported);
        }
    }

    pub(crate) fn absorb_non_scalar(&mut self, key: &str) {
        if let Some(slot) = security_slot(key, self.profile, self.security.as_ref()) {
            if slot == SecuritySlot::Authentication {
                self.auth_selector = match &self.auth_selector {
                    AuthSelectorState::Unseen => AuthSelectorState::Unsupported(None),
                    _ => AuthSelectorState::Conflicting,
                };
            }
            return;
        }
        if let Some(profile) = self.profile
            && let Some(canonical) = profile.auth_option(key).or_else(|| profile.connection_option(key))
        {
            self.honoured.insert(canonical, None);
            record_not_imported_option(
                canonical,
                &mut self.options_not_imported,
                &mut self.unnamed_options_not_imported,
            );
            return;
        }
        if !is_url_credential_key(key) {
            record_not_imported_option(key, &mut self.options_not_imported, &mut self.unnamed_options_not_imported);
        }
    }

    pub(crate) fn apply_to(self, spec: &mut ConnectionSpec) -> (ImportAuthSelector, Vec<String>, u32) {
        for (canonical, value) in self.honoured {
            if let Some(value) = value {
                spec.options.insert(canonical.into(), value);
            }
        }
        let auth_selector = match self.auth_selector {
            AuthSelectorState::Unseen => ImportAuthSelector::Unseen,
            AuthSelectorState::Single(_, kind) => {
                spec.auth = kind.clone();
                ImportAuthSelector::Selected(kind)
            }
            AuthSelectorState::Conflicting => ImportAuthSelector::Conflicting,
            AuthSelectorState::Unsupported(known_flow) => ImportAuthSelector::Unsupported { known_flow },
        };
        (auth_selector, self.options_not_imported, self.unnamed_options_not_imported)
    }
}

pub(crate) struct ImportedConnection {
    pub(crate) spec: ConnectionSpec,
    /// Shared classifier pre-populated from URL properties; external tool importers feed their
    /// structured properties into this same classifier before applying it to `spec`.
    pub(crate) classifier: ImportOptionClassifier,
}

pub(crate) enum ImportUrlParse {
    Parsed(Box<ImportedConnection>),
    ConflictingEngine { host: String, url_engine: EngineId },
}

fn record_not_imported_option(key: &str, named: &mut Vec<String>, unnamed: &mut u32) {
    if culprit_protocol::connection::is_safe_option_name(key) {
        if !named.iter().any(|existing| existing.eq_ignore_ascii_case(key)) {
            named.push(key.to_owned());
        }
    } else {
        *unnamed = unnamed.saturating_add(1);
    }
}

fn is_url_credential_key(key: &str) -> bool {
    matches!(key.to_ascii_lowercase().as_str(), "user" | "username" | "uid" | "password" | "pwd")
}

impl ConnectionDraft {
    /// Syntax and any explicit choice have precedence. Infer a missing owner only once the
    /// active roster is known, before classifying options for either a paste or an import.
    fn resolve_engine(&mut self, roster: &Roster) -> Result<Option<ResolvedEngine>> {
        if self.spec.engine.is_none() {
            self.spec.engine = guess_engine(&self.spec.host, self.spec.port, roster);
        }
        self.spec.engine.as_ref().map(|id| roster.require(id)).transpose()
    }

    fn complete(
        mut self,
        profile: Option<&'static culprit_model::Profile>,
        roster: &Roster,
    ) -> Result<(ConnectionSpec, Vec<String>)> {
        if self.bare_query_flags > 0 {
            return Err(invalid_url());
        }
        let security = profile.and_then(culprit_model::Profile::connection_security);
        validate_and_classify_options(&self.options, profile, security.as_ref())?;
        for (key, value) in self.options {
            absorb_option(&mut self.spec, &mut self.ignored_options, &key, &value, profile, security.as_ref());
        }
        let cloud_owner = profile
            .or_else(|| candidate_profiles(Some(roster)).find(|p| p.matches_inferred_cloud_host(&self.spec.host)));
        if cloud_owner.is_some_and(|p| p.matches_inferred_cloud_host(&self.spec.host)) {
            if let Some(security) = security.as_ref() {
                self.spec.options.entry(security.mode_option.clone()).or_insert_with(|| security.default_mode.clone());
            }
            if cloud_owner.is_some_and(|p| p.connection_display().passwordless_cloud_host_promotes_to_entra)
                && self.spec.auth == AuthKind::PASSWORD
                && self.spec.user.is_none()
                && self.spec.password.is_none()
            {
                self.spec.auth = AuthKind::ENTRA;
            }
        }
        Ok((self.spec, self.ignored_options))
    }

    fn complete_for_import(mut self, profile: Option<&'static culprit_model::Profile>) -> ImportedConnection {
        // URL credentials are never carried out of import parsing.
        self.spec.password = None;
        let mut classifier = ImportOptionClassifier::new(profile);
        classifier.add_unnamed(self.bare_query_flags);
        for (key, value) in self.options {
            classifier.absorb(&key, &value);
        }
        ImportedConnection { spec: self.spec, classifier }
    }
}

pub fn parse_with_roster(input: &str, roster: &Roster) -> Result<ConnectionSpec> {
    parse_as_in(input, None, roster).map(|(spec, _)| spec)
}

/// Parse connection identity, classified options, and optional explicit auth selector for external tool import,
/// deciding the final engine before `roster.require` and option classification. An explicit URL scheme that disagrees
/// with `picked` (other than the YugabyteDB/PostgreSQL pair) is returned as `ImportUrlParse::ConflictingEngine`.
/// `import::tls::SourceTls` inspects the raw source properties independently for TLS settings.
pub(crate) fn parse_for_import_as(input: &str, picked: Option<EngineId>, roster: &Roster) -> Result<ImportUrlParse> {
    let ParsedInput { syntax, spec } = read(input, Some(roster));
    let file_choice =
        picked.as_ref().and_then(|id| candidate_file_connections(Some(roster)).find(|(owner, _)| *owner == id));
    let mut draft = match (spec, file_choice) {
        (spec, Some((id, file)))
            if syntax != ConnectionSyntax::Explicit && syntax != ConnectionSyntax::ServerProperties =>
        {
            let _ = spec;
            parse_file_draft(input, id, file, Some(roster))?
        }
        (spec, _) => spec?,
    };
    let trimmed = input.trim();
    let explicit_url_scheme = syntax == ConnectionSyntax::Explicit
        && (trimmed.contains("://")
            || candidate_file_connections(Some(roster)).any(|(_, file)| (file.prefixed_path)(trimmed).is_some()));
    let final_engine = match (picked, draft.spec.engine.clone()) {
        (Some(picked_engine), Some(url_engine)) if explicit_url_scheme => {
            if let Some(compatible) = resolve_wire_compatible_engine(Some(roster), &picked_engine, &url_engine) {
                Some(compatible)
            } else {
                return Ok(ImportUrlParse::ConflictingEngine { host: draft.spec.host, url_engine });
            }
        }
        (Some(picked_engine), Some(url_engine))
            if candidate_profile(Some(roster), &url_engine).is_some_and(|p| p.accepts_wire_engine(&picked_engine)) =>
        {
            Some(url_engine)
        }
        (Some(picked_engine), _) => Some(picked_engine),
        (None, url_engine) => url_engine,
    };
    draft.spec.engine = final_engine;
    let engine = draft.resolve_engine(roster)?;
    Ok(ImportUrlParse::Parsed(Box::new(draft.complete_for_import(engine.map(|owner| owner.spec())))))
}

/// Parse a jTDS SQL Server JDBC URL (`jdbc:jtds:sqlserver://host:port/db;k=v;...`) for bulk import,
/// refusing `#fragment` anywhere in the URL, flagging conflicting picked engines, and classifying all `;props`
/// against the target engine profile.
pub(crate) fn parse_jtds_for_import_as(
    input: &str,
    picked: Option<EngineId>,
    roster: &Roster,
) -> Result<ImportUrlParse> {
    let input = input.trim();
    let Some((prefix, jtds_profile)) = candidate_profiles(Some(roster)).find_map(|p| {
        p.connection_display()
            .jtds_jdbc_schemes
            .iter()
            .copied()
            .find(|scheme| input.get(..scheme.len()).is_some_and(|head| head.eq_ignore_ascii_case(scheme)))
            .map(|scheme| (scheme, p))
    }) else {
        return Err(invalid_url());
    };
    let rest = &input[prefix.len()..];
    if rest.contains('#') {
        return Err(invalid_url());
    }
    let (authority_and_db, props) = rest.split_once(';').unwrap_or((rest, ""));
    let (hostport, db) = authority_and_db.split_once('/').unwrap_or((authority_and_db, ""));
    let (host, port) = split_url_host_port(hostport)?;
    if host.is_empty() {
        return Err(invalid_url());
    }
    let jtds_engine = jtds_profile.id.clone();
    if let Some(picked_engine) = &picked
        && *picked_engine != jtds_engine
    {
        return Ok(ImportUrlParse::ConflictingEngine { host, url_engine: jtds_engine });
    }
    let final_engine = picked.unwrap_or(jtds_engine);
    let owner = roster.require(&final_engine)?;
    let mut spec = ConnectionSpec {
        engine: Some(final_engine),
        host,
        port,
        database: Some(db.to_string()).filter(|d| !d.is_empty()),
        ..Default::default()
    };
    let mut classifier = ImportOptionClassifier::new(Some(owner.spec()));
    if !props.is_empty() {
        match properties::parse(props, properties::Grammar::Ado) {
            Ok(pairs) if !pairs.iter().any(|(_, value)| value.starts_with('{')) => {
                for (key, value) in pairs {
                    match key.to_ascii_lowercase().as_str() {
                        "databasename" | "database" => {
                            if spec.database.is_none() && !value.is_empty() {
                                spec.database = Some(value);
                            }
                        }
                        "user" | "username" => {
                            if spec.user.is_none() && !value.is_empty() {
                                spec.user = Some(value);
                            }
                        }
                        "password" | "pwd" => {}
                        _ => classifier.absorb(key, &value),
                    }
                }
            }
            _ => {
                let count = props.split(';').filter(|segment| !segment.trim().is_empty()).count().max(1);
                classifier.add_unnamed(u32::try_from(count).unwrap_or(u32::MAX));
            }
        }
    }
    Ok(ImportUrlParse::Parsed(Box::new(ImportedConnection { spec, classifier })))
}

/// Parse credential-bearing input at the point where its connection and owner are resolved.
pub fn parse_secret_in(
    input: &culprit_model::Secret,
    picked: Option<EngineId>,
    roster: &Roster,
) -> Result<(ConnectionSpec, Option<ResolvedEngine>)> {
    parse_as_in(input.expose_secret(), picked, roster)
}

/// Recognize password syntax even when the complete connection string cannot be parsed.
pub fn has_password(input: &str, engine: Option<EngineId>) -> bool {
    has_password_syntax(input)
        || select_engine(input, engine, None).is_ok_and(|draft| {
            draft.spec.password.is_some()
                || draft
                    .options
                    .iter()
                    .any(|(key, _)| key.eq_ignore_ascii_case("password") || key.eq_ignore_ascii_case("pwd"))
        })
}

fn has_password_syntax(input: &str) -> bool {
    let input = input.trim();
    let file_path = candidate_file_connections(None).find_map(|(_, file)| (file.prefixed_path)(input));
    let address = match file_path {
        Some(path) => path.strip_prefix("//").unwrap_or(path),
        None => {
            input.split_once("://").filter(|(scheme, _)| !scheme.contains(['/', '\\'])).map_or(input, |(_, rest)| rest)
        }
    };
    let userinfo_password = address
        .split(['/', '\\', '?', '#'])
        .next()
        .and_then(|authority| authority.rsplit_once('@'))
        .is_some_and(|(userinfo, _)| userinfo.contains(':'));
    let properties = file_path.unwrap_or(input);
    userinfo_password
        || properties.match_indices('=').any(|(index, _)| {
            let key = properties[..index]
                .trim_end()
                .rsplit(|character: char| {
                    character.is_whitespace() || matches!(character, '?' | '&' | ';' | '(' | ')' | ',')
                })
                .next()
                .unwrap_or_default();
            let key = decode(key);
            key.eq_ignore_ascii_case("password") || key.eq_ignore_ascii_case("pwd")
        })
}

pub(crate) fn parse_as_in(
    input: &str,
    picked: Option<EngineId>,
    roster: &Roster,
) -> Result<(ConnectionSpec, Option<ResolvedEngine>)> {
    parse_as_with_ignored_in(input, picked, roster).map(|(spec, engine, _)| (spec, engine))
}

pub(crate) fn parse_as_with_ignored_in(
    input: &str,
    picked: Option<EngineId>,
    roster: &Roster,
) -> Result<(ConnectionSpec, Option<ResolvedEngine>, Vec<String>)> {
    let mut draft = select_engine(input, picked, Some(roster))?;
    let engine = draft.resolve_engine(roster)?;
    let (spec, ignored) = draft.complete(engine.map(|owner| owner.spec()), roster)?;
    Ok((spec, engine, ignored))
}

fn select_engine(input: &str, picked: Option<EngineId>, roster: Option<&Roster>) -> Result<ConnectionDraft> {
    let ParsedInput { syntax, spec } = read(input, roster);
    let file_choice = picked.as_ref().and_then(|id| candidate_file_connections(roster).find(|(owner, _)| *owner == id));
    match (picked, spec, file_choice) {
        (None, text, _) => text,
        (Some(engine), Ok(mut draft), _)
            if draft.spec.engine.as_ref().is_some_and(|url_engine| {
                candidate_profile(roster, &engine).is_some_and(|p| p.accepts_wire_engine(url_engine))
            }) =>
        {
            draft.spec.engine = Some(engine);
            Ok(draft)
        }
        (Some(_), text, _) if syntax == ConnectionSyntax::Explicit => text,
        (Some(_), text, Some(_)) if syntax == ConnectionSyntax::ServerProperties => text,
        (Some(_), _, Some((id, file))) => parse_file_draft(input, id, file, roster),
        (Some(engine), text, None) => text.map(|mut draft| {
            draft.spec.engine = Some(engine);
            draft
        }),
    }
}

/// Keep syntax authority even when parsing fails: a named connection or server-property string must never
/// become a literal file path merely because a different engine was selected.
fn read(input: &str, roster: Option<&Roster>) -> ParsedInput {
    let input = input.trim();
    if input.is_empty() {
        return ParsedInput {
            syntax: ConnectionSyntax::Inferred,
            spec: Err(Error::invalid(t!("engine.connstr.empty"))),
        };
    }
    let lower = input.to_ascii_lowercase();
    let explicit = |spec| ParsedInput { syntax: ConnectionSyntax::Explicit, spec };
    if let Some((id, file, path)) = candidate_file_connections(roster)
        .find_map(|(id, file)| (file.prefixed_path)(input).map(|path| (id, file, path)))
    {
        return explicit(file_draft(id, file, input, path));
    }
    let file_owner = candidate_file_connections(roster).find(|(_, file)| file.recognizes_path(input));
    if is_anchored_path(&lower) {
        return if let Some((id, file)) = file_owner {
            explicit(file_draft(id, file, input, input))
        } else {
            ParsedInput { syntax: ConnectionSyntax::Inferred, spec: parse_bare(input) }
        };
    }
    if let Some(parsed) = read_server_url(input, &lower, roster) {
        return explicit(parsed);
    }
    if input.contains("://") {
        return explicit(Err(Error::invalid(t!("engine.connstr.invalid_url"))));
    }
    if input.contains('=') {
        return read_properties(input, roster);
    }
    if let Some((id, file)) = file_owner {
        return explicit(file_draft(id, file, input, input));
    }
    ParsedInput { syntax: ConnectionSyntax::Inferred, spec: parse_bare(input) }
}

fn read_properties(input: &str, roster: Option<&Roster>) -> ParsedInput {
    if let Ok(spec) = parse_libpq(input, roster) {
        return ParsedInput { syntax: ConnectionSyntax::Explicit, spec: Ok(spec) };
    }
    if let Ok(spec) = parse_ado(input, roster) {
        return ParsedInput { syntax: ConnectionSyntax::ServerProperties, spec: Ok(spec) };
    }
    ParsedInput { syntax: ConnectionSyntax::Explicit, spec: Err(properties::invalid()) }
}

fn parse_file_draft(
    input: &str,
    id: &EngineId,
    file: &FileConnection,
    roster: Option<&Roster>,
) -> Result<ConnectionDraft> {
    let input = input.trim();
    if let Some(path) = (file.prefixed_path)(input) {
        return file_draft(id, file, input, path);
    }
    if is_anchored_path(&input.to_ascii_lowercase()) {
        return file_draft(id, file, input, input);
    }
    let ParsedInput { syntax, spec } = read(input, roster);
    if syntax != ConnectionSyntax::Inferred {
        return match spec {
            Ok(draft) if draft.spec.engine.as_ref() == Some(id) => Ok(draft),
            _ => Err(Error::invalid(culprit_model::i18n::t(file.invalid_path, &[]))),
        };
    }
    file_draft(id, file, input, input)
}

fn file_draft(id: &EngineId, file: &FileConnection, raw_input: &str, path: &str) -> Result<ConnectionDraft> {
    if path.contains('#') {
        return Err(invalid_url());
    }
    let verbatim_prefix = if path.starts_with(r"\\?\") || path.starts_with(r"\\.\") { 4 } else { 0 };
    let (file_path, query) = match path[verbatim_prefix..].split_once('?') {
        Some((before, query)) => (&path[..verbatim_prefix + before.len()], query),
        None => (path, ""),
    };
    let file_path = file_path.trim();
    if has_password_syntax(raw_input) || file_path.is_empty() || path[verbatim_prefix..].trim().is_empty() {
        return Err(Error::invalid(culprit_model::i18n::t(file.invalid_path, &[])));
    }
    let options = if query.is_empty() { Vec::new() } else { url_properties(query)? };
    Ok(ConnectionDraft {
        spec: ConnectionSpec {
            engine: Some(id.clone()),
            database: Some(file_path.to_owned()),
            auth: AuthKind::NONE,
            ..Default::default()
        },
        options,
        ignored_options: Vec::new(),
        bare_query_flags: 0,
    })
}

fn is_anchored_path(lower: &str) -> bool {
    lower.starts_with('/')
        || lower.starts_with("./")
        || lower.starts_with("../")
        || lower.starts_with("~/")
        || lower.starts_with("\\\\")
        || matches!(lower.as_bytes(), [drive, b':', b'/' | b'\\', ..] if drive.is_ascii_alphabetic())
}

fn read_server_url(input: &str, lower: &str, roster: Option<&Roster>) -> Option<Result<ConnectionDraft>> {
    for profile in candidate_profiles(roster) {
        let import = profile.connection_display();
        if let Some(prefix) =
            import.semicolon_jdbc_schemes.iter().copied().find(|scheme| lower.starts_with(&scheme.to_ascii_lowercase()))
        {
            let Some(rest) = input[prefix.len()..].strip_prefix("//") else {
                return Some(Err(Error::invalid(t!("engine.connstr.invalid_url"))));
            };
            return Some(
                parse_semicolon_jdbc(profile.id.clone(), rest)
                    .map_err(|_| Error::invalid(t!("engine.connstr.invalid_url"))),
            );
        }
        if let Some(prefix) =
            import.url_schemes.iter().copied().find(|scheme| lower.starts_with(&scheme.to_ascii_lowercase()))
        {
            let Some(rest) = input[prefix.len()..].strip_prefix("//") else {
                return Some(Err(Error::invalid(t!("engine.connstr.invalid_url"))));
            };
            return Some(
                parse_url(profile.id.clone(), rest).map_err(|_| Error::invalid(t!("engine.connstr.invalid_url"))),
            );
        }
    }
    None
}

fn decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Some(Ok(b)) = value.get(i + 1..i + 3).map(|hex| u8::from_str_radix(hex, 16))
        {
            out.push(b);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Import inspects the source's properties before normal connection parsing drops unknown keys.
pub(crate) fn source_properties(input: &str) -> Result<Vec<(String, String)>> {
    let input = input.trim();
    let lower = input.to_ascii_lowercase();
    let is_semicolon_jdbc = culprit_portable_roster::builtin_profiles().iter().any(|p| {
        let imp = p.connection_display();
        imp.semicolon_jdbc_schemes
            .iter()
            .chain(imp.jtds_jdbc_schemes)
            .any(|scheme| lower.starts_with(&scheme.to_ascii_lowercase()))
    });
    let properties = if is_semicolon_jdbc {
        if input.contains('#') {
            return Err(invalid_url());
        }
        let (_, props) = input.split_once(';').unwrap_or((input, ""));
        let parsed = properties::parse(props, properties::Grammar::Ado)?;
        if parsed.iter().any(|(_, value)| value.starts_with('{')) {
            return Err(invalid_url());
        }
        Ok(parsed)
    } else if let Some((_, address)) = input.split_once("://") {
        if address.contains('#') {
            return Err(invalid_url());
        }
        let query = address.split_once('?').map_or("", |(_, query)| query);
        return url_properties(query);
    } else if input.contains('=') {
        properties::parse(input, properties::Grammar::Libpq)
            .or_else(|_| properties::parse(input, properties::Grammar::Ado))
    } else {
        return Ok(Vec::new());
    };
    Ok(properties?.into_iter().map(|(key, value)| (key.to_owned(), value)).collect())
}

fn url_properties(query: &str) -> Result<Vec<(String, String)>> {
    let (properties, bare_flags) = url_properties_lenient(query);
    if bare_flags > 0 {
        return Err(invalid_url());
    }
    Ok(properties)
}

fn url_properties_lenient(query: &str) -> (Vec<(String, String)>, u32) {
    let mut properties = Vec::new();
    let mut bare_flags = 0u32;
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        if let Some((key, value)) = pair.split_once('=') {
            properties.push((decode(key), decode(value)));
        } else {
            bare_flags = bare_flags.saturating_add(1);
        }
    }
    (properties, bare_flags)
}

fn parse_url(engine: EngineId, rest: &str) -> Result<ConnectionDraft> {
    if rest.contains('#') {
        return Err(invalid_url());
    }
    let (main, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (authority, path) = main.split_once('/').unwrap_or((main, ""));
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    if path.contains([';', '=', '@', '#']) {
        return Err(invalid_url());
    }
    let mut spec = ConnectionSpec { engine: Some(engine), ..Default::default() };
    if let Some(userinfo) = userinfo {
        let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
        if user.contains([';', '=', '@', '#', '(', ')']) {
            return Err(invalid_url());
        }
        if !user.is_empty() {
            spec.user = Some(decode(user));
        }
        if !password.is_empty() {
            spec.password = Some(decode(password).into());
        }
    }
    let (host, port) = split_url_host_port(hostport)?;
    spec.host = host;
    spec.port = port;
    let database = decode(path.trim_matches('/'));
    if !database.is_empty() {
        spec.database = Some(database);
    }
    let (options, bare_query_flags) = url_properties_lenient(query);
    let mut draft = finish(spec, options)?;
    draft.bare_query_flags = bare_query_flags;
    Ok(draft)
}

fn parse_ado(input: &str, roster: Option<&Roster>) -> Result<ConnectionDraft> {
    let ado_owner = candidate_ado_server_owner(roster).ok_or_else(properties::invalid)?;
    let mut spec = ConnectionSpec { engine: Some(ado_owner), ..Default::default() };
    let mut looks_libpq_host = false;
    let mut options = Vec::new();
    for (key, value) in properties::parse(input, properties::Grammar::Ado)? {
        match key.to_ascii_lowercase().as_str() {
            "server" | "data source" | "address" | "addr" | "network address" => {
                let raw = value.trim_start_matches("tcp:");
                let (host, port) = split_host_port(raw, ',')?;
                spec.host = host;
                spec.port = port;
            }
            "host" => {
                looks_libpq_host = true;
                spec.host = value;
            }
            "port" => spec.port = Some(value.parse().map_err(|_| properties::invalid())?),
            "database" | "initial catalog" => spec.database = Some(value),
            "user id" | "uid" | "user" | "username" => spec.user = Some(value),
            "password" | "pwd" => spec.password = Some(value.into()),
            "dbname" | "hostaddr" => return Err(properties::invalid()),
            _ => options.push((key.to_owned(), value)),
        }
    }
    if looks_libpq_host
        && let Some(libpq_owner) =
            candidate_profiles(roster).find(|p| p.connection_display().ado_host_keyword_selects_engine)
    {
        spec.engine = Some(libpq_owner.id.clone());
    }
    finish_properties(spec, options)
}

fn parse_semicolon_jdbc(engine: EngineId, rest: &str) -> Result<ConnectionDraft> {
    if rest.contains('#') {
        return Err(invalid_url());
    }
    let (hostport, props) = rest.split_once(';').unwrap_or((rest, ""));
    let (host, port) = split_url_host_port(hostport)?;
    let mut spec = ConnectionSpec { engine: Some(engine), host, port, ..Default::default() };
    let mut options = Vec::new();
    for (key, value) in properties::parse(props, properties::Grammar::Ado)? {
        if value.starts_with('{') {
            return Err(invalid_url());
        }
        match key.to_ascii_lowercase().as_str() {
            "databasename" | "database" => spec.database = Some(value),
            "user" | "username" => spec.user = Some(value),
            "password" | "pwd" => spec.password = Some(value.into()),
            _ => options.push((key.to_owned(), value)),
        }
    }
    finish(spec, options)
}

fn parse_libpq(input: &str, roster: Option<&Roster>) -> Result<ConnectionDraft> {
    let libpq_owner = candidate_libpq_owner(roster).ok_or_else(properties::invalid)?;
    let mut spec = ConnectionSpec { engine: Some(libpq_owner), ..Default::default() };
    let mut options = Vec::new();
    for (key, value) in properties::parse(input, properties::Grammar::Libpq)? {
        if key.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return Err(properties::invalid());
        }
        match key {
            "host" | "hostaddr" => spec.host = value,
            "port" => spec.port = Some(value.parse().map_err(|_| properties::invalid())?),
            "dbname" => spec.database = Some(value),
            "user" => spec.user = Some(value),
            "password" => spec.password = Some(value.into()),
            "server" | "database" | "uid" | "pwd" | "username" => return Err(properties::invalid()),
            _ => options.push((key.to_owned(), value)),
        }
    }
    finish_properties(spec, options)
}

fn finish_properties(spec: ConnectionSpec, options: Vec<(String, String)>) -> Result<ConnectionDraft> {
    if spec.host.chars().any(char::is_whitespace) || spec.host.contains(['=', ';', '@']) {
        return Err(properties::invalid());
    }
    finish(spec, options)
}

fn parse_bare(input: &str) -> Result<ConnectionDraft> {
    if input.contains(['@', ';', '?', '#']) {
        return Err(invalid_url());
    }
    let (hostport, database) = input.split_once('/').unwrap_or((input, ""));
    let (host, port) = split_host_port(hostport, if hostport.contains(',') { ',' } else { ':' })?;
    if host.chars().any(char::is_whitespace) || host.contains(['(', ')']) {
        return Err(invalid_url());
    }
    let spec = ConnectionSpec {
        host,
        port,
        database: (!database.is_empty()).then(|| database.to_string()),
        ..Default::default()
    };
    finish(spec, Vec::new())
}

fn guess_engine(host: &str, port: Option<u16>, roster: &Roster) -> Option<EngineId> {
    let lower = host.to_ascii_lowercase();
    let cloud_matches: Vec<_> =
        candidate_profiles(Some(roster)).filter(|p| p.matches_inferred_cloud_host(host)).collect();
    if let Some(profile) = cloud_matches
        .iter()
        .copied()
        .find(|p| lower.contains(p.id.as_str()))
        .or_else(|| (cloud_matches.len() == 1).then(|| cloud_matches[0]))
    {
        return Some(profile.id.clone());
    }
    let token_matches: Vec<_> = candidate_profiles(Some(roster))
        .filter(|p| p.connection_display().inferred_host_tokens.iter().any(|token| lower.contains(token)))
        .collect();
    if let Some(profile) = token_matches
        .iter()
        .copied()
        .find(|p| lower.contains(p.id.as_str()))
        .or_else(|| (token_matches.len() == 1).then(|| token_matches[0]))
    {
        return Some(profile.id.clone());
    }

    // A port shared by multiple installed profiles cannot identify a database engine.
    let port = port?;
    let mut candidates = roster.engines().filter(|engine| engine.spec().default_port() == Some(port));
    let owner = candidates.next()?;
    candidates.next().is_none().then(|| owner.id())
}

fn invalid_url() -> Error {
    Error::invalid(t!("engine.connstr.invalid_url"))
}

fn split_url_host_port(raw: &str) -> Result<(String, Option<u16>)> {
    if raw.chars().any(char::is_whitespace) || raw.contains(['(', ')', '=', ';', '@', '%', '/', '\\', '#', ',']) {
        return Err(invalid_url());
    }
    split_host_port(raw, ':')
}

fn split_host_port(raw: &str, separator: char) -> Result<(String, Option<u16>)> {
    let raw = raw.trim();
    if let Some(stripped) = raw.strip_prefix('[') {
        let (host, rest) =
            stripped.split_once(']').ok_or_else(|| Error::invalid(t!("engine.connstr.unclosed_ipv6")))?;
        let port = if rest.is_empty() {
            None
        } else {
            let port = rest.strip_prefix(separator).ok_or_else(invalid_url)?;
            Some(parse_port(port)?)
        };
        return Ok((host.to_string(), port));
    }
    match raw.rsplit_once(separator) {
        Some((host, port)) => {
            let port = parse_port(port)?;
            Ok((host.trim().to_string(), Some(port)))
        }
        None => Ok((raw.to_string(), None)),
    }
}

fn parse_port(port: &str) -> Result<u16> {
    port.trim().parse().map_err(|_| Error::invalid(t!("engine.connstr.bad_port")))
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SecuritySlot {
    Authentication,
    Mode,
    Ca,
    TrustCertificate,
    Hostname,
}

fn matches_declared_option(key: &str, primary: &str, aliases: &[String]) -> bool {
    key.eq_ignore_ascii_case(primary) || aliases.iter().any(|alias| key.eq_ignore_ascii_case(alias))
}

fn security_slot(
    key: &str,
    profile: Option<&culprit_model::Profile>,
    security: Option<&culprit_model::connection_security::ConnectionSecuritySpec>,
) -> Option<SecuritySlot> {
    if profile.is_some_and(|profile| profile.accepts_entra_selector(key)) {
        return Some(SecuritySlot::Authentication);
    }
    let security = security?;
    if matches_declared_option(key, &security.mode_option, &security.mode_aliases) {
        Some(SecuritySlot::Mode)
    } else if matches_declared_option(key, &security.ca_option, &security.ca_aliases) {
        Some(SecuritySlot::Ca)
    } else if security.trust_certificate_option.as_deref().is_some_and(|opt| key.eq_ignore_ascii_case(opt)) {
        Some(SecuritySlot::TrustCertificate)
    } else if security.hostname_option.as_deref().is_some_and(|opt| key.eq_ignore_ascii_case(opt)) {
        Some(SecuritySlot::Hostname)
    } else {
        None
    }
}

fn slot_option_name(
    slot: SecuritySlot,
    security: Option<&culprit_model::connection_security::ConnectionSecuritySpec>,
) -> &str {
    match slot {
        SecuritySlot::Authentication => culprit_model::auth_kind::ENTRA_CONNECTION_AUTH_OPTION,
        SecuritySlot::Mode => security.map_or("", |s| s.mode_option.as_str()),
        SecuritySlot::Ca => security.map_or("", |s| s.ca_option.as_str()),
        SecuritySlot::TrustCertificate => security.and_then(|s| s.trust_certificate_option.as_deref()).unwrap_or(""),
        SecuritySlot::Hostname => security.and_then(|s| s.hostname_option.as_deref()).unwrap_or(""),
    }
}

fn matched_mode_option_name<'a>(
    key: &str,
    security: &'a culprit_model::connection_security::ConnectionSecuritySpec,
) -> &'a str {
    if key.eq_ignore_ascii_case(&security.mode_option) {
        security.mode_option.as_str()
    } else {
        security
            .mode_aliases
            .iter()
            .find(|alias| key.eq_ignore_ascii_case(alias))
            .map_or(security.mode_option.as_str(), String::as_str)
    }
}

fn parse_auth_selector(profile: Option<&culprit_model::Profile>, value: &str) -> Option<(&'static str, AuthKind)> {
    let (canonical, kind) = profile?.parse_connection_auth_selector(value)?;
    Some((canonical, AuthKind::parse(kind).ok()?))
}

fn validate_security_value(
    slot: SecuritySlot,
    key: &str,
    option: &str,
    value: &str,
    profile: Option<&culprit_model::Profile>,
    security: Option<&culprit_model::connection_security::ConnectionSecuritySpec>,
) -> Result<()> {
    match slot {
        SecuritySlot::TrustCertificate => {
            if culprit_protocol::connection::parse_bool_flag(value).is_none() {
                return Err(culprit_protocol::connection::invalid_flag_option(option));
            }
        }
        SecuritySlot::Mode => {
            let mode_option = security.map_or(option, |s| matched_mode_option_name(key, s));
            if value.trim().is_empty() {
                return Err(match security {
                    Some(security) => culprit_protocol::connection::unknown_raw_mode(security, mode_option),
                    None => culprit_protocol::connection::invalid_option_value(option),
                });
            }
            if let Some(security) = security
                && security.raw_mode(value).is_none()
            {
                return Err(culprit_protocol::connection::unknown_raw_mode(security, mode_option));
            }
        }
        SecuritySlot::Ca | SecuritySlot::Hostname => {
            if value.trim().is_empty() {
                return Err(culprit_protocol::connection::invalid_option_value(option));
            }
        }
        SecuritySlot::Authentication => {
            if parse_auth_selector(profile, value).is_none() {
                return Err(culprit_protocol::connection::invalid_option_value(option));
            }
        }
    }
    Ok(())
}

fn security_values_agree(
    slot: SecuritySlot,
    existing: &str,
    value: &str,
    profile: Option<&culprit_model::Profile>,
    security: Option<&culprit_model::connection_security::ConnectionSecuritySpec>,
) -> bool {
    match slot {
        SecuritySlot::Authentication => parse_auth_selector(profile, existing)
            .zip(parse_auth_selector(profile, value))
            .is_some_and(|((left_mode, _), (right_mode, _))| left_mode == right_mode),
        SecuritySlot::Hostname => !existing.trim().is_empty() && existing.trim().eq_ignore_ascii_case(value.trim()),
        SecuritySlot::Mode => {
            if existing.trim().is_empty() || value.trim().is_empty() {
                return false;
            }
            match security {
                Some(security) => matches!(
                    (security.raw_mode(existing), security.raw_mode(value)),
                    (Some(left), Some(right)) if left.value == right.value
                ),
                None => existing.trim().eq_ignore_ascii_case(value.trim()),
            }
        }
        SecuritySlot::TrustCertificate => culprit_protocol::connection::parse_bool_flag(existing)
            .is_some_and(|left| culprit_protocol::connection::parse_bool_flag(value) == Some(left)),
        SecuritySlot::Ca => {
            !existing.trim().is_empty()
                && !value.trim().is_empty()
                && (existing == value || security.is_some_and(|s| s.is_system_ca(existing) && s.is_system_ca(value)))
        }
    }
}

fn validate_and_classify_options(
    options: &[(String, String)],
    profile: Option<&culprit_model::Profile>,
    security: Option<&culprit_model::connection_security::ConnectionSecuritySpec>,
) -> Result<()> {
    let mut seen: std::collections::BTreeMap<SecuritySlot, &str> = std::collections::BTreeMap::new();
    let mut seen_honoured: std::collections::BTreeMap<&'static str, &str> = std::collections::BTreeMap::new();
    for (key, value) in options {
        if let Some(slot) = security_slot(key, profile, security) {
            let option = slot_option_name(slot, security);
            validate_security_value(slot, key, option, value, profile, security)?;
            if let Some(&existing) = seen.get(&slot) {
                if !security_values_agree(slot, existing, value, profile, security) {
                    return Err(Error::invalid(culprit_model::message!(
                        "core.connection_security.conflicting_option",
                        option = option
                    )));
                }
            } else {
                seen.insert(slot, value.as_str());
            }
            continue;
        }
        if let Some(profile) = profile {
            if let Some(canonical) = profile.auth_option(key).or_else(|| profile.connection_option(key)) {
                if value.trim().is_empty() {
                    return Err(culprit_protocol::connection::invalid_option_value(canonical));
                }
                if let Some(&existing) = seen_honoured.get(canonical) {
                    if existing.trim() != value.trim() {
                        return Err(Error::invalid(culprit_model::message!(
                            "core.connection_security.conflicting_option",
                            option = canonical
                        )));
                    }
                } else {
                    seen_honoured.insert(canonical, value.as_str());
                }
                continue;
            }
            if profile.is_ignored_connection_option(key) {
                continue;
            }
        }
        return Err(culprit_protocol::connection::unknown_option_error(key));
    }
    Ok(())
}

fn absorb_option(
    spec: &mut ConnectionSpec,
    ignored_options: &mut Vec<String>,
    key: &str,
    value: &str,
    profile: Option<&culprit_model::Profile>,
    security: Option<&culprit_model::connection_security::ConnectionSecuritySpec>,
) {
    if let Some(slot) = security_slot(key, profile, security) {
        match slot {
            SecuritySlot::Authentication => {
                if let Some((_, auth)) = parse_auth_selector(profile, value) {
                    spec.auth = auth;
                }
            }
            SecuritySlot::Mode => {
                if let Some(security) = security {
                    spec.options.entry(security.mode_option.clone()).or_insert_with(|| value.to_string());
                }
            }
            SecuritySlot::Ca => {
                if let Some(security) = security {
                    spec.options.entry(security.ca_option.clone()).or_insert_with(|| value.to_string());
                }
            }
            SecuritySlot::TrustCertificate => {
                if let Some(target) = security.and_then(|s| s.trust_certificate_option.as_ref()) {
                    spec.options.entry(target.clone()).or_insert_with(|| value.to_string());
                }
            }
            SecuritySlot::Hostname => {
                if let Some(target) = security.and_then(|s| s.hostname_option.as_ref()) {
                    spec.options.entry(target.clone()).or_insert_with(|| value.to_string());
                }
            }
        }
        return;
    }
    if let Some(profile) = profile {
        if let Some(canonical) = profile.connection_option(key).or_else(|| profile.auth_option(key)) {
            spec.options.entry(canonical.into()).or_insert_with(|| value.trim().to_owned());
        } else if profile.is_ignored_connection_option(key)
            && !ignored_options.iter().any(|existing| existing.eq_ignore_ascii_case(key))
        {
            ignored_options.push(key.to_owned());
        }
    }
}

fn finish(spec: ConnectionSpec, options: Vec<(String, String)>) -> Result<ConnectionDraft> {
    if spec.host.is_empty() {
        return Err(Error::invalid(t!("engine.connstr.no_host")));
    }
    Ok(ConnectionDraft { spec, options, ignored_options: Vec::new(), bare_query_flags: 0 })
}

/// A display form with no secrets, used in lists and error messages.
pub fn describe(spec: &ConnectionSpec) -> String {
    describe_in(spec, spec.engine.as_ref().and_then(profile_for_id).is_some_and(culprit_model::Profile::is_file_engine))
}

pub(crate) fn describe_in(spec: &ConnectionSpec, file: bool) -> String {
    if file {
        return spec.database.clone().unwrap_or_default();
    }
    let mut out = String::new();
    if let Some(user) = &spec.user {
        out.push_str(user);
        out.push('@');
    }
    out.push_str(&spec.host);
    if let Some(port) = spec.port {
        out.push(':');
        out.push_str(&port.to_string());
    }
    if let Some(db) = &spec.database {
        out.push('/');
        out.push_str(db);
    }
    out
}

#[cfg(test)]
fn parse_sqlite(input: &str) -> Result<ConnectionSpec> {
    let roster = crate::fixture_admission::fixture_roster();
    let owner = roster.require(&culprit_portable_roster::engine_ids::SQLITE)?;
    parse_file_draft(input, &owner.id(), owner.spec().connection.connect.file.unwrap(), Some(roster))?
        .complete(Some(owner.spec()), roster)
        .map(|(spec, _)| spec)
}

#[cfg(test)]
fn parse_fixture(input: &str) -> Result<ConnectionSpec> {
    parse_as_in(input, None, crate::fixture_admission::fixture_roster()).map(|(spec, _)| spec)
}

#[cfg(test)]
mod tests {
    use culprit_model::{AuthKind, t};
    use culprit_portable_roster::engine_ids;

    use crate::fixture_admission::fixture_roster;

    use super::*;

    #[cfg(feature = "clickhouse")]
    #[test]
    fn ado_clickhouse_pick_retains_and_validates_endpoint_labels() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::CLICKHOUSE]).unwrap();
        let parse = |labels| {
            parse_as_in(
                &format!("Server=db.example.test;Database=orders;CulpritEndpoints={labels}"),
                Some(engine_ids::CLICKHOUSE),
                &roster,
            )
            .unwrap()
            .0
        };
        let open = |spec| {
            culprit_clickhouse_provider::ClickHouseProvider::new_in(
                spec,
                roster.require(&engine_ids::CLICKHOUSE).unwrap(),
                None,
            )
        };
        let valid = parse("site-a");
        assert_eq!(valid.host, "db.example.test");
        assert_eq!(valid.option("culprit_endpoints"), Some("site-a"));
        assert!(open(&valid).is_ok());
        let invalid = parse("site-a,");
        assert_eq!(invalid.option("culprit_endpoints"), Some("site-a,"));
        let error = open(&invalid).err().unwrap();
        assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
        assert_eq!(error.message, t!("provider.clickhouse.endpoint_labels"));
    }

    #[test]
    fn scoped_options_use_the_final_engine_after_structural_validation() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES, engine_ids::YUGABYTE]).unwrap();
        let option = culprit_postgres_portable::TIMESCALE_FRESHNESS_OPTION;
        let (ado, owner) =
            parse_as_in("Host=db.example.test;Port=5432;Database=orders;CulpritAggregateFreshness=1", None, &roster)
                .unwrap();
        assert_eq!(owner.unwrap().id(), engine_ids::POSTGRES);
        assert_eq!(ado.option(option), Some("1"));

        let ysql_err = parse_as_in(
            "postgres://db.example.test/orders?culprit_aggregate_freshness=CANARY_FRESHNESS_VAL",
            Some(engine_ids::YUGABYTE),
            &roster,
        )
        .err()
        .expect("YugabyteDB must refuse undeclared PostgreSQL-only option");
        assert_eq!(ysql_err.code, culprit_model::error::ErrorCode::InvalidInput);
        let ysql_err_json = serde_json::to_string(&ysql_err).unwrap();
        assert!(ysql_err_json.contains(option), "{ysql_err_json}");
        assert!(!ysql_err_json.contains("CANARY_FRESHNESS_VAL"), "{ysql_err_json}");

        let (ysql, owner) =
            parse_as_in("postgres://db.example.test/orders", Some(engine_ids::YUGABYTE), &roster).unwrap();
        assert_eq!(owner.unwrap().id(), engine_ids::YUGABYTE);
        assert_eq!(ysql.option(option), None);

        let invalid = "postgres:///orders?culprit_aggregate_freshness=1";
        let error = parse_as_in(invalid, None, &culprit_portable_roster::builtin_subset(&[]).unwrap()).err().unwrap();
        assert_eq!(error.message, t!("engine.connstr.invalid_url"));
    }

    fn assert_property_credentials(input: &str, password: &str) {
        let roster = culprit_portable_roster::builtin_subset(&[
            engine_ids::MSSQL,
            engine_ids::POSTGRES,
            engine_ids::YUGABYTE,
            engine_ids::MYSQL,
            engine_ids::SQLITE,
        ])
        .unwrap();
        for picked in [
            None,
            Some(engine_ids::MSSQL),
            Some(engine_ids::POSTGRES),
            Some(engine_ids::MYSQL),
            Some(engine_ids::SQLITE),
            Some(engine_ids::YUGABYTE),
        ] {
            let spec = parse_as_in(input, picked.clone(), &roster).unwrap().0;
            assert_eq!(spec.password.as_ref().map(culprit_model::Secret::expose_secret), Some(password));
            let preview =
                crate::connection::parse_connection_for_roster(input, picked, false, fixture_roster()).unwrap();
            assert!(preview.has_password);
            let shown = serde_json::to_string(&preview).unwrap();
            assert!(!shown.contains("credential_owned_42"));
            assert!(!describe(&spec).contains("credential_owned_42"));
        }
        assert!(parse_sqlite(input).is_err());
    }

    #[test]
    fn complete_property_grammars_keep_semicolons_quotes_and_escapes_in_the_password_owner() {
        for (input, password) in [
            ("host=db.example dbname=shop user=app password=credential_owned_42;tail", "credential_owned_42;tail"),
            ("password=credential_owned_42;tail host=db.example dbname=shop user=app", "credential_owned_42;tail"),
            (
                r"host = db.example password = 'credential_owned_42; space\'quote\\slash' dbname=shop user=app",
                r"credential_owned_42; space'quote\slash",
            ),
            (
                r"host=db.example password=credential_owned_42\ with\ spaces\\slash dbname=shop user=app",
                r"credential_owned_42 with spaces\slash",
            ),
            (
                r#"Server=db.example;Database=shop;User ID=app;Password="credential_owned_42; double""quote\slash"  "#,
                "credential_owned_42; double\"quote\\slash",
            ),
            (
                r"Pwd='credential_owned_42; single''quote\slash';Server=db.example;Database=shop;Uid=app;",
                r"credential_owned_42; single'quote\slash",
            ),
        ] {
            assert_property_credentials(input, password);
        }
    }

    #[test]
    fn property_values_preserve_quoted_names_and_both_native_separator_grammars() {
        let postgres =
            parse_fixture("host='db.example' user='app user' dbname='shop;scope password=public_name' password='credential_owned_42' ").unwrap();
        assert_eq!(postgres.engine, Some(engine_ids::POSTGRES));
        assert_eq!(postgres.host, "db.example");
        assert_eq!(postgres.user.as_deref(), Some("app user"));
        assert_eq!(postgres.database.as_deref(), Some("shop;scope password=public_name"));
        let ado = parse_fixture("Data Source='db.example,1433';Initial Catalog='shop;scope password=public_name';User ID='app user';Password='credential_owned_42';").unwrap();
        assert_eq!(ado.engine, Some(engine_ids::MSSQL));
        assert_eq!(ado.host, "db.example");
        assert_eq!(ado.port, Some(1433));
        assert_eq!(ado.user.as_deref(), postgres.user.as_deref());
        assert_eq!(ado.database.as_deref(), postgres.database.as_deref());
        assert_eq!(
            ado.password.as_ref().map(culprit_model::Secret::expose_secret),
            postgres.password.as_ref().map(culprit_model::Secret::expose_secret)
        );
    }

    #[test]
    fn escaped_libpq_public_values_retain_literal_ownership_without_authorizing_later_raw_assignments() {
        for (value, expected) in [
            (r"my\ data\=store", "my data=store"),
            (r"my\ data=store", "my data=store"),
            ("'my data=store'", "my data=store"),
            (r"my\;data=store", "my;data=store"),
            ("'my;data=store'", "my;data=store"),
        ] {
            let input = format!("host=db dbname={value} user=app password=credential_owned_42");
            let spec = parse_fixture(&input).unwrap();
            assert_eq!(spec.database.as_deref(), Some(expected));
            assert_eq!(spec.host, "db");
            assert_eq!(spec.user.as_deref(), Some("app"));
            assert_property_credentials(&input, "credential_owned_42");
        }
    }

    #[test]
    fn malformed_mixed_or_unclosed_properties_refuse_before_any_raw_fragment_can_be_displayed() {
        for input in [
            "Host=db.example user=app password=credential_owned_42;tail",
            "host=db.example; dbname=shop user=app password=credential_owned_42",
            "host=db.example password='credential_owned_42",
            "Server=db.example;Password=\"credential_owned_42\"tail;Database=shop",
            "Server=db.example Password=credential_owned_42",
            "Server=db.example;Database=shop password = credential_owned_42",
            "host=db.example user=app;password=credential_owned_42",
            r"host=db.example user=a\pp;password=credential_owned_42",
            r"host=db.example user=app\x;password=credential_owned_42",
            r"host=db.example dbname=my\ data;password=credential_owned_42",
            "Password=credential_owned_42;host=db.example dbname=shop",
            "host=db.example password=credential_owned_42\\",
            "Server=db.example;Password='credential_owned_42''unterminated",
            "Server=db.example,credential_owned_42;Password=other",
        ] {
            for picked in [
                None,
                Some(engine_ids::MSSQL),
                Some(engine_ids::POSTGRES),
                Some(engine_ids::MYSQL),
                Some(engine_ids::SQLITE),
                Some(engine_ids::YUGABYTE),
            ] {
                let error =
                    crate::connection::parse_connection_for_roster(input, picked, false, fixture_roster()).unwrap_err();
                assert_eq!(error.message, t!("engine.connstr.invalid_properties"));
                assert!(!serde_json::to_string(&error).unwrap().contains("credential_owned_42"));
            }
            let error = parse_sqlite(input).err().expect("connection refused");
            assert!(!serde_json::to_string(&error).unwrap().contains("credential_owned_42"));
        }
    }

    #[test]
    fn sqlite_files() {
        let s = parse_fixture("sqlite:///Users/me/app.db").unwrap();
        assert_eq!((s.engine, s.database.as_deref()), (Some(engine_ids::SQLITE), Some("/Users/me/app.db")));
        assert_eq!(parse_fixture("./data/app.sqlite3").unwrap().engine, Some(engine_ids::SQLITE));
        // DBeaver and DataGrip write the JDBC form.
        assert_eq!(parse_fixture("jdbc:sqlite:/data/app.db").unwrap().database.as_deref(), Some("/data/app.db"));
        // Any name, when the person says it's SQLite.
        assert_eq!(parse_sqlite("db/production").unwrap().database.as_deref(), Some("db/production"));
        assert_eq!(parse_fixture("~/shop.db").unwrap().database.as_deref(), Some("~/shop.db"));
        assert_eq!(describe(&parse_fixture("sqlite:app.db").unwrap()), "app.db");
        // A host that happens to end in .db is still a host when it has a port or a scheme.
        assert_ne!(parse_fixture("postgres://reports.db:5432/x").unwrap().engine, Some(engine_ids::SQLITE));
        // Windows canonicalized extended-length paths carry a literal `\\?\` prefix that is not a URL query.
        for (input, expected) in [
            (r"sqlite://\\?\C:\Temp\empty.sqlite", r"\\?\C:\Temp\empty.sqlite"),
            (r"\\?\C:\Temp\orders.db", r"\\?\C:\Temp\orders.db"),
            (r"sqlite://\\?\UNC\files\share\shop.sqlite3", r"\\?\UNC\files\share\shop.sqlite3"),
        ] {
            let parsed = parse_fixture(input).unwrap();
            assert_eq!((parsed.engine, parsed.database.as_deref()), (Some(engine_ids::SQLITE), Some(expected)));
        }
        assert!(parse_fixture(r"sqlite://\\?\").is_err());
    }

    #[test]
    fn server_properties_keep_credentials_out_of_file_paths_even_with_a_sqlite_pick() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL, engine_ids::POSTGRES]).unwrap();
        for extension in [".db", ".Db", ".db3", ".sqlite", ".sqlite3"] {
            let password = format!("credential_not_a_file{extension}");
            for (input, engine) in [
                (
                    format!("host=server.example port=5432 dbname=shop user=app password={password}"),
                    engine_ids::POSTGRES,
                ),
                (format!("Server=server.example;Database=shop;User ID=app;Password={password}"), engine_ids::MSSQL),
            ] {
                for picked in [None, Some(engine_ids::SQLITE)] {
                    let spec = parse_as_in(&input, picked.clone(), &roster).unwrap().0;
                    assert_eq!(spec.engine, Some(engine.clone()));
                    assert_eq!(
                        spec.password.as_ref().map(culprit_model::Secret::expose_secret),
                        Some(password.as_str())
                    );
                    assert!(!describe(&spec).contains(&password));
                    let preview =
                        crate::connection::parse_connection_for_roster(&input, picked, false, fixture_roster())
                            .unwrap();
                    assert!(preview.has_password);
                    assert!(!serde_json::to_string(&preview).unwrap().contains(&password));
                }
                assert!(parse_sqlite(&input).is_err(), "the file-only API must reject server properties");
            }
        }
    }

    #[test]
    fn malformed_server_syntax_never_falls_back_to_a_literal_database_file() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap();
        for input in [
            "postgres://app:credential_not_a_file@server.example:invalid/shop",
            "postgres://app:credential_not_a_file/not-encoded@server.example/shop",
            "postgres:/app:credential_not_a_file@server.example/shop",
            "postgres:app:credential_not_a_file@server.example",
            "jdbc:mysql:/app:credential_not_a_file@server.example/shop",
            "Server=;Password=credential_not_a_file.db",
            "password=credential_not_a_file.db",
            "unknown://app:credential_not_a_file@server.example/shop",
        ] {
            for result in [
                parse_as_in(input, None, &roster).map(|(spec, _)| spec),
                parse_as_in(input, Some(engine_ids::SQLITE), &roster).map(|(spec, _)| spec),
                parse_sqlite(input),
            ] {
                let error = result.err().expect("connection refused");
                assert!(!serde_json::to_string(&error).unwrap().contains("credential_not_a_file"));
            }
        }
        for path in [
            "./data/user=tenant.db",
            "../user=tenant.sqlite",
            "/var/data/user=tenant.db",
            "C:\\data\\user=tenant.db",
            "\\\\server\\files\\user=tenant.db",
        ] {
            let spec = parse_fixture(path).unwrap();
            assert_eq!(spec.engine, Some(engine_ids::SQLITE));
            assert_eq!(spec.database.as_deref(), Some(path));
        }
        for path in
            ["./data/user=tenant", "/var/data/user=tenant", "C:\\data\\user=tenant", "\\\\server\\files\\user=tenant"]
        {
            for input in [path.to_owned(), format!("file:{path}")] {
                for spec in
                    [parse_as_in(&input, Some(engine_ids::SQLITE), &roster).unwrap().0, parse_sqlite(&input).unwrap()]
                {
                    assert_eq!(spec.engine, Some(engine_ids::SQLITE));
                    assert_eq!(spec.database.as_deref(), Some(path));
                }
            }
        }
    }

    #[test]
    fn the_engine_picked_settles_only_what_the_text_leaves_open() {
        let roster =
            culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES, engine_ids::MYSQL, engine_ids::SQLITE])
                .unwrap();
        // A bare host on a port no engine owns, and an ADO.NET string, which three engines' drivers read.
        assert_eq!(
            parse_as_in("db.internal:6000/shop", Some(engine_ids::POSTGRES), &roster).unwrap().0.engine,
            Some(engine_ids::POSTGRES)
        );
        let mysql = parse_as_in(
            "Server=db.internal;Port=3306;Database=shop;Uid=app;Pwd=secret",
            Some(engine_ids::MYSQL),
            &roster,
        )
        .unwrap()
        .0;
        assert_eq!(mysql.engine, Some(engine_ids::MYSQL));
        assert_eq!((mysql.user.as_deref(), mysql.database.as_deref()), (Some("app"), Some("shop")));
        // A guess from the port gives way to the pick.
        assert_eq!(
            parse_as_in("db.internal:1433/shop", Some(engine_ids::POSTGRES), &roster).unwrap().0.engine,
            Some(engine_ids::POSTGRES)
        );
        // What names its engine keeps it, whatever was picked.
        assert_eq!(
            parse_as_in("postgres://app@h:5432/db", Some(engine_ids::MSSQL), &roster).unwrap().0.engine,
            Some(engine_ids::POSTGRES)
        );
        assert_eq!(
            parse_as_in("host=h dbname=app", Some(engine_ids::MYSQL), &roster).unwrap().0.engine,
            Some(engine_ids::POSTGRES)
        );
        assert_eq!(
            parse_as_in("~/shop.db", Some(engine_ids::MSSQL), &roster).unwrap().0.engine,
            Some(engine_ids::SQLITE)
        );
        assert_eq!(
            parse_as_in("mysql://app@h/db", Some(engine_ids::SQLITE), &roster).unwrap().0.engine,
            Some(engine_ids::MYSQL)
        );
        // Picked SQLite, any path is the file.
        for path in ["db/production", "/var/lib/app/data", "C:\\data\\app", "my data/app"] {
            let s = parse_as_in(path, Some(engine_ids::SQLITE), &roster).unwrap().0;
            assert_eq!((s.engine, s.database.as_deref()), (Some(engine_ids::SQLITE), Some(path)));
        }
        // Nothing picked: as before.
        assert_eq!(parse_as_in("db.internal:6000/shop", None, &roster).unwrap().0.engine, None);
    }

    #[test]
    fn postgres_url() {
        let s = parse_fixture("postgres://app:p%40ss@db.example.com:6432/orders?sslmode=require").unwrap();
        assert_eq!(s.engine, Some(engine_ids::POSTGRES));
        assert_eq!(s.host, "db.example.com");
        assert_eq!(s.port, Some(6432));
        assert_eq!(s.user.as_deref(), Some("app"));
        assert_eq!(s.password.as_ref().map(culprit_model::Secret::expose_secret), Some("p@ss"));
        assert_eq!(s.database.as_deref(), Some("orders"));
        assert_eq!(s.option("sslmode"), Some("require"));
    }

    #[test]
    fn ado_azure_with_entra() {
        let s = parse_fixture("Server=tcp:shop-staging.database.windows.net,1433;Initial Catalog=shop;Authentication=Active Directory Default;Encrypt=True").unwrap();
        assert_eq!(s.engine, Some(engine_ids::MSSQL));
        assert_eq!(s.host, "shop-staging.database.windows.net");
        assert_eq!(s.port, Some(1433));
        assert_eq!(s.database.as_deref(), Some("shop"));
        assert_eq!(s.auth, AuthKind::ENTRA);
        assert_eq!(culprit_protocol::connection::resolve_flag_option(&s, &["encrypt"]).unwrap(), Some(true));
    }

    #[test]
    fn mssql_url_and_jdbc() {
        let s =
            parse_fixture("mssql://sa:secret@127.0.0.1:14333/shop?encrypt=false&trustServerCertificate=true").unwrap();
        assert_eq!(s.engine, Some(engine_ids::MSSQL));
        assert_eq!(
            culprit_protocol::connection::resolve_flag_option(&s, &["trustServerCertificate"]).unwrap(),
            Some(true)
        );
        assert_eq!(culprit_protocol::connection::resolve_flag_option(&s, &["encrypt"]).unwrap(), Some(false));
        let j = parse_fixture("jdbc:sqlserver://host:1433;databaseName=app;encrypt=true").unwrap();
        assert_eq!(j.database.as_deref(), Some("app"));
        assert_eq!(j.port, Some(1433));
    }

    #[test]
    fn bare_default_ports_use_the_same_admitted_owner_for_paste_and_import() {
        let roster = culprit_portable_roster::builtin_roster();
        for (port, id) in [
            (1433, engine_ids::MSSQL),
            (5432, engine_ids::POSTGRES),
            (3306, engine_ids::MYSQL),
            (5433, engine_ids::YUGABYTE),
            (8443, engine_ids::CLICKHOUSE),
        ] {
            let input = format!("orders.example:{port}/store");
            let (spec, owner) = parse_as_in(&input, None, &roster).unwrap();
            assert_eq!(owner.unwrap().id(), id);
            assert_eq!(spec.engine.as_ref(), Some(&id));
            assert_eq!(spec.port, Some(port));
            let ImportUrlParse::Parsed(import) = parse_for_import_as(&input, None, &roster).unwrap() else {
                panic!("a bare endpoint has no conflicting scheme");
            };
            assert_eq!(import.spec.engine, spec.engine);
        }
    }

    #[test]
    fn bare_port_inference_needs_one_matching_profile_and_respects_host_and_selection() {
        let postgres = culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap().spec();
        static OTHER: EngineId = EngineId::from_static("other");
        let other: &'static culprit_model::Profile =
            Box::leak(Box::new(culprit_model::Profile { id: &OTHER, ..*postgres }));
        let single = Roster::new([other], &[]).unwrap();
        assert_eq!(parse_with_roster("orders.example:5432", &single).unwrap().engine, Some(OTHER.clone()));
        for input in ["orders.example", "orders.example:5433", "orders.example:6000"] {
            assert_eq!(parse_with_roster(input, &single).unwrap().engine, None);
        }

        for profiles in [[postgres, other], [other, postgres]] {
            let ambiguous = Roster::new(profiles, &[]).unwrap();
            assert!(parse_with_roster("orders.example:5432", &ambiguous).unwrap().engine.is_none());
            assert_eq!(
                parse_with_roster("orders.POSTGRES.example:5432", &ambiguous).unwrap().engine,
                Some(engine_ids::POSTGRES)
            );
            let picked = parse_as_in("orders.postgres.example:5432", Some(OTHER.clone()), &ambiguous).unwrap();
            assert_eq!(picked.0.engine, Some(OTHER.clone()));
            assert_eq!(picked.1.unwrap().id(), OTHER);
        }
    }

    #[test]
    fn known_host_names_take_precedence_over_a_port_guess() {
        let roster = culprit_portable_roster::builtin_roster();
        for (host, engine) in [
            ("orders.database.windows.net:5432", engine_ids::MSSQL),
            ("orders.POSTGRES.example:8443", engine_ids::POSTGRES),
            ("orders.mysql.database.azure.com:5433", engine_ids::MYSQL),
        ] {
            assert_eq!(parse_with_roster(host, &roster).unwrap().engine, Some(engine));
        }
    }

    #[test]
    fn libpq_and_bare() {
        let s = parse_fixture("host=localhost port=5432 dbname=app user=me sslmode=disable").unwrap();
        assert_eq!(s.engine, Some(engine_ids::POSTGRES));
        assert_eq!(s.database.as_deref(), Some("app"));
        let b = parse_fixture("myserver.database.windows.net/shop").unwrap();
        assert_eq!(b.engine, Some(engine_ids::MSSQL));
        assert_eq!(b.auth, AuthKind::ENTRA);
        assert!(parse_fixture("").is_err());
    }

    #[test]
    fn percent_signs_before_multibyte_characters_never_panic() {
        let s = parse_fixture("postgres://app:p%aé%20x@h:5432/db").unwrap();
        assert_eq!(s.password.as_ref().map(culprit_model::Secret::expose_secret), Some("p%aé x"));
    }

    #[test]
    fn mysql_urls() {
        let s = parse_fixture("mysql://app:secret@db.example.com:3307/shop?ssl-mode=REQUIRED").unwrap();
        assert_eq!(s.engine, Some(engine_ids::MYSQL));
        assert_eq!(s.port, Some(3307));
        assert_eq!(s.database.as_deref(), Some("shop"));
        assert_eq!(parse_fixture("db.example.com:3306/shop").unwrap().engine, Some(engine_ids::MYSQL));
    }

    #[test]
    fn sql_server_certificate_options_survive_pasted_urls() {
        let spec = parse_fixture("mssql://reader@db.example/orders?encrypt=strict&trustServerCertificateCA=%2Ftmp%2Fcompany.pem&hostNameInCertificate=db.internal").unwrap();
        assert_eq!(spec.option("trustServerCertificateCA"), Some("/tmp/company.pem"));
        assert_eq!(spec.option("hostNameInCertificate"), Some("db.internal"));
        let owner = fixture_roster().require(spec.engine.as_ref().unwrap()).unwrap();
        let security =
            culprit_protocol::ResolvedConnection::open(&spec, owner).unwrap().connection_security().unwrap().unwrap();
        assert_eq!(security.settings.ca_certificate.as_deref(), Some("/tmp/company.pem"));
        assert_eq!(security.settings.certificate_hostname.as_deref(), Some("db.internal"));
    }

    #[test]
    fn tls_options_survive_any_spelling() {
        let s = parse_fixture("mysql://app@db.example.com/shop?ssl-mode=DISABLED&ssl-ca=/etc/ca.pem").unwrap();
        assert_eq!(s.option("ssl-mode"), Some("DISABLED"));
        assert_eq!(s.option("ssl-ca"), Some("/etc/ca.pem"));
        let p =
            parse_fixture("postgres://app@db.example.com/shop?sslmode=verify-full&sslrootcert=/etc/ca.pem").unwrap();
        assert_eq!(p.option("sslmode"), Some("verify-full"));
        assert_eq!(p.option("sslrootcert"), Some("/etc/ca.pem"));
    }

    #[test]
    fn describe_hides_password() {
        let s = parse_fixture("postgres://app:secret@h:5432/db").unwrap();
        assert_eq!(describe(&s), "app@h:5432/db");
    }

    #[test]
    fn ysql_protocol_does_not_override_the_selected_native_provider() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::YUGABYTE, engine_ids::MYSQL]).unwrap();
        for url in ["yugabyte://app@db:5433/shop", "ysql://app@db:5433/shop", "jdbc:yugabytedb://db:5433/shop"] {
            assert_eq!(parse_as_in(url, None, &roster).unwrap().0.engine, Some(engine_ids::YUGABYTE));
        }
        for text in
            ["postgres://app@db:5433/shop", "postgresql://app@db/shop", "host=db port=5433 dbname=shop", "db:5433/shop"]
        {
            assert_eq!(
                parse_as_in(text, Some(engine_ids::YUGABYTE), &roster).unwrap().0.engine,
                Some(engine_ids::YUGABYTE),
                "{text}"
            );
        }
        assert_eq!(
            parse_as_in("mysql://app@db/shop", Some(engine_ids::YUGABYTE), &roster).unwrap().0.engine,
            Some(engine_ids::MYSQL)
        );
    }

    // What a person reads when the text isn't a connection, word for word: its messages come from locales/en.json.
    #[test]
    fn a_text_that_is_not_a_connection_says_why_in_english() {
        let said = |input: &str| parse_fixture(input).err().expect("connection refused").message;
        assert_eq!(said("  "), "Paste a connection string or a host name");
        assert_eq!(said("sqlite:"), "A SQLite connection needs the database file's path");
        assert_eq!(said("[::1"), "Unclosed IPv6 address");
        assert_eq!(said("db.example:abc"), "The database port must be a number between 0 and 65535.");
        assert_eq!(said("postgres://"), "Use a complete database URL with a supported scheme.");
    }

    #[test]
    fn conflicting_or_invalid_security_options_are_refused_across_all_aliases_and_syntaxes() {
        let roster = culprit_portable_roster::builtin_roster();
        fn collect_message_arg_values(msg: &culprit_model::i18n::Message, out: &mut Vec<String>) {
            match msg {
                culprit_model::i18n::Message::Text { text } => out.push(text.clone()),
                culprit_model::i18n::Message::Catalog { arguments, .. } => {
                    for value in arguments.values() {
                        match value {
                            culprit_model::i18n::MessageValue::Message(nested) => {
                                collect_message_arg_values(nested, out)
                            }
                            other => out.push(other.render_text()),
                        }
                    }
                }
                culprit_model::i18n::Message::Sequence { messages, .. } => {
                    for nested in messages {
                        collect_message_arg_values(nested, out);
                    }
                }
            }
        }
        for input in [
            "mysql://u@db.example:3306/shop?sslmode=verify-identity&ssl-mode=disabled",
            "mysql://u@db.example:3306/shop?ssl-mode=VERIFY_IDENTITY&ssl_mode=DISABLED",
            "postgres://u@db.example:5432/shop?sslmode=verify-full&sslmode=disable",
            "postgres://u@db.example:5432/shop?sslmode=verify-full&ssl-mode=disable",
            "yugabyte://u@db.example:5433/shop?sslmode=verify-full&ssl_mode=disable",
            "clickhouse://u@db.example:8443/analytics?sslmode=verify-full&ssl-mode=disable",
            "Server=db.example;Encrypt=strict;Encrypt=false",
            "Server=db.example;Encrypt=true;encrypt=optional",
            "jdbc:sqlserver://db.example:1433;databaseName=shop;encrypt=strict;encrypt=false",
            "Server=db.example;TrustServerCertificate=false;TrustServerCertificate=true",
            "Server=db.example;TrustServerCertificate=false;trustServerCertificate=true",
            "mssql://u@db.example:1433/shop?TrustServerCertificate=false&trustServerCertificate=true",
            "Server=db.example;TrustServerCertificate=invalid",
            "mssql://u@db.example:1433/shop?trustServerCertificate=maybe",
            "Server=db.example;TrustServerCertificateCA=/good.pem;TrustServerCertificateCA=/evil.pem",
            "Server=db.example;TrustServerCertificateCA=/good.pem;trustServerCertificateCA=/Good.pem",
            "Server=db.example;HostNameInCertificate=good.example;HostNameInCertificate=evil.example",
            "Server=db.example;HostNameInCertificate=good.example;hostnameincertificate=",
            "postgres://u@db.example/shop?sslmode=verify-full&sslrootcert=/good.pem&sslca=/evil.pem",
            "postgres://u@db.example/shop?sslrootcert=/good.pem&sslrootcert=/Good.pem",
            "mysql://u@db.example/shop?ssl-mode=VERIFY_IDENTITY&ssl-ca=/good.pem&ssl_ca=/evil.pem",
            "clickhouse://u@db.example:8443/analytics?sslrootcert=/good.pem&sslca=/evil.pem",
            "host=db.example dbname=shop sslmode=verify-full sslmode=disable",
            "host=db.example dbname=shop sslrootcert=/good.pem sslca=/evil.pem",
            "Server=db.example;Authentication=ActiveDirectoryDefault;Authentication=SqlPassword",
            "postgres://u@db.example/shop?sslmode=verify-full&sslmode=",
            "postgres://u@db.example/shop?sslrootcert=&sslca=/evil.pem",
            "Server=db.example;Encrypt=strict;Encrypt=bogus",
        ] {
            let err = parse_as_in(input, None, &roster)
                .err()
                .unwrap_or_else(|| panic!("must refuse conflicting or invalid security options: {input}"));
            assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput, "{input}");
            let mut fields = vec![err.message.clone()];
            if let Some(hint) = &err.hint {
                fields.push(hint.clone());
            }
            if let Some(detail) = &err.detail {
                fields.push(serde_json::to_string(detail).unwrap());
            }
            if let Some(diagnostic) = err.diagnostic() {
                fields.push(format!("{diagnostic:?}"));
            }
            collect_message_arg_values(&err.message_source(), &mut fields);
            if let Some(hint_source) = err.hint_source() {
                collect_message_arg_values(&hint_source, &mut fields);
            }
            for forbidden in
                ["/good.pem", "/evil.pem", "/Good.pem", "good.example", "evil.example", "invalid", "maybe", "bogus"]
            {
                assert!(
                    !fields.iter().any(|field| field.contains(forbidden)),
                    "{input}: error leaked `{forbidden}` in {fields:?}"
                );
            }
        }
        let canary_err = parse_as_in("Server=db.example;TrustServerCertificate=CANARY_BOOL_BAD", None, &roster)
            .err()
            .expect("must refuse invalid boolean canary");
        assert_eq!(canary_err.code, culprit_model::error::ErrorCode::InvalidInput);
        let serialized_canary = serde_json::to_string(&canary_err).unwrap();
        assert!(!serialized_canary.contains("CANARY_BOOL_BAD"), "serialized error leaked canary: {serialized_canary}");

        // Agreeing duplicate security options remain accepted.
        let pg = parse_as_in(
            "postgres://u@db.example:5432/shop?sslmode=verify-full&ssl-mode=VERIFY-FULL&sslrootcert=/good.pem&sslca=/good.pem",
            None,
            &roster,
        )
        .unwrap()
        .0;
        assert_eq!(pg.option("sslmode"), Some("verify-full"));
        assert_eq!(pg.option("sslrootcert"), Some("/good.pem"));

        let pg_sys = parse_as_in(
            "postgres://u@db.example:5432/shop?sslmode=verify-full&sslrootcert=system&sslca=SYSTEM",
            None,
            &roster,
        )
        .unwrap()
        .0;
        assert_eq!(pg_sys.option("sslrootcert"), Some("system"));

        let mysql = parse_as_in(
            "mysql://u@db.example:3306/shop?sslmode=VERIFY_IDENTITY&ssl-mode=verify-identity",
            None,
            &roster,
        )
        .unwrap()
        .0;
        assert_eq!(mysql.option("ssl-mode"), Some("VERIFY_IDENTITY"));

        let mssql = parse_as_in(
            "Server=db.example;Encrypt=true;encrypt=TRUE;TrustServerCertificate=false;trustServerCertificate=FALSE;HostNameInCertificate=db.example;hostNameInCertificate=DB.EXAMPLE",
            None,
            &roster,
        )
        .unwrap()
        .0;
        assert_eq!(mssql.option("encrypt"), Some("true"));
        assert_eq!(mssql.option("trustServerCertificate"), Some("false"));
        assert_eq!(mssql.option("hostNameInCertificate"), Some("db.example"));
    }

    pub(super) fn strip_cfg_test_items(source: &str) -> String {
        let lines: Vec<&str> = source.lines().collect();
        let mut out = String::with_capacity(source.len());
        let mut i = 0;
        while i < lines.len() {
            if lines[i].trim() == "#[cfg(test)]" {
                i += 1;
                let mut depth: i32 = 0;
                let mut saw_brace = false;
                let mut block_comment_depth: usize = 0;
                let mut in_str = false;
                let mut raw_hashes: Option<usize> = None;
                while i < lines.len() {
                    let bytes = lines[i].as_bytes();
                    let mut j = 0;
                    while j < bytes.len() {
                        if block_comment_depth > 0 {
                            if j + 1 < bytes.len() && bytes[j] == b'/' && bytes[j + 1] == b'*' {
                                block_comment_depth += 1;
                                j += 2;
                            } else if j + 1 < bytes.len() && bytes[j] == b'*' && bytes[j + 1] == b'/' {
                                block_comment_depth -= 1;
                                j += 2;
                            } else {
                                j += 1;
                            }
                            continue;
                        }
                        if let Some(hashes) = raw_hashes {
                            if bytes[j] == b'"'
                                && j + hashes < bytes.len()
                                && bytes[j + 1..=j + hashes].iter().all(|&b| b == b'#')
                            {
                                raw_hashes = None;
                                j += 1 + hashes;
                            } else {
                                j += 1;
                            }
                            continue;
                        }
                        if in_str {
                            if bytes[j] == b'\\' {
                                j += 2;
                            } else if bytes[j] == b'"' {
                                in_str = false;
                                j += 1;
                            } else {
                                j += 1;
                            }
                            continue;
                        }
                        if j + 1 < bytes.len() && bytes[j] == b'/' && bytes[j + 1] == b'/' {
                            break;
                        }
                        if j + 1 < bytes.len() && bytes[j] == b'/' && bytes[j + 1] == b'*' {
                            block_comment_depth += 1;
                            j += 2;
                            continue;
                        }
                        if bytes[j] == b'r' {
                            let mut k = j + 1;
                            while k < bytes.len() && bytes[k] == b'#' {
                                k += 1;
                            }
                            if k < bytes.len() && bytes[k] == b'"' {
                                raw_hashes = Some(k - (j + 1));
                                j = k + 1;
                                continue;
                            }
                        }
                        if bytes[j] == b'"' {
                            in_str = true;
                            j += 1;
                            continue;
                        }
                        if bytes[j] == b'\'' {
                            // Skip char literal like `'{'` or `'\''` without confusing lifetimes `'a`.
                            if j + 2 < bytes.len() && bytes[j + 1] != b'\\' && bytes[j + 2] == b'\'' {
                                j += 3;
                                continue;
                            }
                            if j + 3 < bytes.len() && bytes[j + 1] == b'\\' && bytes[j + 3] == b'\'' {
                                j += 4;
                                continue;
                            }
                        }
                        if bytes[j] == b'{' {
                            depth += 1;
                            saw_brace = true;
                        } else if bytes[j] == b'}' {
                            depth -= 1;
                        }
                        j += 1;
                    }
                    let ends_stmt = !saw_brace && lines[i].trim_end().ends_with(';');
                    i += 1;
                    if (saw_brace && depth <= 0) || ends_stmt {
                        break;
                    }
                }
                continue;
            }
            out.push_str(lines[i]);
            out.push('\n');
            i += 1;
        }
        out
    }

    #[test]
    fn tls_options_are_engine_owned_isolated_non_leaking_and_free_of_generic_literals() {
        let roster = culprit_portable_roster::builtin_roster();

        // (a) Every network engine refuses conflicting CA spellings and never leaks option values.
        for (engine_label, input, expected_option, canaries) in [
            (
                "postgres",
                "postgres://u@db.example:5432/shop?sslrootcert=/secret/CANARY_PG_A.pem&ssl-ca=/secret/CANARY_PG_B.pem",
                "sslrootcert",
                &["CANARY_PG_A", "CANARY_PG_B"][..],
            ),
            (
                "yugabyte",
                "yugabyte://u@db.example:5433/shop?sslrootcert=/secret/CANARY_YB_A.pem&ssl_ca=/secret/CANARY_YB_B.pem",
                "sslrootcert",
                &["CANARY_YB_A", "CANARY_YB_B"][..],
            ),
            (
                "mysql",
                "mysql://u@db.example:3306/shop?ssl-ca=/secret/CANARY_MY_A.pem&sslca=/secret/CANARY_MY_B.pem",
                "ssl-ca",
                &["CANARY_MY_A", "CANARY_MY_B"][..],
            ),
            (
                "clickhouse",
                "clickhouse://u@db.example:8443/analytics?sslrootcert=/secret/CANARY_CH_A.pem&ssl-ca=/secret/CANARY_CH_B.pem",
                "sslrootcert",
                &["CANARY_CH_A", "CANARY_CH_B"][..],
            ),
            (
                "mssql",
                "Server=db.example;TrustServerCertificateCA=/secret/CANARY_MS_A.pem;trustServerCertificateCA=/secret/CANARY_MS_B.pem",
                "trustServerCertificateCA",
                &["CANARY_MS_A", "CANARY_MS_B"][..],
            ),
            (
                "mssql-hostname",
                "Server=db.example;HostNameInCertificate=CANARY_HOST_A.internal;hostNameInCertificate=CANARY_HOST_B.internal",
                "hostNameInCertificate",
                &["CANARY_HOST_A", "CANARY_HOST_B"][..],
            ),
            (
                "mssql-trust-invalid",
                "Server=db.example;TrustServerCertificate=CANARY_BAD_BOOL",
                "trustServerCertificate",
                &["CANARY_BAD_BOOL"][..],
            ),
        ] {
            let err = parse_as_in(input, None, &roster)
                .err()
                .unwrap_or_else(|| panic!("{engine_label} must refuse conflicting/invalid security options"));
            assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput, "{engine_label}");
            let serialized = serde_json::to_string(&err).unwrap();
            assert!(
                serialized.contains(expected_option),
                "{engine_label}: error must name option `{expected_option}`, got: {serialized}"
            );
            for canary in canaries {
                assert!(
                    !serialized.contains(canary),
                    "{engine_label}: error must never echo option value `{canary}`, got: {serialized}"
                );
            }
        }

        // (b) Cross-engine spellings and separator-mangled undeclared spellings are refused naming the key and never values.
        for (url, expected_key, canary) in [
            (
                "mssql://u@db.example:1433/shop?sslmode=CANARY_MS_SSLMODE&sslrootcert=/canary.pem&ssl-ca=/canary2.pem",
                "sslmode",
                "CANARY_MS_SSLMODE",
            ),
            (
                "postgres://u@db.example:5432/shop?encrypt=CANARY_PG_ENC&trustServerCertificate=true&trustServerCertificateCA=/canary.pem&hostNameInCertificate=canary.internal",
                "encrypt",
                "CANARY_PG_ENC",
            ),
            (
                "yugabyte://u@db.example:5433/shop?encrypt=CANARY_YB_ENC&trustServerCertificate=true&trustServerCertificateCA=/canary.pem&hostNameInCertificate=canary.internal",
                "encrypt",
                "CANARY_YB_ENC",
            ),
            (
                "mysql://u@db.example:3306/shop?encrypt=CANARY_MY_ENC&trustServerCertificate=true&trustServerCertificateCA=/canary.pem&hostNameInCertificate=canary.internal",
                "encrypt",
                "CANARY_MY_ENC",
            ),
            (
                "clickhouse://u@db.example:8443/analytics?encrypt=CANARY_CH_ENC&trustServerCertificate=true&trustServerCertificateCA=/canary.pem&hostNameInCertificate=canary.internal",
                "encrypt",
                "CANARY_CH_ENC",
            ),
            (
                "clickhouse://u@db.example:8443/analytics?ssl--mode=CANARY_CH_MANGLED&ssl---ca=/canary.pem",
                "ssl--mode",
                "CANARY_CH_MANGLED",
            ),
            (
                "postgres://u@db.example:5432/shop?ssl--mode=CANARY_PG_MANGLED&ssl---ca=/canary.pem",
                "ssl--mode",
                "CANARY_PG_MANGLED",
            ),
            (
                "Server=db.example;trust_server_certificate=CANARY_MS_MANGLED;trust_server_certificate_ca=/canary.pem;host_name_in_certificate=canary.internal",
                "trust_server_certificate",
                "CANARY_MS_MANGLED",
            ),
        ] {
            let err = parse_as_in(url, None, &roster)
                .err()
                .unwrap_or_else(|| panic!("undeclared spelling `{expected_key}` must be refused for {url}"));
            assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput, "{url}");
            let serialized = serde_json::to_string(&err).unwrap();
            assert!(serialized.contains(expected_key), "{url}: error must name `{expected_key}`: {serialized}");
            assert!(!serialized.contains(canary), "{url}: error must not leak `{canary}`: {serialized}");
        }

        // (c) Boundary: generic connstr.rs and route.rs must contain none of the hardcoded TLS option literals.
        let connstr_prod = strip_cfg_test_items(include_str!("connstr.rs"));
        let route_prod = strip_cfg_test_items(include_str!("../../culprit-protocol/src/connection/security.rs"));
        let forbidden_literals = [
            "\"sslmode\"",
            "\"ssl-mode\"",
            "\"ssl_mode\"",
            "\"sslrootcert\"",
            "\"sslca\"",
            "\"ssl-ca\"",
            "\"ssl_ca\"",
            "\"encrypt\"",
            "\"trustServerCertificate\"",
            "\"trustServerCertificateCA\"",
            "\"hostNameInCertificate\"",
            "\"trustservercertificate\"",
            "\"trustservercertificateca\"",
            "\"hostnameincertificate\"",
        ];
        for (file, source) in [("connstr.rs", connstr_prod.as_str()), ("route.rs", route_prod.as_str())] {
            for literal in forbidden_literals {
                assert!(!source.contains(literal), "{file} must not hardcode TLS option literal {literal}");
            }
        }

        // (d) Boundary: no engine may duplicate a declared security option inside connection_options or ignored_connection_options,
        // and no engine may duplicate a connection_options key inside ignored_connection_options.
        for owner in roster.engines() {
            let profile = owner.spec();
            if let Some(security) = profile.connection_security() {
                let spellings = std::iter::once(security.mode_option.as_str())
                    .chain(security.mode_aliases.iter().map(String::as_str))
                    .chain(std::iter::once(security.ca_option.as_str()))
                    .chain(security.ca_aliases.iter().map(String::as_str))
                    .chain(security.trust_certificate_option.as_deref())
                    .chain(security.hostname_option.as_deref());
                for spelling in spellings {
                    let compact = spelling.to_ascii_lowercase().replace([' ', '_', '-'], "");
                    assert!(
                        profile.connection_option(&compact).is_none()
                            && profile.connection_option(&spelling.to_ascii_lowercase()).is_none(),
                        "{:?} must not duplicate declared security option `{spelling}` in connection_options",
                        owner.id()
                    );
                    assert!(
                        !profile.is_ignored_connection_option(spelling)
                            && !profile.is_ignored_connection_option(&compact),
                        "{:?} must not list security option `{spelling}` in ignored_connection_options",
                        owner.id()
                    );
                }
            }
            for &(alias, canonical) in profile.connection_options() {
                assert!(
                    !profile.is_ignored_connection_option(alias) && !profile.is_ignored_connection_option(canonical),
                    "{:?} must not list honoured option `{alias}`/`{canonical}` in ignored_connection_options",
                    owner.id()
                );
            }
        }
    }

    #[test]
    fn unknown_and_unhonoured_options_are_refused_while_real_world_ignored_keys_stay_unstored() {
        let roster = culprit_portable_roster::builtin_roster();

        // 1. Real-world strings mixing honoured options + recognised-without-effect driver keys succeed without storing ignored keys,
        // and record ignored key names only (never values) on the draft.
        let (mssql, _, mssql_ignored) = parse_as_with_ignored_in(
            "Server=tcp:shop.database.windows.net,1433;Database=shop;User ID=reader;Encrypt=True;ApplicationIntent=ReadOnly;Connection Timeout=30;MultipleActiveResultSets=False;Persist Security Info=False",
            None,
            &roster,
        )
        .unwrap();
        assert_eq!(mssql.option("encrypt"), Some("True"));
        assert_eq!(mssql.option("applicationIntent"), Some("ReadOnly"));
        assert_eq!(mssql.options.len(), 2, "ignored ADO keys must not be stored: {:?}", mssql.options);
        assert_eq!(mssql_ignored, ["Connection Timeout", "MultipleActiveResultSets", "Persist Security Info"]);

        let (pg, _, pg_ignored) = parse_as_with_ignored_in(
            "postgres://reader@db.example:5432/shop?sslmode=verify-full&culprit_aggregate_freshness=1&connect_timeout=10&application_name=myapp&keepalives=1",
            None,
            &roster,
        )
        .unwrap();
        assert_eq!(pg.option("sslmode"), Some("verify-full"));
        assert_eq!(pg.option("culprit_aggregate_freshness"), Some("1"));
        assert_eq!(pg.options.len(), 2, "ignored libpq keys must not be stored: {:?}", pg.options);
        assert_eq!(pg_ignored, ["connect_timeout", "application_name", "keepalives"]);
        assert!(pg_ignored.iter().all(|k| !k.contains("myapp") && !k.contains("10")));

        let (yb, _, yb_ignored) = parse_as_with_ignored_in(
            "yugabyte://reader@db.example:5433/shop?sslmode=verify-full&connect_timeout=10&application_name=myapp",
            None,
            &roster,
        )
        .unwrap();
        assert_eq!(yb.option("sslmode"), Some("verify-full"));
        assert_eq!(yb.options.len(), 1, "ignored YSQL keys must not be stored: {:?}", yb.options);
        assert_eq!(yb_ignored, ["connect_timeout", "application_name"]);

        let (mysql, _, mysql_ignored) = parse_as_with_ignored_in(
            "mysql://reader@db.example:3306/shop?ssl-mode=VERIFY_IDENTITY&connectTimeout=5000&characterEncoding=utf8mb4&serverTimezone=UTC",
            None,
            &roster,
        )
        .unwrap();
        assert_eq!(mysql.option("ssl-mode"), Some("VERIFY_IDENTITY"));
        assert_eq!(mysql.options.len(), 1, "ignored MySQL keys must not be stored: {:?}", mysql.options);
        assert_eq!(mysql_ignored, ["connectTimeout", "characterEncoding", "serverTimezone"]);

        let (ch, _, ch_ignored) = parse_as_with_ignored_in(
            "clickhouse://reader@db.example:8443/analytics?sslmode=verify-full&culprit_endpoints=site-a&connect_timeout=10&socket_timeout=30",
            None,
            &roster,
        )
        .unwrap();
        assert_eq!(ch.option("sslmode"), Some("verify-full"));
        assert_eq!(ch.option("culprit_endpoints"), Some("site-a"));
        assert_eq!(ch.options.len(), 2, "ignored ClickHouse keys must not be stored: {:?}", ch.options);
        assert_eq!(ch_ignored, ["connect_timeout", "socket_timeout"]);

        // 2. Unhonoured security keys, foreign-engine keys, and separator-mangled keys are typed refusals naming the key and never the value.
        for (label, input, expected_key, canary_value) in [
            (
                "mssql-column-encryption",
                "Server=db.example;Database=shop;Encrypt=True;ColumnEncryptionSetting=CANARY_CE_VAL",
                "ColumnEncryptionSetting",
                "CANARY_CE_VAL",
            ),
            (
                "mssql-integrated-security",
                "Server=db.example;Database=shop;Integrated Security=CANARY_IS_VAL",
                "Integrated Security",
                "CANARY_IS_VAL",
            ),
            (
                "mssql-foreign-sslmode",
                "mssql://u@db.example:1433/shop?sslmode=CANARY_PG_MODE",
                "sslmode",
                "CANARY_PG_MODE",
            ),
            (
                "mssql-mangled-trust",
                "Server=db.example;trust_server_certificate=CANARY_MANGLED_TSC",
                "trust_server_certificate",
                "CANARY_MANGLED_TSC",
            ),
            (
                "pg-sslcert",
                "postgres://u@db.example:5432/shop?sslmode=verify-full&sslcert=/secret/CANARY_PG_CERT.pem",
                "sslcert",
                "CANARY_PG_CERT",
            ),
            (
                "pg-channel-binding",
                "postgres://u@db.example:5432/shop?channel_binding=CANARY_PG_CB",
                "channel_binding",
                "CANARY_PG_CB",
            ),
            (
                "pg-foreign-encrypt",
                "postgres://u@db.example:5432/shop?encrypt=CANARY_MS_ENC",
                "encrypt",
                "CANARY_MS_ENC",
            ),
            (
                "pg-libpq-sslcert",
                "host=db.example dbname=shop sslcert=/secret/CANARY_LIBPQ_CERT.pem",
                "sslcert",
                "CANARY_LIBPQ_CERT",
            ),
            (
                "yb-channel-binding",
                "yugabyte://u@db.example:5433/shop?channel_binding=CANARY_YB_CB",
                "channel_binding",
                "CANARY_YB_CB",
            ),
            (
                "yb-pg-only-freshness",
                "yugabyte://u@db.example:5433/shop?culprit_aggregate_freshness=CANARY_YB_FRESH",
                "culprit_aggregate_freshness",
                "CANARY_YB_FRESH",
            ),
            ("mysql-use-ssl", "mysql://u@db.example:3306/shop?useSSL=CANARY_MY_USESSL", "useSSL", "CANARY_MY_USESSL"),
            (
                "mysql-sslcert",
                "mysql://u@db.example:3306/shop?sslCert=/secret/CANARY_MY_CERT.pem",
                "sslCert",
                "CANARY_MY_CERT",
            ),
            (
                "mysql-foreign-encrypt",
                "mysql://u@db.example:3306/shop?encrypt=CANARY_MY_ENC",
                "encrypt",
                "CANARY_MY_ENC",
            ),
            (
                "clickhouse-sslcert",
                "clickhouse://u@db.example:8443/analytics?sslcert=/secret/CANARY_CH_CERT.pem",
                "sslcert",
                "CANARY_CH_CERT",
            ),
            (
                "clickhouse-skip-verify",
                "clickhouse://u@db.example:8443/analytics?skip_verify=CANARY_CH_SKIP",
                "skip_verify",
                "CANARY_CH_SKIP",
            ),
            (
                "clickhouse-region",
                "clickhouse://u@db.example:8443/analytics?region=CANARY_CH_REGION",
                "region",
                "CANARY_CH_REGION",
            ),
        ] {
            let err = parse_as_in(input, None, &roster)
                .err()
                .unwrap_or_else(|| panic!("{label}: undeclared option `{expected_key}` must be refused"));
            assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput, "{label}");
            let serialized = serde_json::to_string(&err).unwrap();
            assert!(
                serialized.contains(expected_key),
                "{label}: refusal must name `{expected_key}`, got: {serialized}"
            );
            assert!(
                !serialized.contains(canary_value),
                "{label}: refusal must never echo `{canary_value}`, got: {serialized}"
            );
        }

        // 3. Boundary: generic connstr.rs and route.rs contain no engine or auth option literals,
        // and engine portable crates contain no auth option literals.
        let connstr_prod = strip_cfg_test_items(include_str!("connstr.rs"));
        let route_prod = strip_cfg_test_items(include_str!("../../culprit-protocol/src/connection/security.rs"));
        for (file, source) in [("connstr.rs", connstr_prod.as_str()), ("route.rs", route_prod.as_str())] {
            for literal in [
                "\"applicationIntent\"",
                "\"applicationintent\"",
                "\"connectTimeout\"",
                "\"connecttimeout\"",
                "\"connectiontimeout\"",
                "\"logintimeout\"",
                "\"authentication\"",
                "\"region\"",
                "\"entra-tenant\"",
                "\"entra-client-id\"",
                "\"entra-login\"",
            ] {
                assert!(!source.contains(literal), "{file} must not hardcode engine/auth option literal {literal}");
            }
        }
        for (file, source) in [
            ("mssql/portable/profile.rs", include_str!("../../engines/mssql/portable/src/profile.rs")),
            ("postgres/portable/profile.rs", include_str!("../../engines/postgres/portable/src/profile.rs")),
            ("yugabyte/portable/profile.rs", include_str!("../../engines/yugabyte/portable/src/profile.rs")),
            ("mysql/portable/profile.rs", include_str!("../../engines/mysql/portable/src/profile.rs")),
            ("clickhouse/portable/profile.rs", include_str!("../../engines/clickhouse/portable/src/profile.rs")),
            ("sqlite/portable/profile.rs", include_str!("../../engines/sqlite/portable/src/profile.rs")),
        ] {
            let prod = strip_cfg_test_items(source);
            for literal in ["\"region\"", "\"entra-tenant\"", "\"entra-client-id\"", "\"entra-login\""] {
                assert!(!prod.contains(literal), "{file} must not contain auth option literal {literal}");
            }
        }
    }

    #[test]
    fn first_occurrence_security_values_percent_encoded_conflicts_and_full_source_literal_guard() {
        let roster = culprit_portable_roster::builtin_roster();

        // R43a-H7 / R42a-H6 / R43a-M4: every security option is validated on first occurrence,
        // empty/duplicate-empty values and unknown Authentication values are refused (never fallback to PASSWORD),
        // and percent-encoded conflicting security options are refused without echoing values.
        for (label, input, canaries) in [
            ("pg-empty-mode", "postgres://u@db.example/shop?sslmode=", vec![]),
            ("pg-blank-mode", "postgres://u@db.example/shop?sslmode=%20%20", vec![]),
            ("pg-bogus-mode", "postgres://u@db.example/shop?sslmode=CANARY_PG_BOGUS", vec!["CANARY_PG_BOGUS"]),
            ("mysql-bogus-mode", "mysql://u@db.example/shop?ssl-mode=CANARY_MY_BOGUS", vec!["CANARY_MY_BOGUS"]),
            ("ch-bogus-mode", "clickhouse://u@db.example/analytics?sslmode=CANARY_CH_BOGUS", vec!["CANARY_CH_BOGUS"]),
            ("mssql-empty-mode", "Server=db.example;Encrypt=", vec![]),
            ("mssql-bogus-mode", "Server=db.example;Encrypt=CANARY_MS_BOGUS", vec!["CANARY_MS_BOGUS"]),
            ("pg-empty-ca", "postgres://u@db.example/shop?sslrootcert=", vec![]),
            ("pg-dup-empty-ca", "postgres://u@db.example/shop?sslrootcert=&sslca=", vec![]),
            ("mssql-empty-ca", "Server=db.example;TrustServerCertificateCA=", vec![]),
            ("mssql-dup-empty-ca", "Server=db.example;TrustServerCertificateCA=;trustServerCertificateCA=", vec![]),
            ("ch-dup-empty-ca", "clickhouse://u@db.example/analytics?sslrootcert=&sslca=", vec![]),
            ("mssql-empty-hostname", "Server=db.example;HostNameInCertificate=", vec![]),
            ("mssql-dup-empty-hostname", "Server=db.example;HostNameInCertificate=   ;hostNameInCertificate=", vec![]),
            ("mssql-empty-auth", "Server=db.example;Authentication=", vec![]),
            ("mssql-bogus-auth", "Server=db.example;Authentication=CANARY_AUTH_BOGUS", vec!["CANARY_AUTH_BOGUS"]),
            ("mssql-kerberos-auth", "Server=db.example;Authentication=CANARY_KERBEROS", vec!["CANARY_KERBEROS"]),
            (
                "mssql-dup-bogus-auth",
                "Server=db.example;Authentication=CANARY_DUP_BOGUS;Authentication=CANARY_DUP_BOGUS",
                vec!["CANARY_DUP_BOGUS"],
            ),
            (
                "mssql-substring-spoof-auth",
                "Server=db.example;Authentication=ActiveDirectoryCANARY_SPOOF",
                vec!["CANARY_SPOOF"],
            ),
            (
                "ch-auth-undeclared",
                "clickhouse://u@db.example/analytics?authentication=CANARY_CH_ENTRA",
                vec!["CANARY_CH_ENTRA"],
            ),
            (
                "yb-auth-undeclared",
                "yugabyte://u@db.example/shop?authentication=CANARY_YB_ENTRA",
                vec!["CANARY_YB_ENTRA"],
            ),
            (
                "pct-encoded-key-conflict",
                "postgres://u@db.example:5432/shop?ssl%2Dmode=disable&sslmode=verify-full",
                vec!["disable", "verify-full"],
            ),
            (
                "pct-encoded-value-conflict",
                "postgres://u@db.example:5432/shop?sslmode=%64isable&sslmode=verify-full",
                vec!["disable", "verify-full"],
            ),
            (
                "pct-encoded-ca-conflict",
                "mysql://u@db.example:3306/shop?ssl%2Dca=/secret/CANARY_A.pem&ssl-ca=/secret/CANARY_B.pem",
                vec!["CANARY_A", "CANARY_B"],
            ),
        ] {
            let err =
                parse_as_in(input, None, &roster).err().unwrap_or_else(|| panic!("{label}: must refuse `{input}`"));
            assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput, "{label}");
            let serialized = serde_json::to_string(&err).unwrap();
            for canary in canaries {
                assert!(!serialized.contains(canary), "{label}: error echoed `{canary}`: {serialized}");
            }
        }

        // Valid Authentication=SqlPassword resolves explicitly to PASSWORD; valid Active Directory Default to ENTRA.
        let sql_pw =
            parse_as_in("Server=db.example;Authentication=SqlPassword;User ID=reader", None, &roster).unwrap().0;
        assert_eq!(sql_pw.auth, AuthKind::PASSWORD);

        // R43a-H8: Strip only #[cfg(test)] items (never truncating at line 210's helper function),
        // verify it covers lines past `fn security_slot`, prove it catches a planted literal,
        // and verify zero hardcoded option/auth-value/mode literals exist in production code.
        let connstr_src = include_str!("connstr.rs");
        let connstr_prod = strip_cfg_test_items(connstr_src);
        assert!(
            connstr_prod.contains("fn security_slot(") && connstr_prod.contains("fn absorb_option("),
            "strip_cfg_test_items must retain production functions past line 210"
        );
        // Planted-literal self-test proving the guard is non-vacuous past line 210.
        let planted = connstr_src.replacen(
            "fn security_slot(",
            "fn security_slot_planted_check() { let _ = \"sslmode\"; }\nfn security_slot(",
            1,
        );
        assert!(
            strip_cfg_test_items(&planted).contains("\"sslmode\""),
            "planted literal past line 210 must be caught by the guard"
        );

        let route_prod = strip_cfg_test_items(include_str!("../../culprit-protocol/src/connection/security.rs"));
        let forbidden = [
            "\"sslmode\"",
            "\"ssl-mode\"",
            "\"ssl_mode\"",
            "\"sslrootcert\"",
            "\"sslca\"",
            "\"ssl-ca\"",
            "\"ssl_ca\"",
            "\"encrypt\"",
            "\"trustServerCertificate\"",
            "\"trustServerCertificateCA\"",
            "\"hostNameInCertificate\"",
            "\"trustservercertificate\"",
            "\"trustservercertificateca\"",
            "\"hostnameincertificate\"",
            "\"applicationIntent\"",
            "\"applicationintent\"",
            "\"connectTimeout\"",
            "\"connecttimeout\"",
            "\"connectiontimeout\"",
            "\"logintimeout\"",
            "\"authentication\"",
            "\"region\"",
            "\"entra-tenant\"",
            "\"entra-client-id\"",
            "\"entra-login\"",
            "\"activedirectory\"",
            "\"active directory\"",
            "\"entra\"",
            "\"mandatory\"",
            "\"strict\"",
        ];
        for (file, source) in [("connstr.rs", connstr_prod.as_str()), ("route.rs", route_prod.as_str())] {
            for literal in forbidden {
                assert!(!source.contains(literal), "{file} production code must not hardcode literal {literal}");
            }
        }
    }
}

#[cfg(test)]
mod credential_boundaries {
    use culprit_model::{AuthKind, t};
    use culprit_portable_roster::engine_ids;

    use super::*;

    #[test]
    fn sqlite_rejects_credentials_before_using_input_as_a_path() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap();
        for input in [
            "sqlite://reader:example-password@db.invalid/shop.db",
            "jdbc:sqlite://reader:example-password@db.invalid/shop.db",
            "sqlite:shop.db;Password=example-password",
            "reader:example-password@db.invalid",
            "file:shop.db?P%77d=example-password",
        ] {
            for result in
                [parse_sqlite(input), parse_as_in(input, Some(engine_ids::SQLITE), &roster).map(|(spec, _)| spec)]
            {
                let error = result.err().expect("credentials must never become part of the database path");
                assert_eq!(error.message, t!("engine.connstr.sqlite_path"));
            }
            let error = parse_fixture(input).err().expect("explicit SQLite formats must refuse credentials");
            assert!(!serde_json::to_string(&error).unwrap().contains("example-password"));
        }
    }

    #[test]
    fn ordinary_sqlite_paths_retain_their_original_spelling() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap();
        for (input, path) in [
            ("shop.db", "shop.db"),
            ("./data/shop.db", "./data/shop.db"),
            ("/var/data/shop.db", "/var/data/shop.db"),
            ("my data/shop.db", "my data/shop.db"),
            ("team@local/shop.db", "team@local/shop.db"),
            (r"C:\data\app.db", r"C:\data\app.db"),
            (r"C:\data\team@local\app.db", r"C:\data\team@local\app.db"),
            ("sqlite:shop.db", "shop.db"),
            ("sqlite://team@local/shop.db", "team@local/shop.db"),
            ("sqlite:///var/data/shop.db", "/var/data/shop.db"),
            ("jdbc:sqlite:shop.db", "shop.db"),
            ("jdbc:sqlite://store/shop.db", "//store/shop.db"),
            ("file:/var/my data/shop.db", "/var/my data/shop.db"),
            ("file:team@local/shop.db", "team@local/shop.db"),
        ] {
            for result in [
                parse_fixture(input),
                parse_as_in(input, Some(engine_ids::SQLITE), &roster).map(|(spec, _)| spec),
                parse_sqlite(input),
            ] {
                let spec = result.unwrap();
                assert_eq!(spec.engine, Some(engine_ids::SQLITE), "{input}");
                assert_eq!(spec.database.as_deref(), Some(path), "{input}");
            }
        }
    }

    #[test]
    fn rejects_per_host_connector_j_credentials() {
        for input in [
            "jdbc:mysql://address=(host=db.invalid)(port=3306)(user=reader)(password=example-password)/shop",
            "jdbc:mysql://(host=db.invalid,port=3306,user=reader,password=example-password)/shop",
        ] {
            let error = parse_fixture(input).err().expect("unsupported authority must never become a host");
            assert_eq!(error.message, t!("engine.connstr.invalid_url"));
        }
    }

    #[test]
    fn malformed_host_and_database_layouts_return_fixed_errors() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL, engine_ids::POSTGRES]).unwrap();
        for input in [
            "postgres://db.invalid/shop;password=example-password",
            "postgres://db.invalid;password=example-password/shop",
            "postgres://[::1]password=example-password/shop",
            "jdbc:sqlserver://db.invalid;databaseName=shop password=example-password",
            "jdbc:sqlserver://db.invalid;user=reader password=example-password",
            "jdbc:sqlserver://db.invalid;databaseName={shop;password=example-password}",
            "reader:example-password@db.invalid",
            "db.invalid example-password",
        ] {
            let error =
                parse_as_in(input, Some(engine_ids::POSTGRES), &roster).err().expect("unsupported layout must fail");
            assert_eq!(error.message, t!("engine.connstr.invalid_url"));
        }
        let error = parse_fixture("db.invalid:example-password").err().expect("invalid port must fail");
        assert_eq!(error.message, t!("engine.connstr.bad_port"));
    }

    #[test]
    fn round_43b_auth_scope_sqlite_queries_duplicate_option_conflicts_and_safe_error_keys() {
        let roster = culprit_portable_roster::builtin_roster();

        // R43b-H9: ADO.NET Authentication= is accepted only on engines that declare it (SQL Server),
        // never on PostgreSQL or MySQL; unsupported auth options are refused on YugabyteDB/ClickHouse/SQLite.
        for (label, input, expected_key, canary) in [
            (
                "pg-authentication-selector",
                "postgres://u@db.example:5432/shop?Authentication=CANARY_PG_AD",
                "Authentication",
                "CANARY_PG_AD",
            ),
            (
                "mysql-authentication-selector",
                "mysql://u@db.example:3306/shop?Authentication=CANARY_MY_AD",
                "Authentication",
                "CANARY_MY_AD",
            ),
            ("yb-region", "yugabyte://u@db.example:5433/shop?region=CANARY_YB_REG", "region", "CANARY_YB_REG"),
            (
                "yb-entra-tenant",
                "yugabyte://u@db.example:5433/shop?entra-tenant=CANARY_YB_TENANT",
                "entra-tenant",
                "CANARY_YB_TENANT",
            ),
            (
                "ch-entra-tenant",
                "clickhouse://u@db.example:8443/analytics?entra-tenant=CANARY_CH_TENANT",
                "entra-tenant",
                "CANARY_CH_TENANT",
            ),
            // R43b-H10: SQLite URI ?query parameters are never silently stripped.
            (
                "sqlite-file-sslmode-cipher",
                "file:/tmp/app.db?sslmode=verify-full&cipher=CANARY_SQLITE_CIPHER",
                "sslmode",
                "CANARY_SQLITE_CIPHER",
            ),
            ("sqlite-uri-unknown", "sqlite:///tmp/app.db?unknown=CANARY_SQLITE_OPT", "unknown", "CANARY_SQLITE_OPT"),
            // R43b-M4: ClickHouse http_connection_provider leaves ignored list and is refused.
            (
                "ch-http-connection-provider",
                "clickhouse://u@db.example:8443/analytics?http_connection_provider=CANARY_CH_HTTP_PROV",
                "http_connection_provider",
                "CANARY_CH_HTTP_PROV",
            ),
        ] {
            let err = parse_as_in(input, None, &roster).err().unwrap_or_else(|| panic!("{label}: must be refused"));
            assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput, "{label}");
            let serialized = serde_json::to_string(&err).unwrap();
            assert!(serialized.contains(expected_key), "{label}: must name `{expected_key}`: {serialized}");
            assert!(!serialized.contains(canary), "{label}: must not echo `{canary}`: {serialized}");
        }

        // R43b-M4 ruling: MultiSubnetFailover stays in SQL Server's ignored list.
        let (mssql, _, mssql_ignored) = parse_as_with_ignored_in(
            "Server=db.example;Database=shop;Encrypt=True;MultiSubnetFailover=True",
            None,
            &roster,
        )
        .unwrap();
        assert!(!mssql.options.contains_key("MultiSubnetFailover"));
        assert!(mssql_ignored.iter().any(|k| k.eq_ignore_ascii_case("MultiSubnetFailover")));

        // R43b-H11: conflicting duplicate honoured auth or engine options are typed conflicts, never last-wins.
        for (label, input, expected_key, canaries) in [
            (
                "pg-entra-tenant-conflict",
                "postgres://u@db.example/shop?entra-tenant=CANARY_CORP&ENTRA-TENANT=CANARY_EVIL",
                "entra-tenant",
                vec!["CANARY_CORP", "CANARY_EVIL"],
            ),
            (
                "pg-entra-client-conflict",
                "postgres://u@db.example/shop?entra-client-id=CANARY_GOOD&entra-client-id=CANARY_BAD",
                "entra-client-id",
                vec!["CANARY_GOOD", "CANARY_BAD"],
            ),
            (
                "pg-region-conflict",
                "postgres://u@db.example/shop?region=us-east-1&REGION=eu-west-1",
                "region",
                vec!["us-east-1", "eu-west-1"],
            ),
            (
                "mssql-intent-conflict",
                "Server=db.example;ApplicationIntent=ReadOnly;Application Intent=ReadWrite",
                "applicationIntent",
                vec!["ReadOnly", "ReadWrite"],
            ),
            (
                "ch-endpoints-conflict",
                "clickhouse://u@db.example/analytics?culprit_endpoints=CANARY_A&culpritendpoints=CANARY_B",
                "culprit_endpoints",
                vec!["CANARY_A", "CANARY_B"],
            ),
            ("pg-empty-entra-tenant", "postgres://u@db.example/shop?entra-tenant=", "entra-tenant", vec![]),
        ] {
            let err = parse_as_in(input, None, &roster).err().unwrap_or_else(|| panic!("{label}: must be refused"));
            assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput, "{label}");
            let serialized = serde_json::to_string(&err).unwrap();
            assert!(serialized.contains(expected_key), "{label}: must name `{expected_key}`: {serialized}");
            for canary in canaries {
                assert!(!serialized.contains(canary), "{label}: must not echo `{canary}`: {serialized}");
            }
        }
        // Agreeing duplicates of honoured auth/engine options are accepted.
        let agreeing = parse_as_in(
            "postgres://u@db.example/shop?entra-tenant=corp-tenant&ENTRA-TENANT=corp-tenant",
            None,
            &roster,
        )
        .unwrap()
        .0;
        assert_eq!(agreeing.option("entra-tenant"), Some("corp-tenant"));

        // R43b-M5: bare query segment without '=' is a fixed invalid-URL error echoing nothing,
        // and unsafe/long option keys say "an option" without echoing text.
        for (label, input, canary) in [
            ("bare-secret", "postgres://db.example/shop?CANARY_API_TOKEN_123", "CANARY_API_TOKEN_123"),
            ("bare-colon", "postgres://db.example/shop?password:CANARY_COLON_SECRET", "CANARY_COLON_SECRET"),
            ("sqlite-bare", "sqlite:///tmp/app.db?CANARY_SQLITE_BARE", "CANARY_SQLITE_BARE"),
        ] {
            let err = parse_as_in(input, None, &roster)
                .err()
                .unwrap_or_else(|| panic!("{label}: bare query segment must be refused"));
            assert_eq!(err.message, t!("engine.connstr.invalid_url"), "{label}");
            assert!(!serde_json::to_string(&err).unwrap().contains(canary), "{label}: must not echo {canary}");
        }
        let long_key = format!("CANARY_{}", "x".repeat(60));
        for (label, input, canary) in [
            ("long-key", format!("postgres://db.example/shop?{long_key}=val"), "CANARY_"),
            ("ansi-key", "postgres://db.example/shop?bad%1b%5b31mCANARY_ANSI=val".into(), "CANARY_ANSI"),
            ("newline-key", "postgres://db.example/shop?bad%0aCANARY_NL=val".into(), "CANARY_NL"),
        ] {
            let err = parse_as_in(&input, None, &roster)
                .err()
                .unwrap_or_else(|| panic!("{label}: unsafe key must be refused"));
            assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput, "{label}");
            assert!(
                err.message.to_ascii_lowercase().contains("an option"),
                "{label}: expected generic 'an option' message, got: {}",
                err.message
            );
            assert!(!serde_json::to_string(&err).unwrap().contains(canary), "{label}: must not echo {canary}");
        }
    }

    #[test]
    fn parsed_connection_exposes_ignored_options_and_url_fragments_are_refused() {
        let roster = culprit_portable_roster::builtin_roster();

        // R43b-M6: ignored driver keys reach ParsedConnection (names only, never values).
        let preview = crate::connection::parse_connection_for_roster(
            "postgres://reader@db.example:5432/shop?sslmode=verify-full&connect_timeout=CANARY_TMO&application_name=CANARY_APP",
            None,
            false,
            &roster,
        )
        .unwrap();
        let json = serde_json::to_value(&preview).unwrap();
        assert_eq!(
            json.get("options_not_imported"),
            Some(&serde_json::json!(["connect_timeout", "application_name"])),
            "ParsedConnection must expose ignored option key names: {json}"
        );
        let serialized = serde_json::to_string(&preview).unwrap();
        assert!(!serialized.contains("CANARY_TMO") && !serialized.contains("CANARY_APP"), "{serialized}");

        // R42a-M7 / R42b-M3: #fragment in a URL is refused everywhere, never attached to the last value.
        for (label, input) in [
            ("pg-query-fragment", "postgres://u@db.example:5432/shop?application_name=ok#CANARY_FRAG"),
            ("pg-ssl-fragment", "postgres://u@db.example:5432/shop?sslmode=verify-full#CANARY_FRAG"),
            ("mysql-fragment", "mysql://u@db.example:3306/shop?connectTimeout=5#CANARY_FRAG"),
            ("sqlite-fragment", "sqlite:///tmp/app.db#CANARY_FRAG"),
        ] {
            let err = parse_as_in(input, None, &roster)
                .err()
                .unwrap_or_else(|| panic!("{label}: URL #fragment must be refused"));
            assert_eq!(err.message, t!("engine.connstr.invalid_url"), "{label}");
            assert!(!serde_json::to_string(&err).unwrap().contains("CANARY_FRAG"), "{label}");
        }
        assert!(
            source_properties("postgres://u@db.example:5432/shop?sslmode=verify-full#CANARY_FRAG").is_err(),
            "source_properties must refuse URL #fragment instead of attaching it to the last value"
        );
    }

    #[test]
    fn round_44b_auth_selector_conflicts_unsupported_flows_and_model_boundary() {
        let roster = culprit_portable_roster::builtin_roster();

        // R44b-H4: two different Authentication= mechanisms in one string are a typed conflict,
        // never silently accepted because both map to ENTRA.
        for (label, input, left_canary, right_canary) in [
            (
                "interactive-vs-default",
                "Server=db.example;Authentication=ActiveDirectoryInteractive;Authentication=ActiveDirectoryDefault",
                "ActiveDirectoryInteractive",
                "ActiveDirectoryDefault",
            ),
            (
                "default-vs-msi",
                "Server=db.example;Authentication=ActiveDirectoryDefault;Authentication=ActiveDirectoryManagedIdentity",
                "ActiveDirectoryDefault",
                "ActiveDirectoryManagedIdentity",
            ),
        ] {
            let err = parse_as_in(input, None, &roster)
                .err()
                .unwrap_or_else(|| panic!("{label}: distinct Authentication= modes must conflict"));
            assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput, "{label}");
            assert_eq!(
                err.message,
                t!("core.connection_security.conflicting_option", option = "authentication"),
                "{label}: distinct mechanisms must report conflicting_option, not invalid_option_value"
            );
            let serialized = serde_json::to_string(&err).unwrap();
            assert!(serialized.to_ascii_lowercase().contains("authentication"), "{label}: {serialized}");
            assert!(!serialized.contains(left_canary), "{label}: must not echo {left_canary}: {serialized}");
            assert!(!serialized.contains(right_canary), "{label}: must not echo {right_canary}: {serialized}");
        }

        // Spacing/case aliases of the SAME supported mechanism still agree.
        let same_mode = parse_as_in(
            "Server=db.example;Authentication=ActiveDirectoryDefault;Authentication=Active Directory Default",
            None,
            &roster,
        )
        .unwrap()
        .0;
        assert_eq!(same_mode.auth, AuthKind::ENTRA);

        // R44b-M1: unsupported Active Directory flows are refused with a typed error, never coerced to ENTRA.
        for unsupported in [
            "ActiveDirectoryIntegrated",
            "Active Directory Integrated",
            "ActiveDirectoryPassword",
            "Active Directory Password",
            "ActiveDirectoryServicePrincipal",
            "Active Directory Service Principal",
        ] {
            let input = format!("Server=db.example;Authentication={unsupported}");
            let err = parse_as_in(&input, None, &roster)
                .err()
                .unwrap_or_else(|| panic!("unsupported AD flow `{unsupported}` must be refused"));
            assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput, "{unsupported}");
            assert_eq!(
                err.message,
                t!("core.connection_security.invalid_option_value", option = "authentication"),
                "{unsupported}: unsupported AD flow must report invalid_option_value"
            );
            let serialized = serde_json::to_string(&err).unwrap();
            assert!(!serialized.contains(unsupported), "{unsupported}: must not echo value: {serialized}");
        }

        // R44b-H3: PostgreSQL and MySQL refuse authentication= as an undeclared option.
        for (label, input) in [
            ("pg-auth-entra", "postgres://u@db.example/shop?authentication=entra"),
            ("mysql-auth-entra", "mysql://u@db.example/shop?authentication=entra"),
            ("pg-auth-sqlpassword", "postgres://u@db.example/shop?authentication=SqlPassword"),
        ] {
            let err = parse_as_in(input, None, &roster).err().unwrap_or_else(|| panic!("{label}: must refuse"));
            assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput, "{label}");
        }

        // R44b-M1 / R46a-L3 boundary: SQL Server ADO.NET selector grammar must live in mssql-portable, not culprit-model.
        let auth_kind_prod = super::tests::strip_cfg_test_items(include_str!("../../culprit-model/src/auth_kind.rs"));
        assert!(
            !auth_kind_prod.to_ascii_lowercase().contains("sqlpassword"),
            "culprit-model/src/auth_kind.rs must not contain SQL Server 'sqlpassword' grammar"
        );
        assert!(
            !auth_kind_prod.to_ascii_lowercase().contains("activedirectory"),
            "culprit-model/src/auth_kind.rs must not contain SQL Server 'activedirectory' grammar"
        );

        // R44b-L2 / R46a-L3 boundary: dead error-swallowing ConnectionSpec::flag must not exist in culprit-protocol.
        let protocol_conn =
            super::tests::strip_cfg_test_items(include_str!("../../culprit-protocol/src/connection.rs"));
        assert!(
            !protocol_conn.contains("fn flag("),
            "culprit-protocol/src/connection.rs must not define dead error-swallowing ConnectionSpec::flag"
        );
    }

    #[test]
    fn round_45a_source_properties_braced_values_blank_declared_options_and_trimmed_duplicates() {
        let roster = culprit_portable_roster::builtin_roster();

        // R45a-H5 / R45b-H4 / R46b-L4: source_properties refuses malformed JDBC SQL Server properties
        // including unterminated `{` and `#fragment` in the authority (without echoing the fragment).
        for malformed in [
            "jdbc:sqlserver://orders.example;encrypt=true;unterminated={abc",
            "jdbc:sqlserver://orders.example;encrypt=true;databaseName={shop;encrypt=false}",
            "jdbc:sqlserver://orders.example;encrypt=true;app='unterminated",
            "jdbc:sqlserver://orders.example;encrypt=true;barekey",
            "jdbc:sqlserver://orders.example#CANARY_FRAG",
            "jdbc:jtds:sqlserver://orders.example#CANARY_FRAG",
            "jdbc:sqlserver://orders.example#CANARY_FRAG;encrypt=true",
            "jdbc:sqlserver://orders.example;database=shop#CANARY_FRAG",
            "jdbc:jtds:sqlserver://orders.example/shop;domain=x#CANARY_FRAG",
        ] {
            let err = source_properties(malformed).err().unwrap_or_else(|| {
                panic!("source_properties must refuse malformed JDBC SQL Server input: {malformed}")
            });
            assert!(
                !serde_json::to_string(&err).unwrap().contains("CANARY_FRAG"),
                "source_properties error leaked fragment: {err:?}"
            );
        }
        for jdbc_frag in
            ["jdbc:sqlserver://orders.example#CANARY_FRAG", "jdbc:sqlserver://orders.example;database=shop#CANARY_FRAG"]
        {
            let jdbc_frag_err = parse_as_in(jdbc_frag, None, &roster)
                .err()
                .unwrap_or_else(|| panic!("JDBC SQL Server URL with #fragment must be refused: {jdbc_frag}"));
            assert_eq!(jdbc_frag_err.message, t!("engine.connstr.invalid_url"), "{jdbc_frag}");
            assert!(!serde_json::to_string(&jdbc_frag_err).unwrap().contains("CANARY_FRAG"), "{jdbc_frag}");
        }
        let jtds_frag_err =
            parse_jtds_for_import_as("jdbc:jtds:sqlserver://orders.example/shop;domain=x#CANARY_FRAG", None, &roster)
                .err()
                .expect("jTDS SQL Server URL with #fragment in property tail must be refused");
        assert!(!serde_json::to_string(&jtds_frag_err).unwrap().contains("CANARY_FRAG"));

        // R45a-M4: empty or blank declared connection options are refused on every engine (including MSSQL region=).
        for (label, input) in [
            ("mssql-region-empty", "Server=db.example;region="),
            ("mssql-region-blank", "Server=db.example;region=   "),
            ("mssql-intent-empty", "Server=db.example;ApplicationIntent="),
            ("mssql-intent-spaced-blank", "Server=db.example;Application Intent=\"   \""),
            ("pg-region-blank", "postgres://u@db.example/shop?region=%20%20"),
            ("ch-endpoints-blank", "clickhouse://u@db.example:8443/analytics?culprit_endpoints=%20"),
        ] {
            let err = parse_as_in(input, None, &roster).err().unwrap_or_else(|| panic!("{label}: must refuse blank"));
            assert_eq!(err.code, culprit_model::error::ErrorCode::InvalidInput, "{label}");
        }

        // R45a-L3: whitespace-differing duplicates agree and store the trimmed value, never untrimmed last-wins.
        let (mssql, _) = parse_as_in(
            "Server=db.example;ApplicationIntent=ReadOnly;Application Intent=\" ReadOnly \"",
            None,
            &roster,
        )
        .unwrap();
        assert_eq!(mssql.option("applicationIntent"), Some("ReadOnly"));

        let (mssql_first_padded, _) =
            parse_as_in("Server=db.example;region=\" us-east-1 \";REGION=us-east-1", None, &roster).unwrap();
        assert_eq!(mssql_first_padded.option("region"), Some("us-east-1"));

        let (pg, _) =
            parse_as_in("postgres://u@db.example/shop?entra-login=auto&ENTRA-LOGIN=%20auto%20", None, &roster).unwrap();
        assert_eq!(pg.option("entra-login"), Some("auto"));
    }
}
