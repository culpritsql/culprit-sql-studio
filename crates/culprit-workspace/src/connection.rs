//! Connection metadata, provider resolution and authentication. Dependencies are explicit; scan analysis and
//! query execution do not belong to this service.

use culprit_core::cloud::aws;
use culprit_core::engine_ids;
use culprit_core::{
    AuthKind, ConnectionSecurityInfo, ConnectionSpec, EngineId, Environment, Error, ErrorCode, Provider,
    ResolvedConnection, ResolvedEngine, Result, Roster, ServerInfo, t,
};
use culprit_core::{ConnectionSecurity, ConnectionSecuritySpec, Secret};

use crate::{
    ConnectionInfo, ConnectionSettings, DiscoveredDatabase, DiscoveryResult, ImportCandidate, ImportSource,
    NewConnection, ParsedConnection, ProviderRegistration, connstr, discover, import, query_log, registry, reports,
    secrets::SecretStore,
    store::{self, Paths, Store, StoredConnection},
};
mod discovery;
mod route;
#[cfg(feature = "collector")]
pub(crate) use route::CaptureRoutePublication;

#[cfg(feature = "collector")]
pub(crate) use route::revision as native_revision_for;
pub(crate) use route::{RouteStore, SavedRoute};

/// Cleanup results after the connection metadata has been removed.
#[derive(Debug)]
#[must_use = "inspect the password cleanup warning and report retirement result"]
pub struct ConnectionRemoval {
    pub warning: Option<String>,
    pub report_retirement: Result<()>,
}

#[cfg(any(feature = "collector", test))]
const MAX_CACHED_PROVIDERS: usize = 256;

#[cfg_attr(not(any(feature = "collector", test)), allow(dead_code))]
pub(crate) struct CachedProvider {
    route_revision: String,
    spec_digest: String,
    provider: std::sync::Arc<dyn Provider>,
}

pub(crate) struct CachedRouteRetirement<'a> {
    pool: &'a std::sync::Mutex<std::collections::BTreeMap<String, CachedProvider>>,
    name: String,
    revision: String,
}

impl CachedRouteRetirement<'_> {
    pub(crate) fn retire(&self) {
        evict_cached_revision(self.pool, &self.name, &self.revision);
    }
}

fn evict_cached_revision(
    pool: &std::sync::Mutex<std::collections::BTreeMap<String, CachedProvider>>,
    name: &str,
    revision: &str,
) {
    if let Ok(mut pool) = pool.lock()
        && pool.get(name).is_some_and(|entry| entry.route_revision == revision)
    {
        pool.remove(name);
    }
}

/// Proof that a target's engine is admitted by the active roster, a provider driver is installed for it,
/// and the engine profile supports the requested authentication kind.
///
/// Later steps (password/kind validation, TLS/security preparation, SSH validation/attachment,
/// keychain I/O, certificate materialization, token acquisition) require this value so ordering cannot drift.
struct EstablishedTarget {
    engine: ResolvedEngine,
    registration: ProviderRegistration,
}

impl EstablishedTarget {
    fn engine(&self) -> ResolvedEngine {
        self.engine
    }

    fn registration(&self) -> &ProviderRegistration {
        &self.registration
    }
}

struct ProbePreparation {
    spec: ConnectionSpec,
    target: EstablishedTarget,
}

enum SavedProbe<'a> {
    Current,
    Settings(&'a ConnectionSettings),
    Ssh(Option<culprit_core::SshConfig>),
}

pub struct Connections<'a> {
    pub(crate) paths: &'a Paths,
    pub(crate) roster: &'a Roster,
    pub(crate) store: &'a Store,
    pub(crate) secrets: &'a dyn SecretStore,
    pub(crate) authentication: &'a crate::credentials::AuthenticationRegistry,
    pub(crate) cloud: &'a culprit_cloud::CloudServices,
    pub(crate) connection_tokens:
        &'a std::collections::BTreeMap<String, std::sync::Arc<dyn culprit_auth::DatabaseTokenProvider>>,
    pub(crate) database_tokens: Option<&'a dyn culprit_auth::DatabaseTokenProvider>,
    pub(crate) providers: &'a [(EngineId, ProviderRegistration)],
    pub(crate) provider_pool: &'a std::sync::Mutex<std::collections::BTreeMap<String, CachedProvider>>,
    pub(crate) ssh: &'a crate::ssh::Manager,
    pub(crate) source_gates: &'a crate::source_operation::SourceGates,
    #[cfg(feature = "collector")]
    pub(crate) qualification_bindings: &'a std::sync::Arc<crate::qualification_bindings::QualificationBindings>,
}

impl<'a> Connections<'a> {
    pub(crate) fn cached_route_retirement(&self, route: &SavedRoute) -> CachedRouteRetirement<'a> {
        CachedRouteRetirement { pool: self.provider_pool, name: route.name.clone(), revision: route.revision.clone() }
    }
}

impl Connections<'_> {
    pub(crate) fn durable_routes(&self) -> RouteStore {
        RouteStore {
            store: Store::new(self.paths),
            #[cfg(feature = "collector")]
            qualifications: self.qualification_bindings.clone(),
        }
    }

    pub(crate) fn evict_cached_provider(&self, name: &str) {
        if let Ok(mut pool) = self.provider_pool.lock() {
            pool.remove(name);
        }
    }

    pub(crate) fn clear_cached_providers(&self) {
        if let Ok(mut pool) = self.provider_pool.lock() {
            pool.clear();
        }
    }

    /// Forget device-code sign-ins: in-memory tokens and stored refresh tokens for every tenant the saved connections use.
    /// The Azure CLI's own login is untouched (`az logout`). Returns how many stored sign-ins were removed.
    ///
    /// Intentionally includes saved connections whose engine is no longer admitted so the user can always sign out of
    /// everything; `sign_out_connections` scopes each authentication provider to its own `AuthKind` and secret namespace.
    pub(crate) fn sign_out(&self) -> Result<usize> {
        self.clear_cached_providers();
        let connections = self.store.list()?.into_iter().map(|(_, stored)| stored.spec()).collect::<Vec<_>>();
        self.authentication.sign_out_connections(&connections, self.secrets)
    }

    #[cfg(any(feature = "collector", test))]
    fn open_provider(&self, spec: &ConnectionSpec) -> Result<Box<dyn Provider>> {
        self.selected_registration(registry::engine(spec)?).and_then(|registration| registration.open(spec))
    }

    fn open_provider_in(&self, spec: &ConnectionSpec, engine: ResolvedEngine) -> Result<Box<dyn Provider>> {
        let connection = ResolvedConnection::open(spec, engine)?;
        self.registration_in(engine)?.open_unobserved_in(connection)
    }

    pub(crate) fn registration_in(&self, engine: ResolvedEngine) -> Result<ProviderRegistration> {
        self.selected_driver_registration(&engine.id()).map_err(|error| error.for_admitted_engine(engine))
    }

    #[cfg(any(feature = "collector", test))]
    pub(crate) fn selected_registration(&self, engine: &EngineId) -> Result<ProviderRegistration> {
        self.selected_driver_registration(engine).map_err(|error| error.for_engine(engine))
    }

    pub(crate) fn selected_driver_registration(
        &self,
        engine: &EngineId,
    ) -> std::result::Result<ProviderRegistration, registry::DriverSelectionError> {
        match self.providers.iter().find(|(selected, _)| selected == engine) {
            Some((_, registration)) => {
                if registration.engine() != engine {
                    return Err(registry::DriverSelectionError::Registration(
                        culprit_core::EngineRefusal::InvalidSource.into(),
                    ));
                }
                Ok(registration.clone())
            }
            None => registry::driver_registration(engine),
        }
    }

    fn connection_registration(&self, name: &str) -> Result<ProviderRegistration> {
        let stored = self.store.get(name)?;
        self.connection_registration_at(name, &stored)
    }

    pub(crate) fn connection_registration_at(
        &self,
        name: &str,
        stored: &StoredConnection,
    ) -> Result<ProviderRegistration> {
        self.connection_registration_at_in(name, stored, None)
    }

    pub(crate) fn connection_registration_at_in(
        &self,
        _name: &str,
        stored: &StoredConnection,
        roster: Option<&Roster>,
    ) -> Result<ProviderRegistration> {
        let engine = roster.unwrap_or(self.roster).require(&stored.engine)?;
        let registration = self.registration_in(engine)?;
        #[cfg(feature = "collector")]
        let registration =
            registration.with_installed(self.qualification_bindings.receipts(_name, &route::revision(stored)?)?)?;
        Ok(registration)
    }

    #[cfg(feature = "collector")]
    pub(crate) fn native_route_revision(&self, name: &str) -> Result<String> {
        route::revision(&self.store.get(name)?)
    }

    #[cfg(feature = "collector")]
    pub(crate) fn profile_registration_in(
        &self,
        name: &str,
        request: &culprit_core::telemetry::CollectionRequest,
        profile: &culprit_core::telemetry::SourceProfileAdmission,
        roster: &Roster,
    ) -> Result<ProviderRegistration> {
        let stored = self.store.get(name)?;
        self.profile_registration_at_in(name, request, profile, &stored, roster)
    }

    #[cfg(feature = "collector")]
    fn profile_registration_at_in(
        &self,
        name: &str,
        request: &culprit_core::telemetry::CollectionRequest,
        profile: &culprit_core::telemetry::SourceProfileAdmission,
        stored: &StoredConnection,
        roster: &Roster,
    ) -> Result<ProviderRegistration> {
        let native_revision = route::revision(stored)?;
        if self.qualification_bindings.route_revision(name, &native_revision)? != profile.route_revision() {
            return Err(culprit_core::telemetry::CollectionStop::SourceChanged.error());
        }
        let installed = self.qualification_bindings.receipts(name, &native_revision)?;
        if profile.qualification().is_some_and(|receipt| !installed.contains(receipt)) {
            return Err(culprit_core::telemetry::CollectionStop::SourceChanged.error());
        }
        let engine = roster.require(&stored.engine)?;
        let registration = self.registration_in(engine)?.with_installed(installed)?;
        registration.validate_profile(request, profile)?;
        Ok(registration)
    }

    #[cfg(all(feature = "collector", test))]
    pub(crate) fn bound_profile(
        &self,
        name: &str,
        request: &culprit_core::telemetry::CollectionRequest,
        requested: &culprit_core::telemetry::SourceProfileAdmission,
    ) -> Result<culprit_core::telemetry::SourceProfileAdmission> {
        self.bound_profile_in(name, request, requested, &culprit_portable_roster::builtin_roster())
    }

    #[cfg(feature = "collector")]
    pub(crate) fn bound_profile_in(
        &self,
        name: &str,
        request: &culprit_core::telemetry::CollectionRequest,
        requested: &culprit_core::telemetry::SourceProfileAdmission,
        roster: &Roster,
    ) -> Result<culprit_core::telemetry::SourceProfileAdmission> {
        let stored = self.store.get(name)?;
        self.profile_registration_at_in(name, request, requested, &stored, roster)?;
        let Some(receipt) = requested.qualification() else {
            return Ok(requested.clone());
        };
        #[cfg(test)]
        route_change_test::after_snapshot();
        let route = route::revision(&stored)?;
        if self.native_route_revision(name)? != route {
            return Err(culprit_core::telemetry::CollectionStop::SourceChanged.error());
        }
        let binding = self
            .qualification_bindings
            .profile_binding(name, &route, receipt)?
            .ok_or_else(|| culprit_core::telemetry::CollectionStop::SourceChanged.error())?;
        culprit_core::telemetry::SourceProfileAdmission::new(
            requested.route_revision().into(),
            receipt.clone(),
            request.budget.clone(),
            move || binding.is_active(),
        )
    }

    pub(crate) fn telemetry_recipes(&self, name: &str) -> Result<Vec<culprit_core::telemetry::RecipeDescriptor>> {
        Ok(self.connection_registration(name)?.telemetry_recipes().to_vec())
    }

    pub(crate) fn qualification_component(&self, name: &str) -> Result<Option<culprit_core::ComponentVersion>> {
        let engine = self.roster.require(&self.store.get(name)?.engine)?;
        Ok(self.registration_in(engine)?.qualification_component().cloned())
    }

    #[cfg(feature = "collector")]
    pub(crate) fn verify_builtin_safety(
        &self,
        name: &str,
        policy: &culprit_core::telemetry::BuiltinRecipeSafety,
    ) -> Result<bool> {
        self.connection_registration(name)?.verify_builtin_safety(policy)
    }

    pub(crate) fn verify_telemetry_cost(
        &self,
        name: &str,
        receipt: &culprit_core::telemetry::RecipeCostReceipt,
        source: &culprit_core::telemetry::CollectionDescription,
        record: &culprit_core::telemetry::ExportedRecord,
    ) -> Result<bool> {
        self.connection_registration(name)?.verify_cost(receipt, source, record)
    }

    pub fn connections(&self) -> Result<Vec<ConnectionInfo>> {
        self.store.list()?.into_iter().map(|(name, stored)| self.info(&name, &stored)).collect()
    }

    pub fn connection(&self, name: &str) -> Result<ConnectionInfo> {
        let stored = self.store.get(name)?;
        self.info(name, &stored)
    }

    pub(crate) fn connection_in(&self, name: &str, roster: &Roster) -> Result<(ConnectionInfo, ResolvedEngine)> {
        self.info_in(name, &self.store.get(name)?, roster)
    }

    pub(crate) fn connection_by_id(&self, id: &str) -> Result<Option<ConnectionInfo>> {
        self.store.find_by_id(id)?.map(|(name, stored)| self.info(&name, &stored)).transpose()
    }

    pub(crate) fn connection_at_route_in(
        &self,
        route: &SavedRoute,
        roster: &Roster,
    ) -> Result<(ConnectionInfo, ResolvedEngine)> {
        self.info_in(&route.name, &route.stored, roster)
    }

    fn info(&self, name: &str, stored: &StoredConnection) -> Result<ConnectionInfo> {
        self.info_in(name, stored, self.roster).map(|(info, _)| info)
    }

    pub(crate) fn info_in(
        &self,
        name: &str,
        stored: &StoredConnection,
        roster: &Roster,
    ) -> Result<(ConnectionInfo, ResolvedEngine)> {
        let engine = roster.require(&stored.engine)?;
        let spec = stored.spec();
        let security = ResolvedConnection::open(&spec, engine)?.connection_security()?;
        Ok((self.info_with_security(name, stored, security, Some(engine)), engine))
    }

    fn info_with_security(
        &self,
        name: &str,
        stored: &StoredConnection,
        security: Option<ConnectionSecurityInfo>,
        engine: Option<ResolvedEngine>,
    ) -> ConnectionInfo {
        let spec = stored.spec();
        let display = connstr::describe_in(&spec, is_file_route(&spec, engine));
        ConnectionInfo {
            save_warning: None,
            security,
            name: name.to_string(),
            engine: stored.engine.clone(),
            environment: stored.environment,
            host: stored.host.clone(),
            port: stored.port,
            database: stored.database.clone(),
            user: stored.user.clone(),
            auth: stored.auth.clone(),
            has_secret: stored.auth == AuthKind::PASSWORD
                && (stored.password_env.is_some() || stored.password_account.is_some()),
            display,
            last_report: reports::latest_summary(&self.paths.reports_dir(&stored.id), None),
            agent_access: stored.agent.unwrap_or_default(),
            query_log: stored.query_log.clone(),
            ssh: stored.ssh.clone(),
        }
    }

    /// Read the statements from this log on every scan of `name` (`None` stops). The file must exist; it is kept as an
    /// absolute path, so a scan from any directory finds it.
    /// It must hold statements in a format Culprit reads, so a wrong file (or one the framework writes without SQL) is
    /// said now rather than at the next scan. `None` stops reading one, and stops looking for one too.
    pub(crate) fn set_query_log(&self, name: &str, path: Option<&std::path::Path>) -> Result<ConnectionInfo> {
        let query_log = match path {
            None => None,
            Some(path) => {
                let absolute = std::fs::canonicalize(path).map_err(|e| {
                    Error::new(
                        ErrorCode::NotFound,
                        t!(
                            "engine.connection.unreadable_log",
                            path = path.display().to_string(),
                            error = e.to_string()
                        ),
                    )
                    .with_hint(t!("engine.connection.unreadable_log_hint"))
                })?;
                if !absolute.is_file() {
                    return Err(Error::invalid(t!(
                        "engine.connection.not_a_file",
                        path = absolute.display().to_string()
                    )));
                }
                query_log::recognize(&absolute)?;
                Some(absolute.to_string_lossy().into_owned())
            }
        };
        self.store.update(name, |stored| {
            stored.query_log = query_log;
            stored.no_query_log = path.is_none();
        })?;
        self.connection(name)
    }

    /// The log a file database's application writes beside it, found and saved on the connection when it has none and
    /// the person didn't remove one ([`query_log::discover`]).
    pub(crate) fn discover_query_log_on(
        &self,
        route: &SavedRoute,
        engine: culprit_core::ResolvedEngine,
    ) -> Result<Option<(std::path::PathBuf, SavedRoute)>> {
        if route.stored.engine != engine.id() || engine.spec().abilities().sessions {
            return Ok(None);
        }
        let Some((path, stored)) = self.discover_query_log_for_file(&route.name, &route.stored) else {
            return Ok(None);
        };
        let successor = SavedRoute {
            name: route.name.clone(),
            revision: self.revision_for(&route.name, &stored)?,
            stored,
            changed: route.changed,
            required_access: route.required_access,
        };
        Ok(Some((path, successor)))
    }

    fn discover_query_log_for_file(
        &self,
        name: &str,
        stored: &StoredConnection,
    ) -> Option<(std::path::PathBuf, StoredConnection)> {
        if stored.query_log.is_some() || stored.no_query_log {
            return None;
        }
        let revision = self.revision_for(name, stored).ok()?;
        let found = query_log::discover(&culprit_core::expand_home(stored.database.as_deref()?))?;
        let (saved, stored) = self
            .store
            .try_update_with_row(name, |stored| {
                crate::RequestOperation::check_cancellation()?;
                if self.revision_for(name, stored)? != revision {
                    return Err(store::connection_not_found(name));
                }
                if stored.query_log.is_none() && !stored.no_query_log {
                    stored.query_log = Some(found.to_string_lossy().into_owned());
                    return Ok(true);
                }
                Ok(false)
            })
            .ok()?;
        saved.then(|| {
            crate::RequestOperation::query_log_linked();
            (found, stored)
        })
    }

    /// Where to look for a connection's query log: beside the log it reads, else beside its database file (the app's
    /// file picker starts there). `None` for a connection with neither.
    pub(crate) fn query_log_folder(info: &ConnectionInfo) -> Option<std::path::PathBuf> {
        info.query_log
            .as_deref()
            .or(info.database.as_deref())
            .map(culprit_core::expand_home)
            .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
    }

    pub(crate) fn set_connection_settings(&self, name: &str, settings: &ConnectionSettings) -> Result<ConnectionInfo> {
        self.set_connection_settings_with_roster(name, settings, None)
    }

    fn set_connection_settings_with_roster(
        &self,
        name: &str,
        settings: &ConnectionSettings,
        roster: Option<&Roster>,
    ) -> Result<ConnectionInfo> {
        self.store.try_update(name, |stored| {
            let target = self.establish_target(&stored.engine, &stored.auth, roster)?;
            let mut spec = stored.spec();
            prepare_security_for_target(&mut spec, settings.security.as_ref(), &target)?;
            stored.options = spec.options;
            stored.environment = settings.environment;
            Ok(())
        })?;
        self.evict_cached_provider(name);
        match roster {
            Some(roster) => self.connection_in(name, roster).map(|(info, _)| info),
            None => self.connection(name),
        }
    }

    pub(crate) async fn test_connection_settings(
        &self,
        name: &str,
        settings: &ConnectionSettings,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<ServerInfo>> {
        self.probe_saved(name, SavedProbe::Settings(settings), observation, None).await
    }

    async fn settings_spec(
        &self,
        route: &SavedRoute,
        settings: &ConnectionSettings,
        roster: Option<&Roster>,
    ) -> Result<ProbePreparation> {
        let target = self.establish_target(&route.stored.engine, &route.stored.auth, roster)?;
        let mut spec = route.stored.spec();
        self.validate_token_provider(Some(&route.name), &target, &spec.auth)?;
        prepare_security_for_target(&mut spec, settings.security.as_ref(), &target)?;
        spec.environment = settings.environment;
        self.materialize_certificates_for_target(&mut spec, &target)?;
        self.attach_ssh_for_target(&mut spec, &target)?;
        self.resolve_secrets_for_target(&route.name, &route.stored, &mut spec, &target).await?;
        Ok(ProbePreparation { spec, target })
    }

    pub(crate) fn add_connection(&self, new: NewConnection) -> Result<ConnectionInfo> {
        self.save_connection(new, false, None).map(|(info, _)| info)
    }

    pub(crate) fn replace_connection(&self, new: NewConnection) -> Result<(ConnectionInfo, Option<String>)> {
        self.save_connection(new, true, None)
    }

    fn save_connection(
        &self,
        new: NewConnection,
        replace: bool,
        roster: Option<&Roster>,
    ) -> Result<(ConnectionInfo, Option<String>)> {
        store::validate_name(&new.name)?;
        if !replace && self.store.get_optional(&new.name)?.is_some() {
            return Err(Error::invalid(t!("engine.connection.name_taken", name = &new.name))
                .with_hint(t!("engine.connection.replace_hint")));
        }
        let (spec, target) = self.establish_draft(&new, roster)?;
        let engine = target.engine().id();
        let password_env = new.password_env.clone().filter(|v| !v.is_empty());
        let password = spec.password.as_ref().filter(|p| !p.is_empty() && password_env.is_none());
        let id = store::new_connection_id()?;
        #[cfg(test)]
        let id = generated_id_test::take().unwrap_or(id);
        let password_edit = password.map(|_| self.store.lock_password_edits()).transpose()?;
        let password_account = password
            .map(|password| self.stage_password(&target, password, &id, &Store::password_destination(&spec)?, true))
            .transpose()?;
        let stored = StoredConnection {
            id: id.clone(),
            generation: String::new(),
            engine,
            environment: new.environment,
            host: spec.host,
            port: spec.port,
            database: spec.database,
            user: spec.user,
            auth: spec.auth.clone(),
            password_env,
            password_account: password_account.clone(),
            options: spec.options,
            ssh: spec.ssh,
            agent: None,
            query_log: None,
            no_query_log: false,
        };
        let replaced = match self.store.insert_or_replace(&new.name, stored, replace) {
            Ok(previous) => previous,
            Err(err) => {
                let warning =
                    password_account.as_deref().and_then(|account| self.clean_unclaimed_passwords(Some(account)));
                return Err(with_password_cleanup_warning(err, warning.as_deref()));
            }
        };
        let replaced_account = replaced.as_ref().and_then(|row| row.password_account.as_deref());
        let warning = if password_edit.is_some() {
            self.clean_unclaimed_passwords(replaced_account)
        } else {
            replaced_account.and_then(|account| self.try_clean_passwords(Some(account)))
        };
        drop(password_edit);
        if let Some(old) = replaced {
            self.retire_reports_for_id(&new.name, &old.id)
                .map_err(|error| with_password_cleanup_warning(error, warning.as_deref()))?;
        }
        self.retire_legacy_alias_reports(&new.name)
            .map_err(|error| with_password_cleanup_warning(error, warning.as_deref()))?;
        self.evict_cached_provider(&new.name);
        if let Ok(stored) = self.store.get(&new.name) {
            let is_file = match roster {
                Some(roster) => roster.resolve(&stored.engine).is_ok_and(|engine| !engine.spec().abilities().sessions),
                None => self.roster.require(&stored.engine).is_ok_and(|owner| !owner.spec().abilities().sessions),
            };
            if is_file {
                self.discover_query_log_for_file(&new.name, &stored);
            }
        }
        let info = match roster {
            Some(roster) => self.connection_in(&new.name, roster).map(|(info, _)| info),
            None => self.connection(&new.name),
        }
        .map_err(|error| with_password_cleanup_warning(error, warning.as_deref()))?;
        Ok((info, warning))
    }

    /// Store the password for a password-authenticated connection in the OS keychain.
    pub(crate) fn set_password(&self, name: &str, password: &Secret) -> Result<ConnectionInfo> {
        self.set_password_with_roster(name, password, None)
    }

    /// Establish a target in strict order: roster admission -> driver installed -> profile supports auth kind.
    fn establish_target(
        &self,
        engine_id: &EngineId,
        auth: &AuthKind,
        roster: Option<&Roster>,
    ) -> Result<EstablishedTarget> {
        let engine = roster.unwrap_or(self.roster).require(engine_id)?;
        self.establish_target_for_engine(engine, auth)
    }

    /// Establish a target for a caller-admitted engine: driver installed -> profile supports auth kind.
    fn establish_target_for_engine(
        &self,
        engine: ResolvedEngine,
        auth: &AuthKind,
    ) -> Result<EstablishedTarget> {
        let registration = self.registration_in(engine)?;
        self.validate_supported_auth(engine, auth)?;
        Ok(EstablishedTarget { engine, registration })
    }

    /// Establish a saved target in strict order:
    /// existence -> roster admission -> driver installed -> profile supports auth kind.
    fn establish_saved_target(
        &self,
        name: &str,
        roster: Option<&Roster>,
    ) -> Result<(StoredConnection, EstablishedTarget)> {
        let stored = self.store.get(name)?;
        let target = self.establish_target(&stored.engine, &stored.auth, roster)?;
        Ok((stored, target))
    }

    /// Parse draft identity and establish its target before password-vs-kind, TLS/security, or SSH checks.
    fn establish_draft_target(
        &self,
        new: &NewConnection,
        roster: Option<&Roster>,
    ) -> Result<(ConnectionSpec, EstablishedTarget)> {
        let active_roster = roster.unwrap_or(self.roster);
        let (spec, _) = parse_draft_identity(new, active_roster)?;
        let engine_id = spec.engine.clone().ok_or_else(|| {
            Error::invalid(t!("engine.connection.unknown_engine")).with_hint(t!("engine.connection.choose_engine_hint"))
        })?;
        let target = self.establish_target(&engine_id, &spec.auth, Some(active_roster))?;
        Ok((spec, target))
    }

    /// Establish a draft target in strict order:
    /// parse identity -> roster admission -> driver installed -> profile supports auth kind,
    /// and only then validate password-vs-kind, TLS/security, and SSH against the established target.
    fn establish_draft(
        &self,
        new: &NewConnection,
        roster: Option<&Roster>,
    ) -> Result<(ConnectionSpec, EstablishedTarget)> {
        let (mut spec, target) = self.establish_draft_target(new, roster)?;
        finalize_draft_spec(new, &mut spec, &target)?;
        Ok((spec, target))
    }

    pub(crate) fn validate_supported_auth(&self, engine: ResolvedEngine, auth: &AuthKind) -> Result<()> {
        engine.spec().require_auth_kind(auth.as_str(), &t!("engine.credentials.auth_unavailable"))
    }

    fn validate_token_provider(&self, name: Option<&str>, _target: &EstablishedTarget, auth: &AuthKind) -> Result<()> {
        if auth.uses_token_provider() {
            if let Some(provider) = name
                .and_then(|name| self.connection_tokens.get(name).map(std::sync::Arc::as_ref))
                .or(self.database_tokens)
            {
                if provider.auth_kind() != *auth {
                    return Err(Error::invalid(t!("engine.credentials.invalid_profile")));
                }
            } else if !self.authentication.has_provider(auth) {
                return Err(Error::new(ErrorCode::Unsupported, t!("engine.credentials.auth_unavailable")));
            }
        }
        Ok(())
    }

    fn validate_password_target_with_roster(
        &self,
        name: &str,
        roster: Option<&Roster>,
    ) -> Result<(StoredConnection, EstablishedTarget)> {
        let (stored, target) = self.establish_saved_target(name, roster)?;
        if !stored.auth.is_password() {
            return Err(Error::invalid(t!("engine.connection.not_password_auth", name = name)));
        }
        Ok((stored, target))
    }

    fn set_password_with_roster(
        &self,
        name: &str,
        password: &Secret,
        roster: Option<&Roster>,
    ) -> Result<ConnectionInfo> {
        let (stored, target) = self.validate_password_target_with_roster(name, roster)?;
        if password.is_empty() {
            return Err(Error::invalid(t!("engine.connection.empty_password")));
        }
        let revision = self.revision_for(name, &stored)?;
        let _password_edit = self.store.lock_password_edits()?;
        if self.route_revision(name)? != revision {
            return Err(culprit_core::SessionActionTarget::changed());
        }
        let account =
            self.stage_password(&target, password, &stored.id, &Store::password_destination(&stored.spec())?, false)?;
        let updated = self.store.try_update(name, |current| {
            if current.id != stored.id || self.revision_for(name, current)? != revision {
                return Err(culprit_core::SessionActionTarget::changed());
            }
            current.password_account = Some(account.clone());
            current.password_env = None;
            Ok(current.clone())
        });
        let updated = match updated {
            Ok(updated) => {
                self.clean_unclaimed_passwords(None);
                updated
            }
            Err(error) => {
                let warning = self.clean_unclaimed_passwords(Some(&account));
                return Err(with_password_cleanup_warning(error, warning.as_deref()));
            }
        };
        self.evict_cached_provider(name);
        match roster {
            Some(roster) => self.info_in(name, &updated, roster).map(|(info, _)| info),
            None => self.info(name, &updated),
        }
    }

    /// Forget the connection and retire its saved reports. Return a warning if its password may still be in the keychain.
    ///
    /// Intentionally cleans up the keychain even when the connection's engine is no longer admitted by the roster
    /// or has no driver installed, so removing an orphaned connection never leaves stale secrets behind.
    pub(crate) fn remove_connection(&self, name: &str) -> Result<ConnectionRemoval> {
        let stored = self.store.remove(name)?;
        self.evict_cached_provider(name);
        let warning = stored.password_account.as_deref().and_then(|account| self.try_clean_passwords(Some(account)));
        let report_retirement = self.retire_reports_for_id(name, &stored.id);
        Ok(ConnectionRemoval { warning, report_retirement })
    }

    /// Persist the cleanup record before writing any secret. The caller holds the separate password-edit lock
    /// and has already established the target.
    fn stage_password(
        &self,
        _target: &EstablishedTarget,
        password: &Secret,
        id: &str,
        destination: &str,
        reserve_new_id: bool,
    ) -> Result<String> {
        let account = self.store.stage_password_account_for(id, destination, reserve_new_id)?;
        if let Err(error) = self.secrets.set(&account, password) {
            let warning = self.clean_unclaimed_passwords(Some(&account));
            return Err(with_password_cleanup_warning(error, warning.as_deref()));
        }
        Ok(account)
    }

    fn try_clean_passwords(&self, report_account: Option<&str>) -> Option<String> {
        let Ok(Some(_password_edit)) = self.store.try_lock_password_edits() else {
            return report_account.map(Self::password_cleanup_warning);
        };
        self.clean_unclaimed_passwords(report_account)
    }

    /// The edit lock prevents an in-flight account from being collected. Store reads and writes release the metadata
    /// lock before keychain I/O, so a keychain adapter can wait or perform an independent metadata edit.
    fn clean_unclaimed_passwords(&self, report_account: Option<&str>) -> Option<String> {
        let Ok(accounts) = self.store.unclaimed_password_accounts() else {
            return report_account.map(Self::password_cleanup_warning);
        };
        let mut warning = None;
        for account in accounts {
            let deleted = self.store.authorize_password_cleanup(&account).and_then(|permitted| {
                if permitted {
                    self.secrets.delete(&account)?;
                    self.store.finish_password_cleanup(&account)?;
                }
                Ok(())
            });
            if deleted.is_err() && report_account == Some(account.as_str()) {
                warning = Some(Self::password_cleanup_warning(&account));
            }
        }
        warning
    }

    fn password_cleanup_warning(account: &str) -> String {
        t!("engine.connection.password_cleanup_warning", service = crate::secrets::KEYCHAIN_SERVICE, account = account)
    }

    fn retire_reports_for_id(&self, alias: &str, id: &str) -> Result<()> {
        self.retire_unowned_reports(id, alias)
    }

    fn retire_legacy_alias_reports(&self, name: &str) -> Result<()> {
        self.retire_unowned_reports(name, name)
    }

    fn retire_unowned_reports(&self, id: &str, label: &str) -> Result<()> {
        let directory = self.paths.reports_dir(id);
        if !directory.exists() {
            return Ok(());
        }
        let _lock = crate::private_fs::lock(&self.paths.connections_file())
            .map_err(|error| Error::internal(error.to_string()))?;
        let key = store::report_key(id);
        if !directory.exists() || self.store.list_locked()?.iter().any(|(_, saved)| store::report_key(&saved.id) == key)
        {
            return Ok(());
        }
        self.move_to_removed(&directory, &store::safe_file_name(label))
    }

    fn move_to_removed(&self, dir: &std::path::Path, label: &str) -> Result<()> {
        let removed = self.paths.removed_reports_dir();
        crate::private_fs::create_dir(&removed).map_err(|e| Error::internal(format!("{}: {e}", removed.display())))?;
        let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
        let mut to = removed.join(format!("{label}-{stamp}"));
        for n in 2.. {
            if !to.exists() {
                break;
            }
            to = removed.join(format!("{label}-{stamp}-{n}"));
        }
        std::fs::rename(dir, &to).map_err(|e| {
            Error::internal(format!("{}: {e}", dir.display())).with_hint(t!("engine.connection.removed_reports_hint"))
        })
    }

    /// Mark a connection production, staging, development or local. Production refuses session kills and asks before
    /// anything that changes data.
    pub(crate) fn set_environment(&self, name: &str, environment: Environment) -> Result<ConnectionInfo> {
        self.store.update(name, |stored| stored.environment = environment)?;
        self.evict_cached_provider(name);
        self.connection(name)
    }

    pub(crate) fn set_ssh(&self, name: &str, ssh: Option<culprit_core::SshConfig>) -> Result<ConnectionInfo> {
        self.set_ssh_with_roster(name, ssh, None)
    }

    fn set_ssh_with_roster(
        &self,
        name: &str,
        ssh: Option<culprit_core::SshConfig>,
        roster: Option<&Roster>,
    ) -> Result<ConnectionInfo> {
        self.store.try_update(name, |stored| {
            let target = self.establish_target(&stored.engine, &stored.auth, roster)?;
            let mut spec = stored.spec();
            validate_ssh_for_target(&mut spec, ssh, &target)?;
            stored.ssh = spec.ssh;
            Ok(())
        })?;
        self.evict_cached_provider(name);
        match roster {
            Some(roster) => self.connection_in(name, roster).map(|(info, _)| info),
            None => self.connection(name),
        }
    }

    /// Rename (re-alias) a connection. Keychain secrets and report folders are keyed by the connection's immutable
    /// internal ID, so renaming is an atomic metadata update in `connections.toml` with no secret or directory moves.
    pub(crate) fn rename_connection(&self, old: &str, new: &str) -> Result<ConnectionInfo> {
        store::validate_name(new)?;
        self.store.rename(old, new)?;
        self.evict_cached_provider(old);
        self.evict_cached_provider(new);
        self.retire_legacy_alias_reports(new)?;
        self.connection(new)
    }

    /// Connections other tools on this machine keep (all tools when `source` is `None`), marked with the saved connection that
    /// already points at the same database. Reads metadata only; never passwords.
    pub(crate) fn import_candidates(&self, source: Option<ImportSource>) -> Result<Vec<ImportCandidate>> {
        Ok(self.prepared_import_candidates(source)?.candidates.into_iter().map(import::PreparedImport::into_candidate).collect())
    }

    pub(crate) fn prepared_import_candidates(
        &self,
        source: Option<ImportSource>,
    ) -> Result<import::PreparedImportScan> {
        self.prepared_import_candidates_in(source, None)
    }

    fn prepared_import_candidates_in(
        &self,
        source: Option<ImportSource>,
        roster: Option<&Roster>,
    ) -> Result<import::PreparedImportScan> {
        let mut scan = import::scan_prepared_in(source, roster.unwrap_or(self.roster));
        import::reconcile_in(
            scan.candidates.iter_mut().map(|candidate| &mut candidate.row),
            &self.store.list()?,
            roster.unwrap_or(self.roster),
        );
        Ok(scan)
    }

    /// Connections in one file another tool wrote (`settings.json`, `data-sources.json`, `dataSources.xml`).
    pub(crate) fn import_file(
        &self,
        path: &std::path::Path,
        source: Option<ImportSource>,
    ) -> Result<Vec<ImportCandidate>> {
        self.import_file_in(path, source, None)
    }

    fn import_file_in(
        &self,
        path: &std::path::Path,
        source: Option<ImportSource>,
        roster: Option<&Roster>,
    ) -> Result<Vec<ImportCandidate>> {
        Ok(self.import_file_scan_in(path, source, roster)?.candidates)
    }

    fn import_file_scan_in(
        &self,
        path: &std::path::Path,
        source: Option<ImportSource>,
        roster: Option<&Roster>,
    ) -> Result<import::ImportScan> {
        let source = match source {
            Some(s) => s,
            None => import::guess_source(path)?,
        };
        let mut scan = import::read_prepared_file_in(source, path, roster.unwrap_or(self.roster))?;
        import::reconcile_in(
            scan.candidates.iter_mut().map(|candidate| &mut candidate.row),
            &self.store.list()?,
            roster.unwrap_or(self.roster),
        );
        Ok(import::ImportScan {
            candidates: scan.candidates.into_iter().map(import::PreparedImport::into_candidate).collect(),
            skipped: scan.skipped,
        })
    }

    /// Save imported connections. All are checked before any is written; password connections ask for their password later.
    pub(crate) fn import_connections(&self, items: &[ImportCandidate]) -> Result<Vec<ConnectionInfo>> {
        self.import_connections_in(items, None)
    }

    fn import_connections_in(&self, items: &[ImportCandidate], roster: Option<&Roster>) -> Result<Vec<ConnectionInfo>> {
        let active_roster = roster.unwrap_or(self.roster);
        let rows = items
            .iter()
            .map(|candidate| {
                self.establish_target(&candidate.engine, &candidate.auth, Some(active_roster))?;
                let (stored, _) = import::prepare_in(candidate, active_roster)?;
                Ok((candidate.alias.clone(), stored))
            })
            .collect::<Result<Vec<_>>>()?;
        self.save_reviewed_rows_in(rows, &mut || {}, Some(active_roster))
    }

    pub(crate) fn save_reviewed_rows(
        &self,
        rows: Vec<(String, StoredConnection)>,
        retire: &mut dyn FnMut(),
    ) -> Result<Vec<ConnectionInfo>> {
        self.save_reviewed_rows_in(rows, retire, Some(self.roster))
    }

    fn save_reviewed_rows_in(
        &self,
        rows: Vec<(String, StoredConnection)>,
        retire: &mut dyn FnMut(),
        roster: Option<&Roster>,
    ) -> Result<Vec<ConnectionInfo>> {
        let security = rows
            .iter()
            .map(|(_, row)| {
                let target = self.establish_target(&row.engine, &row.auth, roster)?;
                let engine = target.engine();
                let spec = row.spec();
                ResolvedConnection::open(&spec, engine)?.validate_security()?;
                Ok((security_for_route(Some(engine)), Some(engine)))
            })
            .collect::<Result<Vec<_>>>()?;
        #[cfg(test)]
        batch_save_test::before_commit();
        let committed = self.store.insert_batch(rows)?;
        retire();
        let projected = committed
            .into_iter()
            .zip(security)
            .map(|((name, stored), (security, engine))| {
                let projected = security
                    .as_ref()
                    .map(|security| culprit_core::describe_connection_security(security, &stored.spec()))
                    .transpose()?;
                let mut info = self.info_with_security(&name, &stored, projected, engine);
                if self.retire_legacy_alias_reports(&name).is_err() {
                    info.save_warning = Some(crate::types::ConnectionSaveWarning::LegacyReportsNotMoved);
                }
                Ok(info)
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(projected)
    }

    /// Replace the `rds` placeholder in certificate-authority options with the bundled RDS authorities on disk.
    #[cfg(test)]
    fn materialize_certificates(&self, spec: &mut ConnectionSpec) -> Result<()> {
        let owner = spec.engine.as_ref().map(crate::fixture_admission::fixture_engine);
        let security = security_for_route(owner);
        self.materialize_certificates_with_security(spec, security.as_ref())
    }

    fn materialize_certificates_with_security(
        &self,
        spec: &mut ConnectionSpec,
        security: Option<&culprit_core::ConnectionSecuritySpec>,
    ) -> Result<()> {
        let Some(security) = security else {
            return Ok(());
        };
        let keys: Vec<String> = spec
            .options
            .iter()
            .filter(|(k, v)| {
                v.as_str() == aws::RDS_CA && security.ca_aliases.iter().any(|alias| alias.eq_ignore_ascii_case(k))
            })
            .map(|(k, _)| k.clone())
            .collect();
        if keys.is_empty() {
            return Ok(());
        }
        #[cfg(feature = "auth-aws")]
        {
            let path = crate::credentials::rds_ca_file(&self.paths.data)?.to_string_lossy().into_owned();
            for key in &keys {
                spec.options.insert(key.clone(), path.clone());
            }
            spec.bundled_rds_ca_options.extend(keys);
            Ok(())
        }
        #[cfg(not(feature = "auth-aws"))]
        {
            Err(Error::new(ErrorCode::Unsupported, t!("engine.credentials.rds_ca_unavailable")))
        }
    }

    fn materialize_certificates_for_target(&self, spec: &mut ConnectionSpec, target: &EstablishedTarget) -> Result<()> {
        let security = security_for_route(Some(target.engine()));
        self.materialize_certificates_with_security(spec, security.as_ref())
    }

    fn attach_ssh_for_target(&self, spec: &mut ConnectionSpec, target: &EstablishedTarget) -> Result<()> {
        self.ssh.attach_in(spec, Some(target.engine()))
    }

    /// Open a provider for a saved connection, resolving the password from the keychain or a fresh Entra token.
    #[cfg(test)]
    pub(crate) async fn provider(&self, name: &str) -> Result<Box<dyn Provider>> {
        let stored = self.store.get(name)?;
        self.provider_from_saved(name, &stored, stored.ssh.clone()).await
    }

    #[cfg(test)]
    pub(crate) async fn provider_in(&self, name: &str, roster: &Roster) -> Result<Box<dyn Provider>> {
        let stored = self.store.get(name)?;
        let (spec, target) = self.saved_spec_in(name, &stored, stored.ssh.clone(), Some(roster)).await?;
        self.open_provider_in(&spec, target.engine())
    }

    #[cfg(test)]
    pub(crate) async fn cached_provider(&self, name: &str) -> Result<std::sync::Arc<dyn Provider>> {
        let route = self.saved_route(name)?;
        let spec = self.spec_at_route(&route).await?;
        self.open_or_reuse_provider(name, &route.revision, &spec, None)
    }

    #[cfg(any(feature = "collector", test))]
    fn open_or_reuse_provider(
        &self,
        name: &str,
        route_revision: &str,
        spec: &ConnectionSpec,
        engine: Option<ResolvedEngine>,
    ) -> Result<std::sync::Arc<dyn Provider>> {
        let open = || match engine {
            Some(engine) => self.open_provider_in(spec, engine),
            None => self.open_provider(spec),
        };
        if spec.transport.is_some() {
            return Ok(std::sync::Arc::from(open()?));
        }
        let digest = spec_cache_digest(route_revision, spec, engine);
        if let Ok(pool) = self.provider_pool.lock()
            && let Some(cached) = pool.get(name)
            && cached.spec_digest == digest
            && cached.provider.source_shutdown() == culprit_core::telemetry::SourceShutdown::Quiescent
        {
            return Ok(cached.provider.clone());
        }
        let provider: std::sync::Arc<dyn Provider> = std::sync::Arc::from(open()?);
        if let Ok(mut pool) = self.provider_pool.lock() {
            pool.retain(|_, entry| {
                entry.provider.source_shutdown() == culprit_core::telemetry::SourceShutdown::Quiescent
            });
            if !pool.contains_key(name)
                && pool.len() >= MAX_CACHED_PROVIDERS
                && let Some(evict) = pool.keys().next().cloned()
            {
                pool.remove(&evict);
            }
            pool.insert(
                name.to_owned(),
                CachedProvider {
                    route_revision: route_revision.into(),
                    spec_digest: digest,
                    provider: provider.clone(),
                },
            );
        }
        Ok(provider)
    }

    pub(crate) fn route_revision(&self, name: &str) -> Result<String> {
        self.revision_for(name, &self.store.get(name)?)
    }

    pub(crate) fn revision_for(&self, _name: &str, stored: &StoredConnection) -> Result<String> {
        let native = route::revision(stored)?;
        #[cfg(feature = "collector")]
        let native = self.qualification_bindings.route_revision(_name, &native)?;
        Ok(native)
    }

    #[cfg(test)]
    pub(crate) fn agent_route(&self, alias: &str) -> Result<SavedRoute> {
        self.agent_route_from(alias, self.store.get(alias)?)
    }

    pub(crate) fn agent_route_from(&self, alias: &str, stored: StoredConnection) -> Result<SavedRoute> {
        Ok(SavedRoute {
            name: alias.into(),
            revision: self.revision_for(alias, &stored)?,
            stored,
            changed: store::connection_not_found,
            required_access: Some(crate::AgentAccess::Stats),
        })
    }

    pub(crate) fn saved_route(&self, name: &str) -> Result<SavedRoute> {
        self.capture_saved_route(name, self.store.get(name)?)
    }

    pub(crate) fn optional_saved_route(&self, name: &str) -> Result<Option<SavedRoute>> {
        self.store.get_optional(name)?.map(|stored| self.capture_saved_route(name, stored)).transpose()
    }

    fn capture_saved_route(&self, name: &str, stored: StoredConnection) -> Result<SavedRoute> {
        #[cfg(test)]
        route_change_test::after_snapshot();
        self.saved_route_from(name, stored)
    }

    fn saved_route_from(&self, name: &str, stored: StoredConnection) -> Result<SavedRoute> {
        Ok(SavedRoute {
            name: name.into(),
            revision: self.revision_for(name, &stored)?,
            stored,
            changed: |_| culprit_core::SessionActionTarget::changed(),
            required_access: None,
        })
    }

    pub(crate) fn require_current_route(&self, route: &SavedRoute) -> Result<()> {
        let owner = if route.required_access.is_some() {
            self.store.find_agent_route(route)?
        } else {
            self.store.find_route_owner(&route.name, &route.stored.id)?
        };
        self.match_route_row(route, owner)?.map(|_| ()).ok_or_else(|| route.changed_error())
    }

    pub(crate) fn current_route_row_locked(&self, route: &SavedRoute) -> Result<Option<StoredConnection>> {
        let current = match route.required_access {
            Some(access) => self.store.find_granted_by_id_locked(&route.name, &route.stored.id, access)?,
            None => self.store.find_by_id_locked(&route.stored.id)?,
        };
        if current.is_none() {
            self.store.retire_generation(&route.stored.generation)?;
        }
        self.match_route_row(route, current)
    }

    fn match_route_row(
        &self,
        route: &SavedRoute,
        current: Option<(String, StoredConnection)>,
    ) -> Result<Option<StoredConnection>> {
        let Some((name, row)) = current else { return Ok(None) };
        if !route.matches_row(&name, &row) || self.revision_for(&name, &row)? != route.revision {
            return Ok(None);
        }
        Ok(Some(row))
    }

    #[cfg(test)]
    async fn spec_at_route(&self, route: &SavedRoute) -> Result<ConnectionSpec> {
        self.spec_at_route_in(route, None).await
    }

    async fn spec_at_route_in(&self, route: &SavedRoute, roster: Option<&Roster>) -> Result<ConnectionSpec> {
        self.require_current_route(route)?;
        let spec = self.saved_spec_in(&route.name, &route.stored, route.stored.ssh.clone(), roster).await;
        self.require_current_route(route)?;
        spec.map(|(spec, _)| spec)
    }

    async fn spec_at_route_for_engine(&self, route: &SavedRoute, engine: ResolvedEngine) -> Result<ConnectionSpec> {
        self.require_current_route(route)?;
        let spec = self.saved_spec_for_engine(&route.name, &route.stored, route.stored.ssh.clone(), engine).await;
        self.require_current_route(route)?;
        spec.map(|(spec, _)| spec)
    }

    pub(crate) async fn normal_provider_on(
        &self,
        route: &SavedRoute,
        engine: culprit_core::ResolvedEngine,
        observation: &culprit_core::ProviderOperationObservation,
    ) -> Result<Box<dyn Provider>> {
        if route.stored.engine != engine.id() {
            return Err((route.changed)(&route.name));
        }
        let spec = self.spec_at_route_for_engine(route, engine).await?;
        let connection = culprit_core::ResolvedConnection::open(&spec, engine)?;
        let registration = self
            .selected_driver_registration(&connection.engine().id())
            .map_err(|error| error.for_admitted_engine(connection.engine()))?;
        registration.open_admitted(connection, observation)
    }
    #[cfg(all(test, feature = "collector"))]
    pub(crate) async fn provider_at_route(&self, route: &SavedRoute) -> Result<Box<dyn Provider>> {
        self.open_provider(&self.spec_at_route(route).await?)
    }

    pub(crate) async fn provider_at_route_in(&self, route: &SavedRoute, roster: &Roster) -> Result<Box<dyn Provider>> {
        self.require_current_route(route)?;
        let engine = roster.require(&route.stored.engine)?;
        let spec = self.spec_at_route_in(route, Some(roster)).await?;
        self.open_provider_in(&spec, engine)
    }
    #[cfg(feature = "collector")]
    pub(crate) async fn qualification_source_at_route(
        &self,
        route: &SavedRoute,
        registration: &ProviderRegistration,
        request: &culprit_core::telemetry::CollectionRequest,
        roster: &Roster,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        self.require_current_route(route)?;
        let _engine = roster.require(&route.stored.engine)?;
        let spec = self.spec_at_route_in(route, Some(roster)).await?;
        registration.qualification_source(&spec, request)
    }

    /// Validate the same immutable saved metadata that will supply authentication and native construction.
    #[cfg(all(feature = "collector", test))]
    pub(crate) async fn provider_admitted(
        &self,
        name: &str,
        admission: &culprit_collector_host::fleet::FleetSourceAdmission,
    ) -> Result<std::sync::Arc<dyn Provider>> {
        admission.window.check_start()?;
        let route = self.saved_route(name)?.for_collection();
        self.provider_admitted_on(&route, admission, &culprit_portable_roster::builtin_roster()).await
    }

    #[cfg(feature = "collector")]
    pub(crate) async fn provider_admitted_on(
        &self,
        route: &SavedRoute,
        admission: &culprit_collector_host::fleet::FleetSourceAdmission,
        roster: &Roster,
    ) -> Result<std::sync::Arc<dyn Provider>> {
        admission.window.check_start()?;
        let mut route = route.clone();
        route.changed = |_| culprit_core::telemetry::CollectionStop::SourceChanged.error();
        self.require_current_route(&route)?;
        if admission.route_revision.as_deref().is_some_and(|expected| expected != route.revision) {
            return Err((route.changed)(&route.name));
        }
        let engine = roster.require(&route.stored.engine)?;
        let spec =
            tokio::time::timeout_at(admission.window.start_before(), self.spec_at_route_in(&route, Some(roster))).await;
        self.require_current_route(&route)?;
        let spec = spec.map_err(|_| culprit_core::telemetry::CollectionStop::TimedOut.error())??;
        admission.window.check_start()?;
        self.open_or_reuse_provider(&route.name, &route.revision, &spec, Some(engine))
    }

    #[cfg(test)]
    async fn provider_from_saved(
        &self,
        name: &str,
        stored: &StoredConnection,
        ssh: Option<culprit_core::SshConfig>,
    ) -> Result<Box<dyn Provider>> {
        let spec = self.saved_spec(name, stored, ssh).await?;
        self.open_provider(&spec)
    }

    #[cfg(test)]
    async fn saved_spec(
        &self,
        name: &str,
        stored: &StoredConnection,
        ssh: Option<culprit_core::SshConfig>,
    ) -> Result<ConnectionSpec> {
        self.saved_spec_in(name, stored, ssh, None).await.map(|(spec, _)| spec)
    }

    async fn saved_spec_in(
        &self,
        name: &str,
        stored: &StoredConnection,
        ssh: Option<culprit_core::SshConfig>,
        roster: Option<&Roster>,
    ) -> Result<(ConnectionSpec, EstablishedTarget)> {
        let target = self.establish_target(&stored.engine, &stored.auth, roster)?;
        self.prepare_saved_spec(name, stored, ssh, target).await
    }

    async fn saved_spec_for_engine(
        &self,
        name: &str,
        stored: &StoredConnection,
        ssh: Option<culprit_core::SshConfig>,
        engine: ResolvedEngine,
    ) -> Result<(ConnectionSpec, EstablishedTarget)> {
        let target = self.establish_target_for_engine(engine, &stored.auth)?;
        self.prepare_saved_spec(name, stored, ssh, target).await
    }

    async fn prepare_saved_spec(
        &self,
        name: &str,
        stored: &StoredConnection,
        ssh: Option<culprit_core::SshConfig>,
        target: EstablishedTarget,
    ) -> Result<(ConnectionSpec, EstablishedTarget)> {
        let mut spec = stored.spec();
        self.validate_token_provider(Some(name), &target, &spec.auth)?;
        spec.ssh = ssh;
        ResolvedConnection::open(&spec, target.engine())?.validate_security()?;
        self.materialize_certificates_for_target(&mut spec, &target)?;
        self.attach_ssh_for_target(&mut spec, &target)?;
        self.resolve_secrets_for_target(name, stored, &mut spec, &target).await?;
        Ok((spec, target))
    }

    pub(crate) async fn test_ssh(
        &self,
        name: &str,
        ssh: Option<culprit_core::SshConfig>,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<ServerInfo>> {
        self.probe_saved(name, SavedProbe::Ssh(ssh), observation, None).await
    }

    async fn spec_for_with_roster(
        &self,
        new: &NewConnection,
        roster: Option<&Roster>,
    ) -> Result<(ConnectionSpec, EstablishedTarget)> {
        let (mut spec, target) = self.establish_draft(new, roster)?;
        self.validate_token_provider(None, &target, &spec.auth)?;
        if spec.auth.is_password()
            && new.password.as_ref().is_none_or(Secret::is_empty)
            && let Some(var) = new.password_env.as_deref().filter(|v| !v.is_empty())
        {
            spec.password = std::env::var(var).ok().map(Into::into).or(spec.password);
        }
        self.materialize_certificates_for_target(&mut spec, &target)?;
        self.attach_ssh_for_target(&mut spec, &target)?;
        spec.environment = new.environment;
        self.resolve_token_for_target(None, &mut spec, &target).await?;
        Ok((spec, target))
    }
    pub(crate) async fn probe(
        &self,
        name: &str,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<ServerInfo>> {
        self.probe_saved(name, SavedProbe::Current, observation, None).await
    }

    async fn probe_saved(
        &self,
        name: &str,
        probe: SavedProbe<'_>,
        observation: culprit_core::ProviderOperationObservation,
        roster: Option<&Roster>,
    ) -> Result<culprit_core::ProviderCall<ServerInfo>> {
        observation.require_kind(culprit_core::ProviderReadKind::Probe)?;
        let route = self.saved_route(name)?;
        self.probe_saved_route(route, probe, observation, roster).await
    }

    async fn probe_saved_route(
        &self,
        mut route: SavedRoute,
        probe: SavedProbe<'_>,
        observation: culprit_core::ProviderOperationObservation,
        roster: Option<&Roster>,
    ) -> Result<culprit_core::ProviderCall<ServerInfo>> {
        use culprit_core::telemetry::ConnectionTestKind;
        route.changed = store::connection_not_found;
        let (test, ssh) = match &probe {
            SavedProbe::Current => (None, route.stored.ssh.as_ref()),
            SavedProbe::Settings(_) => (Some(ConnectionTestKind::Settings), route.stored.ssh.as_ref()),
            SavedProbe::Ssh(ssh) => (Some(ConnectionTestKind::Ssh), ssh.as_ref()),
        };
        let transport = crate::ssh::recovery_transport(ssh, test == Some(ConnectionTestKind::Ssh));
        let operation_route = crate::source_operation::OperationRoute::Saved { route: &route, test, transport };
        self.probe_with_scope(operation_route, observation, async {
            match &probe {
                SavedProbe::Current | SavedProbe::Ssh(_) => {
                    self.prepare_saved_probe(&route, ssh.cloned(), roster).await
                }
                SavedProbe::Settings(settings) => self.settings_spec(&route, settings, roster).await,
            }
        })
        .await
    }

    async fn prepare_saved_probe(
        &self,
        route: &SavedRoute,
        ssh: Option<culprit_core::SshConfig>,
        roster: Option<&Roster>,
    ) -> Result<ProbePreparation> {
        let (spec, target) = self.saved_spec_in(&route.name, &route.stored, ssh, roster).await?;
        Ok(ProbePreparation { spec, target })
    }

    pub(crate) async fn test_connection(
        &self,
        new: &NewConnection,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<ServerInfo>> {
        self.probe_draft(new, observation, None).await
    }

    async fn probe_draft(
        &self,
        draft: &NewConnection,
        observation: culprit_core::ProviderOperationObservation,
        roster: Option<&Roster>,
    ) -> Result<culprit_core::ProviderCall<ServerInfo>> {
        let invocation_id =
            observation.observation_id().ok_or_else(|| culprit_core::telemetry::DeliveryProblem::Integrity.error())?;
        self.probe_with_scope(crate::source_operation::OperationRoute::Draft { invocation_id }, observation, async {
            let (spec, target) = self.spec_for_with_roster(draft, roster).await?;
            Ok(ProbePreparation { spec, target })
        })
        .await
    }

    async fn probe_with_scope(
        &self,
        route: crate::source_operation::OperationRoute<'_>,
        observation: culprit_core::ProviderOperationObservation,
        preparation: impl std::future::Future<Output = Result<ProbePreparation>>,
    ) -> Result<culprit_core::ProviderCall<ServerInfo>> {
        observation.require_kind(culprit_core::ProviderReadKind::Probe)?;
        let mut operation = self.begin_source_operation(&route, None, observation).await?;
        let prepared = preparation.await.and_then(|prepared| {
            route.require_current(self)?;
            Ok(prepared)
        });
        let ProbePreparation { spec, target } = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                return Ok(operation.finish_call(Err(error), culprit_core::telemetry::SourceShutdown::Quiescent).await);
            }
        };
        let opened = ResolvedConnection::open(&spec, target.engine())
            .and_then(|connection| target.registration().open_admitted(connection, operation.observation()));
        let provider = match opened {
            Ok(provider) => provider,
            Err(error) => {
                return Ok(operation.finish_call(Err(error), culprit_core::telemetry::SourceShutdown::Quiescent).await);
            }
        };
        if let Err(error) = route.require_current(self) {
            return Ok(operation.finish_call(Err(error), provider.source_shutdown()).await);
        }
        operation.native_started();
        let result = crate::operation::within(culprit_core::limits::OBSERVE_TIMEOUT, provider.probe()).await;
        let result = match &route {
            crate::source_operation::OperationRoute::Saved { route, .. } => {
                self.forget_rejected_on(&route.name, Some(route), result)
            }
            crate::source_operation::OperationRoute::Draft { .. } => result,
        };
        let call = operation.finish_call(result, provider.source_shutdown()).await;
        Ok(crate::provider_reads::bind_probe_owner(call, spec.engine)
            .with_publication_check(route.require_current(self)))
    }

    /// A rejected password may have been changed elsewhere since this process read it: forget the copy so the next
    /// attempt reads the keychain again.
    pub(crate) fn forget_rejected<T>(&self, name: &str, result: Result<T>) -> Result<T> {
        if matches!(&result, Err(e) if e.code == ErrorCode::AuthFailed) {
            if let Ok(Some(stored)) = self.store.get_optional(name)
                && let Some(account) = stored.password_account.as_deref()
            {
                self.secrets.forget(account);
            }
            self.evict_cached_provider(name);
        }
        result
    }

    pub(crate) fn forget_rejected_on<T>(&self, name: &str, route: Option<&SavedRoute>, result: Result<T>) -> Result<T> {
        let Some(route) = route else { return self.forget_rejected(name, result) };
        if matches!(&result, Err(error) if error.code == ErrorCode::AuthFailed) {
            if let Some(account) = route.stored.password_account.as_deref() {
                self.secrets.forget(account);
            }
            evict_cached_revision(self.provider_pool, name, &route.revision);
        }
        result
    }

    /// Fetch a fresh token for token-based auth (Entra ID, AWS IAM); a no-op for other kinds.
    async fn resolve_token_for_target(
        &self,
        name: Option<&str>,
        spec: &mut ConnectionSpec,
        target: &EstablishedTarget,
    ) -> Result<()> {
        use culprit_auth::DatabaseTokenRequest;
        if !spec.auth.uses_token_provider() {
            return Ok(());
        }
        let owner = target.engine();
        if spec.engine.as_ref() != Some(&owner.id()) {
            return Err(culprit_core::EngineRefusal::InvalidSource.into());
        }
        self.validate_token_provider(name, target, &spec.auth)?;
        let request = DatabaseTokenRequest {
            engine: owner,
            host: &spec.host,
            port: spec.port,
            username: spec.user.as_deref(),
            region: spec.option("region"),
        };
        let credential = if let Some(provider) =
            name.and_then(|name| self.connection_tokens.get(name).map(std::sync::Arc::as_ref)).or(self.database_tokens)
        {
            if provider.auth_kind() != spec.auth {
                return Err(Error::invalid(t!("engine.credentials.invalid_profile")));
            }
            provider.database_token(request).await?
        } else {
            self.authentication.credential_in(ResolvedConnection::open(spec, owner)?, self.secrets).await?
        };
        if spec.user.as_deref().is_none_or(str::is_empty) {
            spec.user = credential.username;
        }
        spec.token = Some(credential.token);
        Ok(())
    }

    async fn resolve_secrets_for_target(
        &self,
        name: &str,
        stored: &StoredConnection,
        spec: &mut ConnectionSpec,
        target: &EstablishedTarget,
    ) -> Result<()> {
        self.validate_token_provider(Some(name), target, &spec.auth)?;
        if spec.auth.is_password()
            && stored.password_env.is_none()
            && let Some(account) = stored.password_account.as_deref()
        {
            self.store.require_password_destination(stored, account)?;
        }
        self.try_clean_passwords(None);
        match (spec.auth.as_str(), stored.password_env.as_deref()) {
            ("password", Some(var)) => {
                let value = std::env::var(var).map_err(|_| {
                    Error::new(ErrorCode::AuthFailed, t!("engine.connection.password_env_unset", variable = var))
                        .with_hint(t!("engine.connection.password_env_hint", name = name, variable = var))
                })?;
                spec.password = Some(value.into());
            }
            ("password", None) => {
                if let Some(account) = stored.password_account.as_deref() {
                    spec.password = self.secrets.get(account)?;
                }
            }
            ("none", _) => {}
            _ => self.resolve_token_for_target(Some(name), spec, target).await?,
        }
        Ok(())
    }

    #[cfg(test)]
    async fn resolve_secrets_in(
        &self,
        name: &str,
        stored: &StoredConnection,
        spec: &mut ConnectionSpec,
        _engine: Option<ResolvedEngine>,
    ) -> Result<()> {
        let target = self.establish_target(&stored.engine, &stored.auth, None)?;
        self.resolve_secrets_for_target(name, stored, spec, &target).await
    }
}

impl crate::Workspace {
    pub fn connection_in(&self, name: &str) -> Result<ConnectionInfo> {
        self.connection_service().connection_in(name, self.roster()).map(|(info, _)| info)
    }

    pub fn connections_in(&self) -> Result<Vec<ConnectionInfo>> {
        let connections = self.connection_service();
        connections
            .store
            .list()?
            .into_iter()
            .map(|(name, stored)| connections.info_in(&name, &stored, self.roster()).map(|(info, _)| info))
            .collect()
    }

    pub fn set_password_in(&self, name: &str, password: &Secret) -> Result<ConnectionInfo> {
        self.connection_service().set_password_with_roster(name, password, Some(self.roster()))
    }

    /// Validate that `name` exists, is admitted on the roster, has an installed driver, and uses password auth
    /// before prompting for or reading a secret.
    pub fn validate_password_target_in(&self, name: &str) -> Result<()> {
        self.connection_service().validate_password_target_with_roster(name, Some(self.roster())).map(|_| ())
    }

    pub fn set_ssh_in(&self, name: &str, ssh: Option<culprit_core::SshConfig>) -> Result<ConnectionInfo> {
        self.connection_service().set_ssh_with_roster(name, ssh, Some(self.roster()))
    }

    pub async fn test_ssh_in(
        &self,
        name: &str,
        ssh: Option<culprit_core::SshConfig>,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<ServerInfo>> {
        let connections = self.connection_service();
        connections.probe_saved(name, SavedProbe::Ssh(ssh), observation, Some(self.roster())).await
    }

    pub async fn probe_in(
        &self,
        name: &str,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<ServerInfo>> {
        let connections = self.connection_service();
        connections.probe_saved(name, SavedProbe::Current, observation, Some(self.roster())).await
    }

    /// Keep the presentation metadata and the probe on the same captured connection.
    pub async fn probe_connection_in(
        &self,
        name: &str,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<(ConnectionInfo, culprit_core::ProviderCall<ServerInfo>)> {
        observation.require_kind(culprit_core::ProviderReadKind::Probe)?;
        let connections = self.connection_service();
        let route = connections.saved_route(name)?;
        let (info, _) = connections.connection_at_route_in(&route, self.roster())?;
        let call = connections.probe_saved_route(route, SavedProbe::Current, observation, Some(self.roster())).await?;
        Ok((info, call))
    }

    pub fn import_candidates_in(&self, source: Option<ImportSource>) -> Result<Vec<ImportCandidate>> {
        Ok(self.import_candidates_scan_in(source)?.candidates)
    }

    pub fn import_candidates_scan_in(&self, source: Option<ImportSource>) -> Result<import::ImportScan> {
        let scan = self.connection_service().prepared_import_candidates_in(source, Some(self.roster()))?;
        Ok(import::ImportScan {
            candidates: scan.candidates.into_iter().map(import::PreparedImport::into_candidate).collect(),
            skipped: scan.skipped,
        })
    }

    pub fn import_file_in(&self, path: &std::path::Path, source: Option<ImportSource>) -> Result<Vec<ImportCandidate>> {
        self.connection_service().import_file_in(path, source, Some(self.roster()))
    }

    pub fn import_file_scan_in(
        &self,
        path: &std::path::Path,
        source: Option<ImportSource>,
    ) -> Result<import::ImportScan> {
        self.connection_service().import_file_scan_in(path, source, Some(self.roster()))
    }

    pub fn import_connections_in(&self, items: &[ImportCandidate]) -> Result<Vec<ConnectionInfo>> {
        self.connection_service().import_connections_in(items, Some(self.roster()))
    }

    pub fn preview_import_candidates_in(&self, source: Option<ImportSource>) -> Result<Vec<ImportCandidate>> {
        self.pending_imports
            .publish_scan(self.connection_service().prepared_import_candidates_in(source, Some(self.roster()))?)
    }

    pub fn last_import_skipped(&self) -> Vec<import::SkippedImport> {
        self.pending_imports.last_skipped()
    }

    pub fn import_reviewed_connections_in(&self, requests: &[crate::ImportRequest]) -> Result<Vec<ConnectionInfo>> {
        self.pending_imports.save(requests, |rows, retire| {
            self.connection_service().save_reviewed_rows_in(rows, retire, Some(self.roster()))
        })
    }

    pub fn parse_connection_in(
        &self,
        input: &str,
        engine: Option<EngineId>,
        via_ssh: bool,
    ) -> Result<ParsedConnection> {
        parse_connection_for_roster(input, engine, via_ssh, self.roster())
    }

    pub fn validate_connection_draft_in(&self, draft: &NewConnection) -> Result<()> {
        store::validate_name(&draft.name)?;
        self.connection_service().establish_draft(draft, Some(self.roster())).map(|_| ())
    }

    /// Validate a draft connection that will read a password (e.g. `--password-stdin`) before reading stdin.
    pub fn validate_connection_password_draft_in(&self, draft: &NewConnection) -> Result<()> {
        store::validate_name(&draft.name)?;
        let (mut spec, target) = self.connection_service().establish_draft_target(draft, Some(self.roster()))?;
        if !spec.auth.is_password() {
            return Err(Error::invalid(t!("engine.connection.not_password_auth", name = &draft.name)));
        }
        finalize_draft_spec(draft, &mut spec, &target)?;
        Ok(())
    }

    pub fn add_connection_in(&self, draft: NewConnection) -> Result<ConnectionInfo> {
        self.connection_service().save_connection(draft, false, Some(self.roster())).map(|(info, _)| info)
    }

    pub fn replace_connection_in(&self, draft: NewConnection) -> Result<(ConnectionInfo, Option<String>)> {
        self.connection_service().save_connection(draft, true, Some(self.roster()))
    }

    pub fn set_connection_settings_in(&self, name: &str, settings: &ConnectionSettings) -> Result<ConnectionInfo> {
        self.connection_service().set_connection_settings_with_roster(name, settings, Some(self.roster()))
    }

    pub async fn test_connection_in(
        &self,
        draft: &NewConnection,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<ServerInfo>> {
        self.connection_service().probe_draft(draft, observation, Some(self.roster())).await
    }

    pub async fn test_connection_settings_in(
        &self,
        name: &str,
        settings: &ConnectionSettings,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<ServerInfo>> {
        let connections = self.connection_service();
        connections.probe_saved(name, SavedProbe::Settings(settings), observation, Some(self.roster())).await
    }
}

#[cfg(any(feature = "collector", test))]
fn spec_cache_digest(route_revision: &str, spec: &ConnectionSpec, engine: Option<ResolvedEngine>) -> String {
    let mut bytes = Vec::new();
    let push = |out: &mut Vec<u8>, value: &[u8]| {
        out.extend_from_slice(&(value.len() as u64).to_le_bytes());
        out.extend_from_slice(value);
    };
    let push_opt = |out: &mut Vec<u8>, value: Option<&str>| match value {
        Some(value) => {
            out.push(1);
            push(out, value.as_bytes());
        }
        None => out.push(0),
    };
    push(&mut bytes, route_revision.as_bytes());
    let label = match engine {
        Some(engine) => Some(engine.label().to_owned()),
        None => spec.engine.as_ref().map(ToString::to_string),
    };
    push_opt(&mut bytes, label.as_deref());
    push(&mut bytes, format!("{:?}", spec.environment).as_bytes());
    push(&mut bytes, spec.host.as_bytes());
    match spec.port {
        Some(port) => {
            bytes.push(1);
            bytes.extend_from_slice(&port.to_le_bytes());
        }
        None => bytes.push(0),
    }
    push_opt(&mut bytes, spec.database.as_deref());
    push_opt(&mut bytes, spec.user.as_deref());
    push(&mut bytes, format!("{:?}", spec.auth).as_bytes());
    push_opt(&mut bytes, spec.password.as_ref().map(Secret::expose_secret));
    push_opt(&mut bytes, spec.token.as_ref().map(Secret::expose_secret));
    bytes.extend_from_slice(&(spec.options.len() as u64).to_le_bytes());
    for (key, value) in &spec.options {
        push(&mut bytes, key.as_bytes());
        push(&mut bytes, value.as_bytes());
    }
    culprit_core::telemetry::digest(&bytes)
}

#[cfg(feature = "collector")]
pub(crate) use discovery::resolve_cloud_target_in;

fn with_password_cleanup_warning(error: Error, warning: Option<&str>) -> Error {
    match (error.hint.as_deref(), warning) {
        (Some(hint), Some(warning)) => {
            let hint = format!("{hint} {warning}");
            error.with_hint(hint)
        }
        (None, Some(warning)) => error.with_hint(warning),
        (_, None) => error,
    }
}

fn security_for_route(owner: Option<ResolvedEngine>) -> Option<ConnectionSecuritySpec> {
    owner.and_then(|engine| engine.spec().connection_security())
}

fn prepare_security_in(
    spec: &mut ConnectionSpec,
    settings: Option<&ConnectionSecurity>,
    engine: Option<ResolvedEngine>,
) -> Result<()> {
    match (settings, engine) {
        (Some(settings), Some(engine)) => settings.apply_in(spec, engine),
        (Some(settings), None) if settings != &ConnectionSecurity::default() => {
            Err(Error::invalid(t!("core.connection_security.not_applicable")))
        }
        (_, Some(engine)) => ResolvedConnection::open(spec, engine)?.validate_security(),
        (_, None) => Ok(()),
    }
}

fn prepare_security_for_target(
    spec: &mut ConnectionSpec,
    settings: Option<&ConnectionSecurity>,
    target: &EstablishedTarget,
) -> Result<()> {
    prepare_security_in(spec, settings, Some(target.engine()))
}

fn validate_ssh_for_target(
    spec: &mut ConnectionSpec,
    ssh: Option<culprit_core::SshConfig>,
    target: &EstablishedTarget,
) -> Result<()> {
    spec.ssh = ssh;
    crate::ssh::validate_spec_in(spec, Some(target.engine()))
}

fn parse_draft_identity(new: &NewConnection, roster: &Roster) -> Result<(ConnectionSpec, Option<ResolvedEngine>)> {
    let (mut spec, engine) = connstr::parse_secret_in(&new.input, new.engine.clone(), roster)?;
    if let Some(db) = new.database.clone().filter(|d| !d.is_empty()) {
        spec.database = Some(db);
    }
    if let Some(user) = new.user.clone().filter(|u| !u.is_empty()) {
        spec.user = Some(user);
    }
    if let Some(password) = new.password.as_ref().filter(|p| !p.is_empty()) {
        spec.password = Some(password.copy_secret());
    }
    if let Some(auth) = &new.auth {
        spec.auth = auth.clone();
    }
    Ok((spec, engine))
}

fn finalize_draft_spec(new: &NewConnection, spec: &mut ConnectionSpec, target: &EstablishedTarget) -> Result<()> {
    let has_password_input = spec.password.as_ref().is_some_and(|p| !p.is_empty())
        || new.password_env.as_deref().is_some_and(|v| !v.is_empty());
    if has_password_input && !spec.auth.is_password() {
        return Err(Error::invalid(t!("engine.connection.not_password_auth", name = &new.name)));
    }
    // A file path is kept absolute, so the app and `culprit mcp`, which run from elsewhere, open the same file.
    if is_file_route(spec, Some(target.engine()))
        && let Some(path) = spec.database.as_deref().filter(|p| !p.starts_with("~/"))
        && let Ok(absolute) = std::path::absolute(path)
    {
        spec.database = Some(absolute.to_string_lossy().into_owned());
    }
    prepare_security_for_target(spec, new.security.as_ref(), target)?;
    spec.environment = new.environment;
    validate_ssh_for_target(spec, new.ssh.clone(), target)?;
    Ok(())
}

#[cfg(test)]
fn merge_with_roster(new: &NewConnection, roster: &Roster) -> Result<(ConnectionSpec, Option<ResolvedEngine>)> {
    parse_draft_identity(new, roster)
}

pub(crate) fn parse_connection_for_roster(
    input: &str,
    engine: Option<EngineId>,
    via_ssh: bool,
    roster: &Roster,
) -> Result<ParsedConnection> {
    let (spec, engine, options_not_imported) = connstr::parse_as_with_ignored_in(input, engine, roster)?;
    parsed_connection(spec, engine, via_ssh, options_not_imported)
}

fn parsed_connection(
    spec: ConnectionSpec,
    engine: Option<ResolvedEngine>,
    via_ssh: bool,
    options_not_imported: Vec<String>,
) -> Result<ParsedConnection> {
    let security = security_for_route(engine);
    if let Some(engine) = engine {
        ResolvedConnection::open(&spec, engine)?.validate_security()?;
    }
    let has_server = engine.map(|owner| owner.spec().abilities().sessions);
    let hint = discover::infer_environment(&format!("{} {}", spec.host, spec.database.as_deref().unwrap_or_default()));
    let environment = match hint {
        Environment::Production | Environment::Staging => hint,
        _ if has_server == Some(false) || (!via_ssh && culprit_core::is_local_host(&spec.host)) => Environment::Local,
        // An unknown remote database should retain production confirmations until the person chooses otherwise.
        _ if via_ssh => Environment::Production,
        _ => Environment::Development,
    };
    Ok(ParsedConnection {
        security: security
            .as_ref()
            .map(|security| culprit_core::describe_connection_security(security, &spec))
            .transpose()?,
        engine: spec.engine.clone(),
        host: spec.host.clone(),
        port: spec.port,
        database: spec.database.clone(),
        user: spec.user.clone(),
        auth: spec.auth.clone(),
        has_password: spec.password.is_some(),
        display: connstr::describe_in(&spec, is_file_route(&spec, engine)),
        suggested_name: suggest_name(&spec, is_file_route(&spec, engine), via_ssh),
        environment,
        options_not_imported,
    })
}

fn is_file_route(spec: &ConnectionSpec, engine: Option<ResolvedEngine>) -> bool {
    match engine {
        Some(engine) => engine.spec().connection.connect.file.is_some(),
        None => spec.engine == Some(engine_ids::SQLITE),
    }
}

fn suggest_name(spec: &ConnectionSpec, file: bool, via_ssh: bool) -> String {
    if file {
        return store::safe_file_name(
            &file_connection_name(spec.database.as_deref().unwrap_or_default()).to_ascii_lowercase(),
        );
    }
    if culprit_core::is_local_host(&spec.host) {
        let database = spec.database.as_deref().unwrap_or("database");
        let base = if via_ssh { database.to_string() } else { format!("{database}-local") };
        return store::safe_file_name(&base.to_ascii_lowercase());
    }
    let host = spec.host.split('.').next().unwrap_or(&spec.host);
    let base = match (&spec.database, host) {
        (Some(db), host) if !host.to_ascii_lowercase().contains(&db.to_ascii_lowercase()) => {
            format!("{host}-{db}")
        }
        _ => host.to_string(),
    };
    store::safe_file_name(&base.to_ascii_lowercase())
}

/// A SQLite file's connection name: the file's own, after its project's when that alone says little
/// (`shop/db/production.sqlite3` → `shop-production`, `chinook.db` → `chinook`).
fn file_connection_name(path: &str) -> String {
    const SAYS_LITTLE: [&str; 13] = [
        "app",
        "data",
        "database",
        "db",
        "dev",
        "development",
        "local",
        "main",
        "prod",
        "production",
        "sqlite",
        "staging",
        "test",
    ];
    const DATA_FOLDERS: [&str; 7] = ["data", "database", "db", "instance", "prisma", "storage", "var"];
    let path = std::path::Path::new(path);
    let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    if !SAYS_LITTLE.contains(&stem.to_ascii_lowercase().as_str()) {
        return stem;
    }
    let project = path
        .ancestors()
        .skip(1)
        .filter_map(|folder| folder.file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .find(|name| name != "~" && !DATA_FOLDERS.contains(&name.to_ascii_lowercase().as_str()));
    match project {
        Some(project) => format!("{project}-{stem}"),
        None => stem,
    }
}

#[cfg(all(test, feature = "connection-tls-tests", debug_assertions))]
pub(crate) fn native_tls_mode(spec: &ConnectionSpec) -> &'static str {
    match spec.engine.as_ref().unwrap().as_str() {
        "mssql" => culprit_mssql_provider::native_test_support::parsed_tls_mode(spec),
        "postgres" | "yugabyte" => culprit_postgres_provider::native_test_support::parsed_tls_mode(spec),
        "mysql" => culprit_mysql_provider::native_test_support::parsed_tls_mode(spec),
        "clickhouse" => culprit_clickhouse_provider::parsed_tls_mode(spec),
        _ => unreachable!("a file connection has no TLS mode"),
    }
    .unwrap()
}

#[cfg(all(test, feature = "connection-tls-tests", debug_assertions))]
pub(crate) fn native_tls_uses_configured_ca(spec: &ConnectionSpec) -> bool {
    match spec.engine.as_ref().unwrap().as_str() {
        "mssql" => culprit_mssql_provider::native_test_support::configured_ca_extends_system_roots(spec),
        "postgres" | "yugabyte" => culprit_postgres_provider::native_test_support::parsed_tls_uses_configured_ca(spec),
        "mysql" => culprit_mysql_provider::native_test_support::parsed_tls_uses_configured_ca(spec),
        "clickhouse" => culprit_clickhouse_provider::parsed_tls_uses_configured_ca(spec),
        _ => unreachable!("a file connection has no verifier"),
    }
    .unwrap()
}

#[cfg(test)]
pub(crate) mod batch_save_test {
    thread_local! {
        static BEFORE_COMMIT: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
    }

    pub(crate) fn compete_once(save: impl FnOnce() + 'static) {
        assert!(BEFORE_COMMIT.replace(Some(Box::new(save))).is_none());
    }

    pub(super) fn before_commit() {
        if let Some(save) = BEFORE_COMMIT.take() {
            save();
        }
    }
}

#[cfg(test)]
pub(crate) mod route_change_test {
    thread_local! {
        static AFTER_SNAPSHOT: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
    }

    pub(crate) fn change_once(change: impl FnOnce() + 'static) {
        assert!(AFTER_SNAPSHOT.replace(Some(Box::new(change))).is_none());
    }

    pub(crate) fn after_snapshot() {
        if let Some(after_read) = AFTER_SNAPSHOT.take() {
            after_read();
        }
    }
}

#[cfg(test)]
mod tests {
    mod passwords;

    use super::*;
    use crate::{Workspace, fixture_admission::fixture_roster};

    #[test]
    fn scoped_paste_preserves_tls_and_admits_after_structural_validation() {
        let home = tempfile::tempdir().unwrap();
        let scoped = Workspace::open_in(
            home.path(),
            std::sync::Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap()),
        );
        let input = "postgres://reader@db.example/orders?sslmode=verify-full";
        let scoped_preview = scoped.parse_connection_in(input, None, false).unwrap();
        let raw_preview = parse_connection_for_roster(input, None, false, fixture_roster()).unwrap();
        assert_eq!(serde_json::to_value(scoped_preview).unwrap(), serde_json::to_value(raw_preview).unwrap());

        let malformed = "mssql://reader@db.example:wrong/orders?encrypt=st_rict";
        assert_eq!(
            scoped.parse_connection_in(malformed, None, false).unwrap_err().message,
            parse_connection_for_roster(malformed, None, false, fixture_roster()).unwrap_err().message,
        );
        let excluded = "mssql://reader@db.example/orders?encrypt=st_rict";
        let refusal = scoped.roster().require(&engine_ids::MSSQL).unwrap_err();
        let actual = scoped.parse_connection_in(excluded, None, false).unwrap_err();
        assert_eq!((actual.code, actual.message), (refusal.code, refusal.message));
    }

    #[tokio::test]
    async fn omitted_security_probe_refuses_a_save_between_snapshot_and_revision() {
        use culprit_core::{ConnectionSecurity, ProviderReadKind};
        use std::{
            cell::RefCell,
            rc::Rc,
            sync::{Arc, Mutex},
        };

        let home = tempfile::tempdir().unwrap();
        let opened_modes = Arc::new(Mutex::new(Vec::new()));
        let recorded = opened_modes.clone();
        let ws = Rc::new(
            Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()))
                .with_provider(
                    engine_ids::MYSQL,
                    ProviderRegistration::new(
                        engine_ids::MYSQL,
                        Arc::new(move |spec, _| {
                            recorded.lock().unwrap().push(spec.option("ssl-mode").map(str::to_owned));
                            Err(Error::new(ErrorCode::ConnectionFailed, "test factory"))
                        }),
                        crate::ProviderConstructionPolicy::DeferredNativeWork,
                        Vec::new(),
                    )
                    .unwrap(),
                )
                .unwrap(),
        );
        ws.add_connection(NewConnection {
            name: "saved".into(),
            input: "mysql://reader@orders.example/orders?sslmode=DISABLED".into(),
            ..Default::default()
        })
        .unwrap();
        // Pin one writable mode key so the assertion detects the exact stale policy sent to the factory.
        ws.set_connection_settings(
            "saved",
            &ConnectionSettings {
                environment: Environment::Development,
                security: Some(ConnectionSecurity { mode: Some("DISABLED".into()), ..Default::default() }),
            },
        )
        .unwrap();

        let writer = ws.clone();
        let saved = Rc::new(RefCell::new(false));
        let hardened = saved.clone();
        route_change_test::change_once(move || {
            writer
                .set_connection_settings(
                    "saved",
                    &ConnectionSettings {
                        environment: Environment::Development,
                        security: Some(ConnectionSecurity {
                            mode: Some("VERIFY_IDENTITY".into()),
                            ..Default::default()
                        }),
                    },
                )
                .unwrap();
            *hardened.borrow_mut() = true;
        });
        let owner = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
        let result = ws
            .test_connection_settings(
                "saved",
                &ConnectionSettings { environment: Environment::Staging, security: None },
                owner.operation().unwrap(),
            )
            .await;
        let error = owner.finish_call(result).into_result().unwrap_err();
        assert!(*saved.borrow());
        assert_eq!(ws.store.get("saved").unwrap().options["ssl-mode"], "VERIFY_IDENTITY");
        assert_eq!(*opened_modes.lock().unwrap(), Vec::<Option<String>>::new());
        assert_eq!(
            serde_json::to_vec(&error).unwrap(),
            serde_json::to_vec(&store::connection_not_found("saved")).unwrap()
        );
    }

    #[cfg(feature = "auth-aws")]
    #[tokio::test]
    async fn omitted_security_probe_materializes_the_mysql_ca_alias_only_in_the_draft() {
        use culprit_core::ProviderReadKind;
        use std::{path::Path, sync::Arc};

        let home = tempfile::tempdir().unwrap();
        let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()))
            .with_provider(
                engine_ids::MYSQL,
                ProviderRegistration::new(
                    engine_ids::MYSQL,
                    Arc::new(|spec, _| {
                        let ca = Path::new(spec.option("SSL_CA").unwrap());
                        assert!(ca.is_absolute(), "{ca:?}");
                        assert!(std::fs::read_to_string(ca).unwrap().contains("BEGIN CERTIFICATE"));
                        assert_eq!(spec.option("region"), Some("rds"));
                        assert_eq!(spec.bundled_rds_ca_options, ["SSL_CA".into()].into());
                        Err(Error::new(ErrorCode::ConnectionFailed, "probe reached the fixture"))
                    }),
                    crate::ProviderConstructionPolicy::DeferredNativeWork,
                    Vec::new(),
                )
                .unwrap(),
            )
            .unwrap();
        ws.add_connection(NewConnection {
            name: "saved".into(),
            input: "mysql://reader@orders.example/orders?sslmode=VERIFY_IDENTITY".into(),
            ..Default::default()
        })
        .unwrap();
        ws.store
            .update("saved", |stored| {
                stored.options.insert("SSL_CA".into(), "rds".into());
                stored.options.insert("region".into(), "rds".into());
            })
            .unwrap();
        let config = ws.paths().connections_file();
        let before = std::fs::read(&config).unwrap();
        let owner = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
        let result = ws
            .test_connection_settings(
                "saved",
                &ConnectionSettings { environment: Environment::Staging, security: None },
                owner.operation().unwrap(),
            )
            .await;
        let error = owner.finish_call(result).into_result().unwrap_err();
        assert_eq!(error.message, "probe reached the fixture");
        assert_eq!(std::fs::read(config).unwrap(), before);
    }

    #[test]
    fn ssh_loopback_defaults_are_remote_and_never_inferred_from_passwords() {
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            let input = format!("postgres://reader@{host}/shop");
            let direct = parse_connection_for_roster(&input, None, false, fixture_roster()).unwrap();
            assert_eq!(direct.environment, Environment::Local);
            assert_eq!(direct.suggested_name, "shop-local");
            let tunneled = parse_connection_for_roster(&input, None, true, fixture_roster()).unwrap();
            assert_eq!(tunneled.environment, Environment::Production);
            assert_eq!(tunneled.suggested_name, "shop");
            let staging =
                parse_connection_for_roster(&format!("{input}_staging"), None, true, fixture_roster()).unwrap();
            assert_eq!(staging.environment, Environment::Staging);
        }
        let parsed =
            parse_connection_for_roster("postgres://reader:production@db.example/shop", None, false, fixture_roster())
                .unwrap();
        assert_eq!(parsed.environment, Environment::Development);
    }

    fn rds_row(alias: &str, engine: EngineId, auth: AuthKind) -> DiscoveredDatabase {
        DiscoveredDatabase {
            alias: alias.into(),
            cloud: discover::Cloud::Aws,
            engine: engine.clone(),
            environment: Environment::Staging,
            server: alias.into(),
            host: format!("{alias}.abc123.eu-central-1.rds.amazonaws.com"),
            database: if engine == engine_ids::MYSQL { String::new() } else { "shop".into() },
            location: "eu-central-1".into(),
            subscription: "111122223333".into(),
            resource_group: String::new(),
            port: Some(if engine == engine_ids::MYSQL { 3306 } else { 5432 }),
            user: Some("app".into()),
            region: Some("eu-central-1".into()),
            auth,
            saved_as: None,
            review: None,
            candidate_id: None,
        }
    }

    #[test]
    fn discovered_rds_databases_save_with_verified_tls_and_no_secret() {
        let home = std::env::temp_dir().join(format!("culprit-aws-test-{}", std::process::id()));
        let ws = Workspace::open_in(&home, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));

        let iam = ws.add_discovered(&rds_row("shop-api", engine_ids::POSTGRES, AuthKind::AWS_IAM)).unwrap();
        assert_eq!((iam.auth, iam.has_secret, iam.port), (AuthKind::AWS_IAM, false, Some(5432)));
        let stored = ws.store.get("shop-api").unwrap();
        assert_eq!(stored.options.get("region").map(String::as_str), Some("eu-central-1"));
        assert_eq!(stored.options.get("sslmode").map(String::as_str), Some("verify-full"));

        let mut spec = stored.spec();
        #[cfg(feature = "auth-aws")]
        {
            ws.connection_service().materialize_certificates(&mut spec).unwrap();
            let ca = std::path::PathBuf::from(spec.option("sslrootcert").unwrap());
            assert!(std::fs::read_to_string(&ca).unwrap().contains("BEGIN CERTIFICATE"));
        }
        #[cfg(not(feature = "auth-aws"))]
        assert_eq!(
            ws.connection_service().materialize_certificates(&mut spec).unwrap_err().code,
            ErrorCode::Unsupported
        );

        let password = ws.add_discovered(&rds_row("events", engine_ids::MYSQL, AuthKind::PASSWORD)).unwrap();
        assert_eq!(
            (password.auth, password.has_secret, password.database.as_deref()),
            (AuthKind::PASSWORD, false, None)
        );
        assert_eq!(
            ws.store.get("events").unwrap().options.get("ssl-mode").map(String::as_str),
            Some("VERIFY_IDENTITY")
        );

        let sqlserver = ws.add_discovered(&rds_row("reports", engine_ids::MSSQL, AuthKind::AWS_IAM)).unwrap();
        assert_eq!(sqlserver.auth, AuthKind::PASSWORD, "RDS for SQL Server has no IAM database auth");

        assert_eq!(ws.set_password("shop-api", &"x".into()).unwrap_err().code, ErrorCode::InvalidInput);

        let saved_mysql = ws
            .add_connection(NewConnection {
                name: "explicit-mysql".into(),
                input: "mysql://app@db.example:3306/shop".into(),
                engine: Some(engine_ids::POSTGRES),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            saved_mysql.engine,
            engine_ids::MYSQL,
            "explicit URL scheme must win over a stale picker engine in add_connection"
        );
        let _ = std::fs::remove_dir_all(home);
    }

    #[test]
    fn a_sqlite_file_is_named_after_itself_or_its_project() {
        let name = |path: &str| {
            parse_connection_for_roster(path, Some(engine_ids::SQLITE), false, fixture_roster()).unwrap().suggested_name
        };
        assert_eq!(name("/Users/me/code/shop/db/production.sqlite3"), "shop-production");
        assert_eq!(name("/Users/me/Downloads/Chinook.db"), "chinook");
        assert_eq!(name("~/code/blog/instance/app.db"), "blog-app");
        assert_eq!(name("~/app.db"), "app");
        assert_eq!(name("app.db"), "app");
    }

    #[tokio::test]
    async fn cached_provider_reuses_quiescent_pool_until_secret_route_or_shutdown_changes() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };
        struct CountingProvider {
            uncertain: Arc<AtomicBool>,
        }
        #[async_trait::async_trait]
        impl Provider for CountingProvider {
            fn engine(&self) -> culprit_core::ResolvedEngine {
                culprit_portable_roster::builtin_roster().require(&(engine_ids::MSSQL)).unwrap()
            }
            async fn probe(&self) -> Result<ServerInfo> {
                unreachable!()
            }
            async fn acquire(
                &self,
                _: &str,
                _: &culprit_core::SnapshotOptions,
            ) -> Result<culprit_core::SnapshotAcquisition> {
                unreachable!()
            }
            async fn live(&self) -> Result<culprit_core::LiveState> {
                unreachable!()
            }
            async fn explain(&self, _: &str, _: culprit_core::ExplainMode) -> Result<culprit_core::Plan> {
                unreachable!()
            }
            async fn run(&self, _: &str, _: usize) -> Result<culprit_core::ResultSet> {
                unreachable!()
            }
            fn source_shutdown(&self) -> culprit_core::telemetry::SourceShutdown {
                if self.uncertain.load(Ordering::SeqCst) {
                    culprit_core::telemetry::SourceShutdown::Unconfirmed
                } else {
                    culprit_core::telemetry::SourceShutdown::Quiescent
                }
            }
        }

        #[derive(Default)]
        struct RecordingSecrets {
            memory: crate::secrets::Memory,
            forgotten: std::sync::Mutex<Vec<String>>,
        }

        impl crate::secrets::SecretStore for RecordingSecrets {
            fn get(&self, account: &str) -> Result<Option<culprit_core::Secret>> {
                self.memory.get(account)
            }
            fn set(&self, account: &str, secret: &culprit_core::Secret) -> Result<()> {
                self.memory.set(account, secret)
            }
            fn delete(&self, account: &str) -> Result<()> {
                self.memory.delete(account)
            }
            fn forget(&self, account: &str) {
                self.forgotten.lock().unwrap().push(account.to_owned());
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let opened = Arc::new(AtomicUsize::new(0));
        let uncertain = Arc::new(AtomicBool::new(false));
        let opened_clone = opened.clone();
        let uncertain_clone = uncertain.clone();
        let registration = ProviderRegistration::new(
            engine_ids::MSSQL,
            Arc::new(move |_, _| {
                opened_clone.fetch_add(1, Ordering::SeqCst);
                Ok(Box::new(CountingProvider { uncertain: uncertain_clone.clone() }))
            }),
            crate::ProviderConstructionPolicy::DeferredNativeWork,
            vec![],
        )
        .unwrap();
        let secrets = Arc::new(RecordingSecrets::default());
        let ws = Workspace::open_in(dir.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .with_secrets(secrets.clone())
            .unwrap()
            .with_provider(engine_ids::MSSQL, registration)
            .unwrap();
        ws.add_connection(NewConnection {
            name: "eus-db".into(),
            input: "Server=tcp:rcs-eus.database.windows.net,1433;Database=rcs;User ID=reader;Password=first".into(),
            engine: Some(engine_ids::MSSQL),
            ..Default::default()
        })
        .unwrap();

        let p1 = ws.connection_service().cached_provider("eus-db").await.unwrap();
        let p2 = ws.connection_service().cached_provider("eus-db").await.unwrap();
        assert_eq!(opened.load(Ordering::SeqCst), 1, "unchanged route and secret must reuse warm provider");
        assert!(Arc::ptr_eq(&p1, &p2));

        ws.set_password("eus-db", &"second".into()).unwrap();
        let p3 = ws.connection_service().cached_provider("eus-db").await.unwrap();
        assert_eq!(opened.load(Ordering::SeqCst), 2, "rotated secret must open a new provider");
        assert!(!Arc::ptr_eq(&p2, &p3));

        uncertain.store(true, Ordering::SeqCst);
        let p4 = ws.connection_service().cached_provider("eus-db").await.unwrap();
        assert_eq!(opened.load(Ordering::SeqCst), 3, "unconfirmed shutdown must never be reused");
        assert!(!Arc::ptr_eq(&p3, &p4));

        uncertain.store(false, Ordering::SeqCst);
        let connection = ws.connection_service();
        let admitted = connection.agent_route("eus-db").unwrap();
        ws.rename_connection("eus-db", "previous-owner").unwrap();
        ws.add_connection(NewConnection {
            name: "eus-db".into(),
            input: "Server=replacement,1433;Database=rcs;User ID=reader;Password=third".into(),
            engine: Some(engine_ids::MSSQL),
            ..Default::default()
        })
        .unwrap();
        let replacement = connection.cached_provider("eus-db").await.unwrap();
        secrets.forgotten.lock().unwrap().clear();
        let refusal: Result<()> = Err(Error::new(ErrorCode::AuthFailed, "fixture credentials rejected"));
        let error = connection.forget_rejected_on("eus-db", Some(&admitted), refusal).unwrap_err();
        assert_eq!(error.code, ErrorCode::AuthFailed);
        assert_eq!(
            secrets.forgotten.lock().unwrap().as_slice(),
            [admitted.stored.password_account.as_deref().unwrap()]
        );
        assert!(Arc::ptr_eq(&replacement, &connection.cached_provider("eus-db").await.unwrap()));
    }
}

#[cfg(all(test, feature = "connection-tls-tests", debug_assertions))]
mod raw_tls_spellings_tests {
    use super::*;

    #[test]
    fn raw_spellings_agree_between_descriptor_and_native_connector() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut checked = 0;
        for owner in roster.engines() {
            let Some(security) = owner.spec().connection_security() else { continue };
            for mode in &security.modes {
                for raw in std::iter::once(mode.value.as_str()).chain(mode.raw_aliases().iter().copied()) {
                    assert_decodes_as(owner, &security, raw, &mode.value);
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, 41);

        // These spellings also exercise case, whitespace and separator matching.
        for (engine, raw, canonical) in [
            (engine_ids::CLICKHOUSE, "VERIFY_FULL", "verify-full"),
            (engine_ids::CLICKHOUSE, "Verify Full", "verify-full"),
            (engine_ids::MYSQL, " VERIFY-IDENTITY ", "VERIFY_IDENTITY"),
            (engine_ids::MSSQL, "  YeS  ", "true"),
        ] {
            let owner = roster.require(&engine).unwrap();
            let security = owner.spec().connection_security().unwrap();
            assert_decodes_as(owner, &security, raw, canonical);
        }
    }

    #[test]
    fn raw_spellings_have_independent_verification_expectations() {
        // (Allows plaintext, verifies the chain, verifies identity when TLS is used).
        const PLAIN: (bool, bool, bool) = (true, false, false);
        const ENCRYPTED: (bool, bool, bool) = (false, false, false);
        const CHAIN: (bool, bool, bool) = (false, true, false);
        const IDENTITY: (bool, bool, bool) = (false, true, true);
        const OPTIONAL_VERIFIED: (bool, bool, bool) = (true, true, true);
        let roster = culprit_portable_roster::builtin_roster();
        let pg = &[engine_ids::POSTGRES, engine_ids::YUGABYTE][..];
        let mysql = &[engine_ids::MYSQL][..];
        let sql_server = &[engine_ids::MSSQL][..];
        let clickhouse = &[engine_ids::CLICKHOUSE][..];
        for (engines, spellings, expected) in [
            (pg, &["disable", "prefer", "allow"][..], PLAIN),
            (pg, &["require"][..], ENCRYPTED),
            (pg, &["verify-ca"][..], CHAIN),
            (pg, &["verify-full"][..], IDENTITY),
            (mysql, &["DISABLED", "disable", "false", "off", "PREFERRED", "prefer", "allow"][..], PLAIN),
            (mysql, &["REQUIRED", "require", "true", "on", "trust"][..], ENCRYPTED),
            (mysql, &["VERIFY_CA", "verify-ca"][..], CHAIN),
            (mysql, &["VERIFY_IDENTITY", "verify-identity", "verify_full", "verify-full"][..], IDENTITY),
            (sql_server, &["false", "optional", "no", "0"][..], OPTIONAL_VERIFIED),
            (sql_server, &["true", "mandatory", "yes", "1", "strict"][..], IDENTITY),
            (clickhouse, &["disable"][..], PLAIN),
            (clickhouse, &["verify-full", "VERIFY_FULL", "Verify Full"][..], IDENTITY),
        ] {
            for engine in engines {
                for &raw in spellings {
                    let spec = raw_spec(roster.require(engine).unwrap(), raw);
                    assert_eq!(native_verification(engine.clone(), &spec).unwrap(), expected, "{engine:?} {raw}");
                }
            }
        }
        // Optional and Mandatory with the separately permitted certificate override.
        for (spellings, expected) in
            [(&["false", "optional", "no", "0"][..], PLAIN), (&["true", "mandatory", "yes", "1"][..], ENCRYPTED)]
        {
            for &raw in spellings {
                let mut spec = raw_spec(roster.require(&engine_ids::MSSQL).unwrap(), raw);
                spec.options.insert("trustServerCertificate".into(), "true".into());
                assert_eq!(
                    native_verification(engine_ids::MSSQL, &spec).unwrap(),
                    expected,
                    "{raw} with trust override"
                );
            }
        }
    }

    #[test]
    fn blank_modes_use_the_default_and_unknown_modes_fail_in_native_configuration() {
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines().filter(|owner| owner.spec().abilities().sessions) {
            let engine = owner.id();
            for host in ["db.example", "localhost"] {
                let mut default = raw_spec(owner, "");
                default.host = host.into();
                default.options.clear();
                let expected = native_tls_mode(&default);
                for raw in ["", " 	 "] {
                    let mut spec = raw_spec(owner, raw);
                    spec.host = host.into();
                    let connection = ResolvedConnection::open(&spec, owner).unwrap();
                    connection.validate_security().unwrap();
                    let info = connection.connection_security().unwrap().unwrap();
                    assert_eq!(info.settings.mode, None, "{engine:?} {raw:?}");
                    assert_eq!(info.effective_mode, expected, "{engine:?} {host}");
                    assert_eq!(native_tls_mode(&spec), expected, "{engine:?} {host}");
                }
            }
            let spec = raw_spec(owner, "private-test-value");
            let error = native_verification(engine.clone(), &spec).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidInput, "{engine:?}");
            let key = owner.spec().connection_security().unwrap().mode_option;
            assert_eq!(error.message, format!("The TLS mode in {key} is not one this engine supports."));
            assert!(!error.hint.unwrap().contains("private-test-value"));
        }
        let postgres = roster.require(&engine_ids::POSTGRES).unwrap();
        let mut token = raw_spec(postgres, "private-test-value");
        token.auth = AuthKind::AWS_IAM;
        assert!(ResolvedConnection::open(&token, postgres).unwrap().validate_security().is_err());
        assert_eq!(native_verification(engine_ids::POSTGRES, &token).unwrap_err().code, ErrorCode::InvalidInput);

        let mysql = roster.require(&engine_ids::MYSQL).unwrap();
        let mut shadowed = raw_spec(mysql, "VERIFY_IDENTITY");
        shadowed.options.insert("ssl_mode".into(), "private-test-value".into());
        assert!(ResolvedConnection::open(&shadowed, mysql).unwrap().validate_security().is_err());
        assert_eq!(native_verification(engine_ids::MYSQL, &shadowed).unwrap_err().code, ErrorCode::InvalidInput);
    }

    fn raw_spec(owner: ResolvedEngine, raw: &str) -> ConnectionSpec {
        let security = owner.spec().connection_security().unwrap();
        let mut spec = ConnectionSpec {
            engine: Some(owner.id()),
            host: "db.example".into(),
            user: Some("reader".into()),
            ..Default::default()
        };
        spec.options.insert(security.mode_option, raw.into());
        spec
    }

    fn native_verification(engine: EngineId, spec: &ConnectionSpec) -> Result<(bool, bool, bool)> {
        match engine.as_str() {
            "mssql" => culprit_mssql_provider::native_test_support::parsed_tls_verification(spec),
            "postgres" | "yugabyte" => culprit_postgres_provider::native_test_support::parsed_tls_verification(spec),
            "mysql" => culprit_mysql_provider::native_test_support::parsed_tls_verification(spec),
            "clickhouse" => culprit_clickhouse_provider::parsed_tls_verification(spec),
            _ => unreachable!("a file connection has no verifier"),
        }
    }

    fn assert_decodes_as(
        owner: ResolvedEngine,
        security: &culprit_core::ConnectionSecuritySpec,
        raw: &str,
        canonical: &str,
    ) {
        let mut spec = ConnectionSpec {
            engine: Some(owner.id()),
            host: "db.example".into(),
            user: Some("reader".into()),
            ..Default::default()
        };
        spec.options.insert(security.mode_option.clone(), raw.into());
        let engine = owner.id();
        let mode = security.raw_mode(raw).unwrap();
        assert_eq!(mode.value, canonical, "{engine:?} {raw}");
        if let Some(key) = &security.trust_certificate_option
            && mode.allows_trust_certificate
        {
            spec.options.insert(key.clone(), "true".into());
        }
        let connection = ResolvedConnection::open(&spec, owner).unwrap();
        connection.validate_security().unwrap();
        assert_eq!(connection.connection_security().unwrap().unwrap().effective_mode, canonical, "{engine:?} {raw}");
        assert_eq!(native_tls_mode(&spec), canonical, "{engine:?} {raw}");
    }
}

#[cfg(test)]
mod generated_id_test {
    use std::cell::RefCell;

    thread_local! {
        static NEXT: RefCell<Option<String>> = const { RefCell::new(None) };
    }

    pub(super) fn set(id: String) {
        NEXT.set(Some(id));
    }

    pub(super) fn take() -> Option<String> {
        NEXT.take()
    }
}
