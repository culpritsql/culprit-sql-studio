//! Interpret SQL Server probe rows and their permission and Query Store evidence.
pub mod reads;
use crate::platform::{Deployment, ENGINE_EDITION_AZURE_SQL_DATABASE, PlatformCapabilities};
use crate::query_store::QueryStoreReadMode;
use crate::row::NativeRow;
use crate::{rights, sources};
use culprit_model::{
    Capability, Error, ErrorCode, ErrorDetail, MissingCapability, ServerInfo, Source, error::Held, format,
    i18n::Message, message, t,
};
use culprit_protocol::CollectionStop;

use culprit_model::{AdviceDisclosure, AdviceIdentifierQuote, AdviceSql};
use culprit_mssql_portable::{PROFILE, advice_fragments as advice};

fn grant(permission: culprit_model::AdviceFragment, principal: &str) -> AdviceSql {
    let mut statement = AdviceSql::builder();
    statement.fragment(permission).identifier(principal, AdviceIdentifierQuote::Strict).fragment(advice::SEMICOLON);
    statement.build()
}

#[derive(Clone, Debug, Default)]
pub struct QueryStoreState {
    pub actual: String,
    /// The supported public options and native layout, shared with retained Settings capture.
    pub options: NativeRow,
}

impl QueryStoreState {
    pub fn readable(&self) -> bool {
        QueryStoreReadMode::from_native(&self.actual).is_some()
    }

    fn state_keyword(&self) -> &'static str {
        match self.actual.as_str() {
            "OFF" => "OFF",
            "READ_ONLY" => "READ_ONLY",
            "READ_WRITE" => "READ_WRITE",
            "READ_CAPTURE_SECONDARY" => "READ_CAPTURE_SECONDARY",
            "ERROR" => "ERROR",
            _ => "other",
        }
    }

    pub fn unavailable_message(&self) -> Message {
        message!(
            "provider.mssql.capability.query_store_state",
            state = culprit_model::i18n::MessageValue::keyword(self.state_keyword()),
            native = &self.actual
        )
    }

    pub fn limited_history_message(&self) -> Message {
        message!(
            "provider.mssql.capability.query_store_off",
            state = culprit_model::i18n::MessageValue::keyword(self.state_keyword()),
            native = &self.actual
        )
    }
}

#[derive(Clone, Debug)]
pub enum QueryStoreProbe {
    UnsupportedVersion,
    Failed(Error),
    Present(QueryStoreState),
}

/// Driver messages and hints can contain database and principal names. Retain only the classified cause.
pub fn query_store_read_error(error: Error) -> Error {
    let reason = match (error.code, error.detail) {
        (ErrorCode::PermissionDenied, _) => message!("provider.mssql.capability.query_store_unreadable"),
        (ErrorCode::Timeout, _) => message!(
            "provider.mssql.capability.query_store_interrupted",
            cause = culprit_model::i18n::MessageValue::keyword("timeout")
        ),
        (ErrorCode::ConnectionFailed, _) => message!(
            "provider.mssql.capability.query_store_interrupted",
            cause = culprit_model::i18n::MessageValue::keyword("connection")
        ),
        (ErrorCode::AuthFailed, _) => message!(
            "provider.mssql.capability.query_store_interrupted",
            cause = culprit_model::i18n::MessageValue::keyword("login")
        ),
        (_, Some(ErrorDetail::CollectionStopped(CollectionStop::Cancelled))) => message!(
            "provider.mssql.capability.query_store_interrupted",
            cause = culprit_model::i18n::MessageValue::keyword("cancelled")
        ),
        (_, Some(ErrorDetail::CollectionStopped(CollectionStop::CancellationUnconfirmed))) => {
            message!("collection.cancellation_unconfirmed")
        }
        (_, Some(ErrorDetail::CollectionStopped(CollectionStop::SourceNotReady))) => {
            message!("collection.source_not_ready")
        }
        (_, Some(ErrorDetail::CollectionStopped(stop))) if stop != CollectionStop::InvalidPage => {
            message!("collection.source_stopped")
        }
        _ => message!("provider.mssql.capability.query_store_options"),
    };
    let mut safe = Error::new(error.code, reason).with_diagnostic_from(&error);
    safe.detail = error.detail;
    safe
}

#[derive(Clone, Debug)]
pub struct Probe {
    pub version: String,
    pub capabilities: PlatformCapabilities,
    pub edition: String,
    pub database: String,
    pub data_bytes: Option<f64>,
    pub can_view_database_state: Option<bool>,
    pub can_view_server_state: Option<bool>,
    pub can_showplan: Option<bool>,
    pub can_view_definition: Option<bool>,
    pub login: String,
    pub user: String,
    /// An error where this login can't read it.
    pub started_at: culprit_model::Result<Option<String>>,
    pub query_store: QueryStoreProbe,
}

impl Probe {
    pub fn is_azure_sql_database(&self) -> bool {
        matches!(self.capabilities.deployment, Deployment::AzureSqlDatabase | Deployment::AzureHyperscale)
    }

    pub fn platform(&self) -> Option<culprit_model::Platform> {
        self.capabilities.deployment.display_platform()
    }

    pub fn product(&self) -> String {
        if let Some(product) = self.capabilities.deployment.hosted_product() {
            return product.into();
        }
        match self.capabilities.major {
            Some(17) => "SQL Server 2025".into(),
            Some(16) => "SQL Server 2022".into(),
            Some(15) => "SQL Server 2019".into(),
            Some(14) => "SQL Server 2017".into(),
            Some(13) => "SQL Server 2016".into(),
            Some(12) => "SQL Server 2014".into(),
            None => "SQL Server".into(),
            Some(n) => t!("provider.mssql.product.version", version = format::digits(n.to_string())),
        }
    }

    /// Whether this login can read what the database says about itself. A scan then asks for the state of the whole
    /// server too: the server shows some of it to a login with a right on one database.
    pub fn can_read_dmvs(&self) -> bool {
        self.can_view_database_state == Some(true) || self.can_view_server_state == Some(true)
    }

    /// What the server said about a right without which it leaves rows out.
    pub fn held(&self, right: &str) -> Held {
        match self.can_view_definition {
            Some(true) if right == rights::EVERY_OBJECT => Held::Yes,
            Some(false) if right == rights::EVERY_OBJECT => Held::No,
            _ => Held::NotKnown,
        }
    }

    /// Whether the login has the right that `source` needs, before anybody asks for the source itself.
    fn may_read(&self, source: &Source) -> bool {
        let needs_no_server = [rights::DATABASE_STATE.named, rights::OBJECT_STATE.named].contains(&source.needs)
            || self.is_azure_sql_database() && source.needs == rights::STATE.named;
        if needs_no_server { self.can_read_dmvs() } else { self.can_view_server_state == Some(true) }
    }

    /// The server didn't say whether the login may read its state. Then nobody can name what the login lacks.
    pub fn state_is_unknown(&self) -> bool {
        !self.can_read_dmvs()
            && (self.can_view_database_state.is_none()
                || self.can_view_server_state.is_none() && !self.is_azure_sql_database())
    }

    /// Why this login doesn't read `source`.
    pub fn closed_message(&self, source: &Source) -> Message {
        if self.state_is_unknown() {
            permission_unknown("VIEW DATABASE STATE / VIEW SERVER STATE")
        } else {
            source.closed_message(rights::platforms(self.capabilities))
        }
    }

    /// Why this login doesn't get `capability` from `source`, and the statement that changes it.
    pub fn closed(&self, capability: Capability, source: &Source) -> MissingCapability {
        let reason = self.closed_message(source);
        if self.state_is_unknown() {
            MissingCapability::new(capability, reason)
        } else {
            match self.helpful_grant() {
                Some(grant) => MissingCapability::sql(capability, reason, grant),
                None => MissingCapability::new(capability, reason),
            }
        }
    }

    /// None if the login already has the right that Culprit asks for. What a database in a pool still refuses then takes a
    /// role on the server, which the reason names and Culprit doesn't ask for.
    pub fn helpful_grant(&self) -> Option<AdviceSql> {
        let has_it = self.is_azure_sql_database() && self.can_view_database_state == Some(true);
        (!has_it).then(|| self.monitoring_action())
    }

    /// What `source` gives to a scan of this login.
    fn expect(&self, source: &Source, have: &mut Vec<Capability>, missing: &mut Vec<MissingCapability>) {
        for capability in source.delivers {
            if self.may_read(source) {
                have.push(*capability);
            } else {
                missing.push(self.closed(*capability, source));
            }
        }
    }

    /// Current table-type projection uses JSON grammar introduced by SQL Server 2016. Managed Azure variants
    /// expose that grammar independently of the boxed product major version. This says nothing about permissions.
    pub fn supports_current_type_schema(&self) -> bool {
        self.capabilities.supports_current_type_schema()
    }

    /// The exact statement an administrator should run to unlock the monitoring views.
    pub fn grant_hint(&self) -> String {
        self.monitoring_action()
            .render(AdviceDisclosure::Granted, PROFILE.dialect(), PROFILE.grammar())
            .unwrap_or_else(|_| "…".into())
    }

    pub fn monitoring_action(&self) -> AdviceSql {
        monitoring_action(self.capabilities.edition.code(), self.capabilities.major, &self.login, &self.user)
    }

    pub fn query_store_readable(&self) -> bool {
        matches!(&self.query_store, QueryStoreProbe::Present(qs) if qs.readable())
    }
}

pub fn permission_unknown(permission: &'static str) -> Message {
    message!("provider.mssql.capability.permission_unknown", permission = permission)
}

pub fn monitoring_grant(edition: i64, major: u32, login: &str, user: &str) -> String {
    monitoring_action(edition, Some(major), login, user)
        .render(AdviceDisclosure::Granted, PROFILE.dialect(), PROFILE.grammar())
        .unwrap_or_else(|_| "…".into())
}

fn monitoring_action(edition: i64, major: Option<u32>, login: &str, user: &str) -> AdviceSql {
    if edition == ENGINE_EDITION_AZURE_SQL_DATABASE {
        return grant(advice::GRANT_VIEW_DATABASE, user);
    }
    grant(
        if major.is_some_and(|major| major >= 16) { advice::GRANT_VIEW_PERFORMANCE } else { advice::GRANT_VIEW_SERVER },
        login,
    )
}

/// What a login can be expected to read, before collecting anything.
pub fn expected_capabilities(p: &Probe) -> (Vec<Capability>, Vec<MissingCapability>) {
    let mut have = Vec::new();
    let mut missing = Vec::new();
    let dmv = p.can_read_dmvs();

    match &p.query_store {
        QueryStoreProbe::Present(qs) if qs.readable() => p.expect(&sources::QUERY_STORE, &mut have, &mut missing),
        QueryStoreProbe::Present(qs) => missing.push(MissingCapability::sql(
            Capability::IntervalHistory,
            qs.unavailable_message(),
            AdviceSql::from_fragment(advice::ENABLE_CURRENT_QUERY_STORE),
        )),
        QueryStoreProbe::UnsupportedVersion => missing.push(MissingCapability::new(
            Capability::IntervalHistory,
            message!("provider.mssql.capability.query_store_missing"),
        )),
        QueryStoreProbe::Failed(error) => {
            missing.push(if error.is_about_a_right() {
                let reason = sources::QUERY_STORE.closed_message(rights::platforms(p.capabilities));
                MissingCapability::sql(Capability::IntervalHistory, reason, p.monitoring_action())
            } else {
                MissingCapability::new(Capability::IntervalHistory, error.message_source())
            });
        }
    }
    if !p.query_store_readable() {
        p.expect(&sources::PLAN_CACHE, &mut have, &mut missing);
    }
    for source in
        [sources::TABLES, sources::index_usage(), sources::MISSING_INDEXES, sources::WAITS, sources::sessions()]
    {
        p.expect(&source, &mut have, &mut missing);
    }
    have.push(Capability::Statistics);
    if dmv {
        have.push(Capability::QueryPlans);
    }
    if p.is_azure_sql_database() && dmv {
        have.push(Capability::ResourceUsage);
    }
    match p.can_showplan {
        Some(true) => have.push(Capability::EstimatedPlans),
        Some(false) => missing.push(MissingCapability::sql(
            Capability::EstimatedPlans,
            message!("provider.mssql.capability.no_showplan"),
            grant(advice::GRANT_SHOWPLAN, &p.user),
        )),
        None => missing.push(MissingCapability::new(Capability::EstimatedPlans, permission_unknown("SHOWPLAN"))),
    }
    (have, missing)
}

pub fn server_info(
    p: &Probe,
    capabilities: Vec<Capability>,
    missing: Vec<MissingCapability>,
    engine: culprit_model::Engine,
) -> ServerInfo {
    ServerInfo {
        engine: culprit_mssql_portable::ID,
        product: p.product(),
        version: p.version.clone(),
        edition: Some(p.edition.clone()).filter(|e| !e.is_empty()),
        cloud: p.platform().map(|c| c.label_in(engine.spec()).to_string()),
        platform: p.platform(),
        database: p.database.clone(),
        database_size_bytes: p.data_bytes,
        started_at: p.started_at.clone().unwrap_or_default(),
        read_only_session: false,
        capabilities,
        missing,
    }
}

pub fn permission_hint() -> String {
    culprit_model::t!("provider.mssql.error.permission.hint")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        platform::{EngineEdition, ServiceObjective},
        session::scripted::FakeRead,
    };
    use culprit_model::coverage::HiddenRows;

    pub(crate) fn probe_of(edition: i64, objective: Option<ServiceObjective>, database: bool, server: bool) -> Probe {
        let capabilities = PlatformCapabilities {
            deployment: Deployment::from_observation(edition, None, false, None),
            edition: EngineEdition::from_native(edition).unwrap(),
            major: Some(16),
            database_writable: Some(true),
            objective,
        };
        Probe {
            version: "16.0".into(),
            capabilities,
            edition: String::new(),
            database: "shop".into(),
            data_bytes: None,
            can_view_database_state: Some(database),
            can_view_server_state: Some(server),
            can_showplan: Some(true),
            can_view_definition: Some(true),
            login: "reader".into(),
            user: "reader".into(),
            started_at: Ok(None),
            query_store: QueryStoreProbe::UnsupportedVersion,
        }
    }

    /// What Culprit promises for a login by the two answers of the server, with the right that each missing part names.
    fn promised(edition: i64, objective: Option<ServiceObjective>, database: bool, server: bool) -> Vec<String> {
        let probe = probe_of(edition, objective, database, server);
        let (have, missing) = expected_capabilities(&probe);
        assert_eq!(have.iter().filter(|have| missing.iter().any(|missing| missing.capability == **have)).count(), 0);
        let state = |missing: &&MissingCapability| missing.capability != Capability::IntervalHistory;
        let words = missing.iter().filter(state).map(|missing| missing.reason.text().to_owned());
        words
            .map(|words| words.split(" in full needs ").last().unwrap().replace(", which this login lacks.", ""))
            .collect()
    }

    /// The catalog of a login that sees half of the tables looks like that of a small database.
    #[test]
    fn every_list_of_objects_waits_for_the_right_that_shows_them_all() {
        let probe = |can_view_definition| Probe { can_view_definition, ..probe_of(5, None, true, false) };
        for (told, held) in [(Some(true), Held::Yes), (Some(false), Held::No), (None, Held::NotKnown)] {
            assert_eq!(probe(told).held("VIEW DEFINITION"), held);
            assert_eq!(probe(told).held("VIEW DATABASE STATE"), Held::NotKnown, "the server refuses such a read");
        }
        for source in sources::SCHEMA.iter().chain([&sources::PARTITIONS, &sources::TRIGGERS, &sources::OBJECTS]) {
            let platforms = rights::platforms(probe(None).capabilities);
            let hidden = HiddenRows::of(source.needs, platforms, |right| probe(Some(false)).held(right));
            assert_eq!(hidden, Some(HiddenRows::Lacks("VIEW DEFINITION")), "{}", source.name);
        }
    }

    #[test]
    fn a_right_on_the_database_promises_only_what_the_database_says_about_itself() {
        const SERVER: &str = "VIEW SERVER PERFORMANCE STATE";
        const DATABASE: &str = "VIEW DATABASE PERFORMANCE STATE";
        // Cached plans, the use of indexes, missing indexes, waits and sessions belong to the whole server.
        assert_eq!(promised(3, None, true, false), [SERVER; 5]);
        assert_eq!(promised(3, None, false, false), [SERVER, DATABASE, SERVER, SERVER, SERVER, SERVER]);
        assert_eq!(promised(3, None, true, true), [""; 0]);
        // In an elastic pool the databases share their server, so some views want a role there.
        let pool = Some(ServiceObjective::ElasticPool);
        assert_eq!(promised(5, pool, true, false), ["##MS_ServerStateReader##"; 3]);
        let grants = |database| {
            let (_, missing) = expected_capabilities(&probe_of(5, pool, database, false));
            missing.iter().filter(|missing| missing.action.is_some()).count()
        };
        assert_eq!((grants(true), grants(false)), (0, 6), "nobody has to give a right that the login has");
        assert_eq!(promised(5, Some(ServiceObjective::Single), true, true), [""; 0]);
        assert_eq!(promised(5, pool, false, false)[1], "VIEW DATABASE STATE");
    }

    /// Culprit proposes exactly this right, so the probe has to notice it.
    #[tokio::test]
    async fn the_probe_asks_for_the_rights_that_the_views_check() {
        let mut native = FakeRead::new(vec![Ok(vec![])]);
        assert!(reads::run(&mut native).await.is_err());
        let sql = &native.calls[0].sql;
        for right in rights::SERVER_STATE.named.iter().chain(rights::DATABASE_STATE.named) {
            assert!(sql.contains(right.right), "{right}");
        }
    }

    #[test]
    fn principal_names_cannot_break_out_of_the_grant() {
        let sql = grant(advice::GRANT_SHOWPLAN, "app]; DROP LOGIN sa; --");
        for access in [AdviceDisclosure::Granted, AdviceDisclosure::Redacted] {
            let shown = sql.render(access, PROFILE.dialect(), PROFILE.grammar()).unwrap();
            assert_eq!(shown, "GRANT SHOWPLAN TO [app]]; DROP LOGIN sa; --];");
        }
    }
}
