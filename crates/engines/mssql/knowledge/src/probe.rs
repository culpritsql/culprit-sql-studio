//! Interpret SQL Server probe rows and their permission and Query Store evidence.
pub mod reads;
use crate::platform::{Deployment, ENGINE_EDITION_AZURE_SQL_DATABASE, PlatformCapabilities};
use crate::query_store::QueryStoreReadMode;
use crate::row::NativeRow;
use culprit_model::{
    Capability, Error, ErrorCode, ErrorDetail, MissingCapability, ServerInfo, i18n::Message, message, t,
};
use culprit_protocol::CollectionStop;

use culprit_model::{AdviceDisclosure, AdviceIdentifierQuote, AdviceSql, SensitiveKind};
use culprit_mssql_portable::{PROFILE, advice_fragments as advice};

fn grant(permission: culprit_model::AdviceFragment, principal: &str) -> AdviceSql {
    let mut statement = AdviceSql::builder();
    statement
        .fragment(permission)
        .sensitive(SensitiveKind::LoginName, principal, AdviceIdentifierQuote::Strict)
        .fragment(advice::SEMICOLON);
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
    pub started_at: Option<String>,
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
        if self.is_azure_sql_database() {
            return "Azure SQL Database".into();
        }
        if self.capabilities.deployment == Deployment::ManagedInstance {
            return "Azure SQL Managed Instance".into();
        }
        match self.capabilities.major {
            Some(17) => "SQL Server 2025".into(),
            Some(16) => "SQL Server 2022".into(),
            Some(15) => "SQL Server 2019".into(),
            Some(14) => "SQL Server 2017".into(),
            Some(13) => "SQL Server 2016".into(),
            Some(12) => "SQL Server 2014".into(),
            None => "SQL Server".into(),
            Some(n) => t!("provider.mssql.product.version", version = n.to_string()),
        }
    }

    /// Whether this login can read the database-scoped DMVs Culprit relies on.
    pub fn can_read_dmvs(&self) -> bool {
        self.can_view_database_state == Some(true) || self.can_view_server_state == Some(true)
    }

    pub fn missing_dmv_capability(&self, capability: Capability, denial: Message) -> MissingCapability {
        if !self.can_read_dmvs() && (self.can_view_database_state.is_none() || self.can_view_server_state.is_none()) {
            MissingCapability::new(capability, permission_unknown("VIEW DATABASE STATE / VIEW SERVER STATE"))
        } else {
            MissingCapability::sql(capability, denial, self.monitoring_action())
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
        QueryStoreProbe::Present(qs) if qs.readable() && dmv => have.push(Capability::IntervalHistory),
        QueryStoreProbe::Present(qs) if qs.readable() => missing.push(p.missing_dmv_capability(
            Capability::IntervalHistory,
            message!("provider.mssql.capability.query_store_unreadable"),
        )),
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
            missing.push(if error.code == ErrorCode::PermissionDenied {
                MissingCapability::sql(Capability::IntervalHistory, error.message_source(), p.monitoring_action())
            } else {
                MissingCapability::new(Capability::IntervalHistory, error.message_source())
            });
        }
    }
    if !p.query_store_readable() && dmv {
        have.push(Capability::PlanCache);
    }

    let dmv_backed = [
        Capability::TableStats,
        Capability::IndexUsage,
        Capability::MissingIndexes,
        Capability::WaitStats,
        Capability::Sessions,
    ];
    for capability in dmv_backed {
        if dmv {
            have.push(capability);
            continue;
        }
        missing.push(p.missing_dmv_capability(capability, message!("provider.mssql.capability.no_server_state")));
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
    engine: culprit_model::ResolvedEngine,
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
        started_at: p.started_at.clone(),
        read_only_session: false,
        capabilities,
        missing,
    }
}

pub fn permission_hint() -> String {
    culprit_model::t!("provider.mssql.error.permission.hint")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn principal_names_cannot_break_out_of_the_grant() {
        let sql = grant(advice::GRANT_SHOWPLAN, "app]; DROP LOGIN sa; --");
        let render = |access| sql.render(access, PROFILE.dialect(), PROFILE.grammar()).unwrap();
        assert_eq!(render(AdviceDisclosure::Granted), "GRANT SHOWPLAN TO [app]]; DROP LOGIN sa; --];");
        assert_eq!(
            render(AdviceDisclosure::Redacted),
            format!("GRANT SHOWPLAN TO {};", SensitiveKind::LoginName.sql_placeholder())
        );
    }
}
