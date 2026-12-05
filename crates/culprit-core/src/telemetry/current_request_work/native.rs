//! Closed source-owned request details keep native identity and counter meanings independent.
use super::*;
use culprit_clickhouse_knowledge::evidence::CURRENT_REQUEST_WORK;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum CurrentRequestWorkProfile {
    ClickHouseProcess,
    MysqlStatementEvent,
    MssqlRequest,
    PostgresCopy,
}

impl CurrentRequestWorkProfile {
    fn admission_owner(&self) -> Option<crate::EngineId> {
        Some(self.engine())
    }

    pub const ALL: [Self; 4] =
        [Self::ClickHouseProcess, Self::MysqlStatementEvent, Self::PostgresCopy, Self::MssqlRequest];

    pub fn engine(self) -> EngineId {
        match self {
            Self::ClickHouseProcess => CURRENT_REQUEST_WORK.owner(),
            Self::MysqlStatementEvent => super::mysql::ENGINE,
            Self::MssqlRequest => super::mssql::ENGINE,
            Self::PostgresCopy => super::postgres::ENGINE,
        }
    }

    pub fn matches_identity(self, actor: &ActivityKey, scope: ActivityScopeBasis, statement: &NativeIdentity) -> bool {
        let Some(request) = &actor.request else { return false };
        match self {
            Self::ClickHouseProcess => CURRENT_REQUEST_WORK.matches_identity(actor, scope, statement),
            Self::MysqlStatementEvent => {
                matches!(scope, ActivityScopeBasis::RequestDatabase | ActivityScopeBasis::SessionDatabase)
                    && crate::engines::mysql_activity_statement_identity(&actor.session, request).as_ref()
                        == Some(statement)
            }
            Self::MssqlRequest => {
                scope == ActivityScopeBasis::RequestDatabase
                    && super::mssql::mssql_actor_is_valid(actor)
                    && mssql_request_statement_identity_is_valid(statement)
            }
            Self::PostgresCopy => {
                scope == ActivityScopeBasis::SessionDatabase
                    && super::postgres::postgres_actor_is_valid(actor)
                    && crate::engines::postgres_activity_statement_identity(
                        &actor.session.id,
                        &actor.session.generation,
                        &request.generation,
                    ) == *statement
            }
        }
    }

    pub fn accepts_focus(self, focus: &ActivityRequestFocus) -> bool {
        focus.is_valid()
            && focus.target.engine() == self.engine()
            && self.matches_identity(&focus.original.key, focus.original.scope, &focus.statement_identity)
    }

    pub(crate) fn accepts_source(self, source: &str) -> bool {
        match self {
            Self::ClickHouseProcess => source == CURRENT_REQUEST_WORK.source(),
            _ => true,
        }
    }

    pub(crate) fn not_observed_summary(self) -> String {
        match self {
            Self::ClickHouseProcess => CURRENT_REQUEST_WORK.not_observed_summary(),
            Self::MysqlStatementEvent => crate::t!("view.current_request_work.summary.not_observed"),
            Self::MssqlRequest => culprit_mssql::request_work::not_observed(),
            Self::PostgresCopy => culprit_postgres_knowledge::request_work::not_observed(),
        }
    }
}
