//! Closed source-owned request details keep native identity and counter meanings independent.
use super::{ActivityKey, Deserialize, EngineId, NativeIdentity, Serialize, TS, mssql, mysql, postgres};
use crate::t;
use crate::telemetry::ActivityRequestFocus;
use crate::telemetry::ActivityScopeBasis;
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
        if actor.request.is_none() {
            return false;
        }
        match self {
            Self::ClickHouseProcess => CURRENT_REQUEST_WORK.matches_identity(actor, scope, statement),
            Self::MysqlStatementEvent => {
                culprit_mysql_knowledge::request_work::matches_identity(actor, scope, statement)
            }
            Self::MssqlRequest => culprit_mssql::request_work::matches_identity(actor, scope, statement),
            Self::PostgresCopy => {
                culprit_postgres_knowledge::request_work::copy::matches_identity(actor, scope, statement)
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
