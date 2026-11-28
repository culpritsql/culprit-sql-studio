//! Closed source-owned request details keep native identity and counter meanings independent.
use super::*;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum CurrentRequestWorkProfile {
    ClickHouseProcess,
    MysqlStatementEvent,
    MssqlRequest,
    PostgresCopy,
}

impl CurrentRequestWorkProfile {
    pub const ALL: [Self; 4] =
        [Self::ClickHouseProcess, Self::MysqlStatementEvent, Self::PostgresCopy, Self::MssqlRequest];

    pub fn engine(self) -> Engine {
        match self {
            Self::ClickHouseProcess => Engine::Clickhouse,
            Self::MysqlStatementEvent => Engine::Mysql,
            Self::MssqlRequest => Engine::Mssql,
            Self::PostgresCopy => Engine::Postgres,
        }
    }

    pub fn matches_identity(self, actor: &ActivityKey, scope: ActivityScopeBasis, statement: &NativeIdentity) -> bool {
        let Some(request) = &actor.request else { return false };
        match self {
            Self::ClickHouseProcess => {
                scope == ActivityScopeBasis::SessionDatabase
                    && clickhouse_running_statement(actor).as_ref() == Some(statement)
            }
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
                    && postgres_actor_is_valid(actor)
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
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
pub enum CurrentRequestWorkNative {
    ClickHouse { work: Box<RequestResourceCounters>, interval: ClickHouseProcessInterval },
    Mysql { work: Box<MysqlCurrentRequestWork> },
    Mssql { work: Box<MssqlCurrentRequestWork> },
    PostgresCopy { progress: Box<PostgresCopyProgress> },
}

impl CurrentRequestWorkNative {
    pub fn profile(&self) -> CurrentRequestWorkProfile {
        match self {
            Self::ClickHouse { .. } => CurrentRequestWorkProfile::ClickHouseProcess,
            Self::Mysql { .. } => CurrentRequestWorkProfile::MysqlStatementEvent,
            Self::Mssql { .. } => CurrentRequestWorkProfile::MssqlRequest,
            Self::PostgresCopy { .. } => CurrentRequestWorkProfile::PostgresCopy,
        }
    }
    pub fn engine(&self) -> Engine {
        self.profile().engine()
    }

    pub fn mysql(&self) -> Option<&MysqlCurrentRequestWork> {
        match self {
            Self::Mysql { work } => Some(work),
            _ => None,
        }
    }

    pub fn mysql_mut(&mut self) -> Option<&mut MysqlCurrentRequestWork> {
        match self {
            Self::Mysql { work } => Some(work),
            _ => None,
        }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::ClickHouse { work, .. } => work.is_valid(),
            Self::Mysql { work } => work.is_valid(),
            Self::Mssql { work } => work.is_valid(),
            Self::PostgresCopy { progress } => progress.is_valid(),
        }
    }

    pub(super) fn fits_point(&self, at: &str, statement: &NativeIdentity) -> bool {
        match self {
            Self::Mssql { work } => {
                ObservationBounds::new(at, &work.checked_until).is_some()
                    && statement.qualifiers.get("database_id") == Some(&work.native_database_id.to_string())
                    && work.current_plan.matches_statement(statement)
                    && match &work.current_plan {
                        MssqlCurrentRequestPlan::Observed { observed_from, .. } => {
                            ObservationBounds::new(at, observed_from).is_some()
                        }
                        MssqlCurrentRequestPlan::Unavailable { .. } => true,
                    }
            }
            _ => true,
        }
    }
    pub(super) fn fits_context(&self, context: &NativeReadContext) -> bool {
        match self {
            Self::Mssql { work } => work.fits_context(context),
            _ => true,
        }
    }

    pub(super) fn matches_embedded_actor(&self, actor: &ActivityKey) -> bool {
        match self {
            Self::Mysql { work } => work.matches_actor(actor),
            Self::Mssql { .. } => super::mssql::mssql_actor_is_valid(actor),
            Self::ClickHouse { work, interval } => actor.request.as_ref().is_some_and(|request| {
                work.elapsed_us.parse().is_ok_and(|elapsed| {
                    matches!(interval.binding(elapsed, &request.generation), Ok(FocusedRequestBinding::Matched))
                })
            }),
            Self::PostgresCopy { .. } => true,
        }
    }
}

fn postgres_actor_is_valid(actor: &ActivityKey) -> bool {
    actor
        .session
        .id
        .parse::<u32>()
        .is_ok_and(|pid| pid > 0 && pid <= i32::MAX as u32 && pid.to_string() == actor.session.id)
        && canonical_time(&actor.session.generation).is_ok()
        && actor
            .request
            .as_ref()
            .is_some_and(|request| request.id == "statement" && canonical_time(&request.generation).is_ok())
        && actor.transaction.is_none()
}
