//! What the regular look at everybody who is connected declares.
#[cfg(any(test, feature = "native-test-support"))]
use super::fixture;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    activity::reads::{
        IdentityDetail, held::telemetry::participants::census_budget, page_server_reads::Availability, query_memory,
        roster, sql,
    },
    capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses},
    local_source::Detail,
    platform,
    reads::{
        Cost, DeclaredRecipe, Hidden, Lacking, OnStandby, OwnRead, PartWithRights, ReadId, Recipe, Repeats,
        WithoutRights,
    },
    rights,
    safety::{Admission, DeclaredSql, activity::chosen_sessions},
};
use culprit_model::identity::SharedResourceKind;
use culprit_protocol::{RecipePurpose, activity::ACTIVITY_SESSIONS_SOURCE, recipes::RecipeSubject};

/// The open transactions. Everybody is listed without them, and an idle session then doesn't say what it still holds.
const TRANSACTIONS: PartWithRights = PartWithRights {
    rights: rights::TRANSACTIONS,
    hides: &[
        Hidden::Column("session_transactions"),
        Hidden::Column("begun_transactions"),
        Hidden::Column("database_transactions"),
        Hidden::Refusal("refused_transactions"),
    ],
    lacks: &[Lacking::Field("transaction"), Lacking::Field("transaction_age_ms"), Lacking::Field("scope")],
};

/// It has to answer during a shortage of any of these. Measured where it shows its 1,000 sessions, and almost every run
/// finds what it needs in memory.
const USES: Uses = Uses {
    workers: AtMost(1),
    data_reads: AtMost(24),
    log_writes: AtMost(0),
    memory_grants: AtMost(0),
    at_high_cpu: None,
    at_busy_disk: Some("whoever keeps the disk busy is found through it"),
};

/// Everybody who is connected to one database, what they run and whom they wait for.
pub struct DatabaseActivity;

impl DeclaredRecipe for DatabaseActivity {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.activity"),
        version: 13,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: &[],
        rights: rights::STATE,
        without_rights: WithoutRights::Refused,
        parts: &[TRANSACTIONS],
        limit: CaptureLimit::Source(census_budget),
        cost: Cost::Measured(USES),
        repeats: Repeats::AsForEveryEngine,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Activity),
            statements: |admission, _| Ok(statements(admission)),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        fixture::recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!([
            { "scope": "database", "coverage": { "source": "sessions" } },
            { "key": { "session": { "id": "42" } }, "request_counters": { "logical_reads": "20" } },
        ])
    }
}

/// The same for all databases of a server that has more than one.
pub struct InstanceActivity;

impl DeclaredRecipe for InstanceActivity {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.instance-activity"),
        version: 1,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: platform::INSTANCE_RESOURCE_EDITIONS,
        rights: rights::INSTANCE_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(census_budget),
        cost: Cost::Measured(USES),
        repeats: Repeats::AsForEveryEngine,
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::Endpoint(Detail::Activity),
            statements: |admission, _| Ok(statements(admission)),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        fixture::recordings_of_an_instance()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!([
            { "scope": "server", "coverage": { "source": "sessions" } },
            { "key": { "session": { "id": "42" } }, "request_counters": { "logical_reads": "20" } },
        ])
    }
}

/// First who is there, then what those are doing that matter most, and at last who has the memory that somebody waits for.
fn statements(admission: Admission) -> Vec<String> {
    let mut statements = vec![roster::query(Some(IdentityDetail::Endpoint))];
    statements.extend(chosen_sessions(admission));
    statements.push(sql::chosen_sessions(IdentityDetail::Endpoint, SQL_SERVER_2012));
    statements.push(query_memory::query());
    statements
}

/// It lacks the names that Query Store gives a running statement. No other read of the requests admits it.
const SQL_SERVER_2012: sql::RequestFields =
    sql::RequestFields { page_server_reads: Availability::NotApplicable, statement_names: false };

impl OwnRead for DatabaseActivity {
    const SELECTS: Selects = Selects::Activity;
    const SOURCES: &'static [&'static str] = &[ACTIVITY_SESSIONS_SOURCE];
    const READER: Reader = Reader::Census;
}

impl OwnRead for InstanceActivity {
    const SELECTS: Selects = Selects::Activity;
    const SOURCES: &'static [&'static str] = &[ACTIVITY_SESSIONS_SOURCE];
    const READER: Reader = Reader::Census;
}
