//! What the question about a replica that is behind declares.
use super::redo;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    activity::reads::held::{participants::selected_sql, telemetry::recovery::bounded_budget},
    capture_recipes::{CaptureLimit, Reader, Selects},
    dataset::PlainSubject,
    local_source::Detail,
    platform::ENGINE_EDITION_ENTERPRISE,
    reads::{
        Cost, DeclaredRecipe, ForeignRow, Lacking, NestedTexts, OnStandby, OwnRead, PartWithRights, ReadId, ReadRow,
        Recipe, Repeats, Shared, Texts, WithoutRights,
    },
    replication::{
        LAYOUT, local_availability_sql,
        reads::{
            capture::{ALL_AVAILABILITY_COLUMNS, FROM_THE_CATALOG},
            native::{guarded_sql, guarded_sql_about},
        },
        recovery::MssqlRecoveryEndpoint,
    },
    request_work::execution_profile::ExecutionFocusRedaction,
    rights,
    safety::{Admission, DeclaredSql},
};
use culprit_model::{MeasurementScope, Result, SharedResourceKind};
use culprit_protocol::{
    DatasetFields, READABLE_SECONDARY_RECOVERY_SOURCE, RecipePurpose,
    activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    recipes::RecipeSubject,
    secondary_recovery::SecondaryRecoveryPoint,
};

/// What the redo of a readable secondary waits for, and whether the request that reads there is in its way.
pub struct ReadableSecondaryRecovery;

impl DeclaredRecipe for ReadableSecondaryRecovery {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.readable-secondary-recovery"),
        version: 3,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: &[ENGINE_EDITION_ENTERPRISE],
        rights: rights::BOXED_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[PartWithRights {
            rights: rights::AVAILABILITY_NAMES,
            hides: FROM_THE_CATALOG,
            lacks: &[
                Lacking::Field("native_name"),
                Lacking::Field("mode"),
                Lacking::Field("native_mode"),
                Lacking::Field("group"),
                Lacking::Field("replica"),
            ],
        }],
        limit: CaptureLimit::Source(bounded_budget),
        cost: Cost::ApprovedUnmeasured(
            "it sends the statement about the replicas, which takes up to 7.8 MB of query memory",
        ),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql { admission: Admission::Endpoint(Detail::Authority), statements: |_, _| Ok(statements()) },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        crate::activity::reads::held::readable_secondary_recovery_fixture::recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "command": "DB STARTUP", "blocking_session_id": 42, "wait_type": "LCK_M_SCH_M" })
    }
}

/// The replica that is behind, looked at twice with what its redo waits for.
fn statements() -> Vec<String> {
    vec![
        selected_sql(),
        guarded_sql(LAYOUT),
        guarded_sql_about(&local_availability_sql(ALL_AVAILABILITY_COLUMNS)),
        redo::SQL.to_owned(),
    ]
}

impl OwnRead for ReadableSecondaryRecovery {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::ReadableSecondaryRecovery);
    const SOURCES: &'static [&'static str] = &[READABLE_SECONDARY_RECOVERY_SOURCE];
    const READER: Reader = Reader::ReadableSecondaryRecovery;
    /// The redo is asked about for one request that may be in its way.
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Nobody;
}

impl<Session: RequestSession, Lock: ActivityLock> ReadRow
    for ForeignRow<SecondaryRecoveryPoint<ActivityRequestFocus<RequestPoint<Session, Lock>>, MssqlRecoveryEndpoint>>
{
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &[],
        asked: &["focus/original/**"],
        record: |point, fields| fields.add_request("focus/original", &*point.focus),
        mask: |point, grammar| point.focus.redact_original(grammar),
    });
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |row| row.0.context.target.measurement_scope();
    fn key(&self) -> Result<String> {
        self.0.key()
    }
    fn is_valid(&self) -> bool {
        self.0.is_valid()
    }
}
