//! What the question about a replica that is behind declares.
use super::{redo, standby};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    activity::reads::held::{participants::selected_sql, telemetry::recovery::bounded_budget},
    capture_recipes::{CaptureLimit, Reader, Selects},
    dataset::PlainSubject,
    local_source::Detail,
    platform::ENGINE_EDITION_ENTERPRISE,
    reads::{
        Cost, DeclaredRecipe, Lacking, OnStandby, OwnRead, PartWithRights, ReadId, Recipe, Repeats, WithoutRights,
    },
    replication::{
        layout_sql, local_availability_sql,
        reads::{
            capture::{ALL_AVAILABILITY_COLUMNS, FROM_THE_CATALOG},
            native::{guarded_sql, guarded_sql_about},
        },
    },
    rights,
    safety::{Admission, DeclaredSql},
};
use culprit_model::SharedResourceKind;
use culprit_protocol::{DatasetFields, READABLE_SECONDARY_RECOVERY_SOURCE, RecipePurpose, recipes::RecipeSubject};

/// What the redo of a readable secondary waits for, and whether the request that reads there is in its way.
pub struct ReadableSecondaryRecovery;

impl DeclaredRecipe for ReadableSecondaryRecovery {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.readable-secondary-recovery"),
        version: 5,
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

/// The replica that is behind, looked at twice with what its redo waits for. A database without a replica can be a standby.
fn statements() -> Vec<String> {
    vec![
        selected_sql(),
        guarded_sql(&layout_sql()),
        guarded_sql_about(&local_availability_sql(ALL_AVAILABILITY_COLUMNS)),
        redo::SQL.to_owned(),
        standby::SQL.to_owned(),
    ]
}

impl OwnRead for ReadableSecondaryRecovery {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::ReadableSecondaryRecovery);
    const SOURCES: &'static [&'static str] = &[READABLE_SECONDARY_RECOVERY_SOURCE];
    const READER: Reader = Reader::ReadableSecondaryRecovery;
    /// The redo is asked about for one request that may be in its way.
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Nobody;
}
