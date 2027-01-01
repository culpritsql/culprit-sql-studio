//! What the read of the tasks' temporary space declares.
use super::sql;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    activity::reads::held::participants::listed_checks_sql,
    capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses},
    dataset::{DatabaseAnalysis, LocalResourceRead, MssqlDataset, PlainSubject, SAMPLES, Unscoped, UnscopedRead},
    local_source::Detail,
    read_sources::activity::TASK_SPACE,
    reads::{
        Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, NestedTexts, OnStandby, OwnRead, ReadId, ReadRow,
        Recipe, Repeats, Shared, Texts, WithoutRights,
    },
    request_work::task_space::TaskSpaceObservation,
    rights,
    safety::{Admission, DeclaredSql, activity::projections},
    scan::areas::task_space::bounded_budget,
    statement_texts::{self, MODULE_NAMES},
};
use culprit_model::{MeasurementScope, Result, derived_diagnosis::EvidenceUse};
use culprit_protocol::{
    DatasetFields, RecipePurpose,
    activity::{ActivityLock, RequestPoint, RequestSession},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};

/// Its first run reads its views from disk. It writes a little to the log, and nothing once its plans are in the cache.
const USES: Uses = Uses {
    workers: AtMost(1),
    data_reads: AtMost(142),
    log_writes: AtMost(3_096),
    memory_grants: AtMost(0),
    at_high_cpu: None,
    at_busy_disk: None,
};

/// How much temporary space each task has taken and given back.
pub struct TaskSpace;

impl DeclaredRecipe for TaskSpace {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.task-space"),
        version: 9,
        purpose: RecipePurpose::Both,
        subjects: &[RecipeSubject::Database],
        editions: &[],
        rights: rights::SERVER_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[MODULE_NAMES],
        limit: CaptureLimit::Source(bounded_budget),
        cost: Cost::Measured(USES),
        repeats: Repeats::EverySeconds(300),
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::TaskSpace),
            statements: |_, _| Ok(statements()),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        super::fixture::recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({
            "internal_deallocated_pages": "9007199254740993",
            "user_allocated_pages": "9223372036854775807",
        })
    }
}

fn statements() -> Vec<String> {
    let mut statements = [sql::observation, sql::with_much_space].map(projections).concat();
    statements.extend([statement_texts::query_by_handle(), listed_checks_sql()]);
    statements
}

impl OwnRead for TaskSpace {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Native(MssqlDataset::TaskSpace));
    const SOURCES: &'static [&'static str] = &[TASK_SPACE.id];
    const READER: Reader = Reader::TaskSpace;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for TaskSpace {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: SAMPLES,
        plain_subject: PlainSubject::Any,
        complete_without_scope: true,
        unscoped: Unscoped::Always(UnscopedRead::RequestMeasurement),
        answered_by: Some(LocalResourceRead::Measurement),
        read_by: ScanUse::<DatabaseAnalysis>::EvidenceOnly(EvidenceUse::Incidents),
    };
}

impl<Session: RequestSession, Lock: ActivityLock> ReadRow for TaskSpaceObservation<RequestPoint<Session, Lock>> {
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &["request/**"],
        asked: &[],
        record: |task, fields| {
            if let Some(request) = &task.request {
                fields.add_request("request", request);
            }
        },
        mask: |task, grammar| task.redact_for_grammar(grammar),
    });
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Server;
    fn key(&self) -> Result<String> {
        self.key()
    }
    fn is_valid(&self) -> bool {
        self.source == TASK_SPACE.id && self.is_valid()
    }
}
