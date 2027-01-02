//! What the question about the work of one request declares.
use super::{SOURCE, point_sql};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    activity::reads::held::{participants::payloads, telemetry::statements::request_budget},
    capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses},
    dataset::PlainSubject,
    local_source::Detail,
    reads::{
        Cost, DeclaredRecipe, Hidden, Lacking, NestedTexts, OnStandby, OwnRead, PartWithRights, ReadId, ReadRow,
        Recipe, Repeats, Shared, Texts, WithoutRights,
    },
    request_work::{
        original::{MssqlCurrentRequestWorkObservation, record_work},
        participant::measured_in,
    },
    rights,
    safety::{Admission, DeclaredSql},
    statement_texts::query_without_names,
};
use culprit_model::{MeasurementScope, Result, SharedResourceKind};
use culprit_protocol::{RecipePurpose, recipes::RecipeSubject};

/// Whether a run with the same plan has ended. The text and the plan of the request itself need no other right than the
/// request.
pub const FINISHED_RUNS: PartWithRights = PartWithRights {
    rights: rights::FINISHED_RUNS,
    hides: &[Hidden::View("sys.dm_exec_query_stats")],
    lacks: &[Lacking::Field("current_plan")],
};

/// What one running request has done so far, and the plan that it runs with.
pub struct CurrentRequestWork;

impl DeclaredRecipe for CurrentRequestWork {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.current-request-work"),
        version: 5,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: &[],
        rights: rights::STATE,
        without_rights: WithoutRights::Refused,
        parts: &[FINISHED_RUNS],
        limit: CaptureLimit::Source(request_budget),
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(88),
            log_writes: AtMost(0),
            memory_grants: AtMost(1_440),
            at_high_cpu: Some("it says what keeps the processor busy, from counters in memory"),
            at_busy_disk: None,
        }),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Authority),
            statements: |_, _| Ok(statements()),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        crate::activity::reads::held::current_request_work_fixture::recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({
            "actor": { "session": { "id": "42" } },
            "work": { "cpu_ms": 3200, "elapsed_ms": 60000, "reads": "9007199254740993" },
        })
    }
}

fn statements() -> Vec<String> {
    vec![
        point_sql(),
        payloads::query(payloads::Kind::CurrentRequest),
        query_without_names(),
        payloads::finished_runs().to_owned(),
    ]
}

impl OwnRead for CurrentRequestWork {
    const SELECTS: Selects = Selects::CurrentRequestWork;
    const SOURCES: &'static [&'static str] = &[SOURCE];
    const READER: Reader = Reader::CurrentRequestWork;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl ReadRow for MssqlCurrentRequestWorkObservation {
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &["statement", "work/current_plan/plan"],
        asked: &[],
        record: |point, fields| record_work(fields, &point.statement, Some(&point.work)),
        mask: |point, _| point.redact(),
    });
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |row| measured_in(row.scope);
    fn key(&self) -> Result<String> {
        self.key()
    }
    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}
