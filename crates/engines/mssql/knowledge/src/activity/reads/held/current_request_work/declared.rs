//! What the question about the work of one request declares.
use super::{SOURCE, point_sql};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    activity::reads::held::{participants::payloads, telemetry::statements::request_budget},
    capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses},
    local_source::Detail,
    reads::{
        Cost, DeclaredRecipe, NestedTexts, OwnRead, ReadId, ReadRow, Recipe, Repeats, Shared, Texts, WithoutRights,
    },
    request_work::original::{MssqlCurrentRequestWorkObservation, record_work},
    rights,
    safety::{Admission, DeclaredSql},
};
use culprit_model::{MeasurementScope, Result};
use culprit_protocol::{RecipePurpose, recipes::RecipeSubject};

/// What one running request has done so far, and the plan that it runs with.
pub struct CurrentRequestWork;

impl DeclaredRecipe for CurrentRequestWork {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.current-request-work"),
        version: 3,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: &[],
        rights: rights::STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(request_budget),
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(36),
            log_writes: AtMost(0),
            memory_grants: AtMost(1_440),
            at_high_cpu: Some("it says what keeps the processor busy, from counters in memory"),
        }),
        repeats: Repeats::WhenAsked,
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
    vec![point_sql(), payloads::query(payloads::Kind::CurrentRequest)]
}

impl OwnRead for CurrentRequestWork {
    const SELECTS: Selects = Selects::CurrentRequestWork;
    const SOURCES: &'static [&'static str] = &[SOURCE];
    const READER: Reader = Reader::CurrentRequestWork;
}

impl ReadRow for MssqlCurrentRequestWorkObservation {
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &["statement", "work/current_plan/plan"],
        asked: &[],
        record: |point, fields| record_work(fields, &point.statement, Some(&point.work)),
        mask: |point, _| point.redact(),
    });
    const SHARED: Shared = Shared::Never;
    const SCOPE: MeasurementScope = MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        self.key()
    }
    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}
