//! What the questions about the wait for memory to compile declare. One asks about the request's own database, and the
//! other one about the whole instance.
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    activity::reads::held::{page_targets, telemetry::resources::compiler_budget},
    capture_recipes::{CaptureLimit, Reader, Selects},
    dataset::{DatabaseAnalysis, PlainSubject, SAMPLES, Unscoped},
    focused_recipe::MssqlFocusedRecipeKind,
    local_source::Detail,
    read_sources::query_store::COMPILATION_GATEWAYS,
    reads::{
        Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, NestedTexts, OnStandby, OwnRead, ReadId, ReadRow,
        Recipe, Repeats, Shared, Texts, WithoutRights,
    },
    request_work::compiler::{CompilerWaiterObservation, GATEWAY_SQL},
    rights,
    safety::{Admission, DeclaredSql, activity::page_requests},
    statement_texts::{self, MODULE_NAMES},
};
use culprit_model::{MeasurementScope, Result, SharedResourceKind, derived_diagnosis::EvidenceUse};
use culprit_protocol::{
    RecipePurpose,
    activity::{ActivityLock, RequestPoint, RequestSession},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};

/// Whether a request still waits for memory to compile, and how many compile at the same time.
pub struct CompilerAdmission;

impl DeclaredRecipe for CompilerAdmission {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.focused-compiler-admission"),
        version: 7,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: &[],
        rights: rights::ONE_RUN,
        without_rights: WithoutRights::Refused,
        parts: &[MODULE_NAMES],
        limit: CaptureLimit::Source(compiler_budget),
        cost: Cost::ApprovedUnmeasured(
            "beside requests that compile, the poll before it ran out of time, so its cost isn't known",
        ),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Activity),
            statements: |admission, _| Ok(statements(admission)),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        super::fixture::recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!([
            { "source": "compilation gateways", "target": { "scope": "database" } },
            { "native_name": "max_count", "native_object": "sys.dm_exec_query_optimizer_memory_gateways" },
            { "request": { "key": { "session": { "id": "42" } }, "request_counters": { "logical_reads": "20" } } },
        ])
    }
}

/// The same for a request of any database of the instance.
pub struct SharedCompilerAdmission;

impl DeclaredRecipe for SharedCompilerAdmission {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.focused-shared-compiler-admission"),
        version: 7,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: &[],
        rights: rights::INSTANCE_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[MODULE_NAMES],
        limit: CaptureLimit::Source(compiler_budget),
        cost: Cost::ApprovedUnmeasured(
            "beside requests that compile, the poll before it ran out of time, so its cost isn't known",
        ),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::Endpoint(Detail::Activity),
            statements: |admission, _| Ok(statements(admission)),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        super::fixture::recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!([
            { "source": "compilation gateways", "target": { "scope": "shared" } },
            { "native_name": "max_count", "native_object": "sys.dm_exec_query_optimizer_memory_gateways" },
            { "request": { "key": { "session": { "id": "42" } }, "request_counters": { "logical_reads": "20" } } },
        ])
    }
}

fn statements(admission: Admission) -> Vec<String> {
    let mut statements = page_requests(admission, page_targets::focused_observation);
    statements.extend([GATEWAY_SQL.to_owned(), statement_texts::query()]);
    statements
}

impl OwnRead for CompilerAdmission {
    const SELECTS: Selects = Selects::Focused(MssqlFocusedRecipeKind::CompilationAdmission);
    const SOURCES: &'static [&'static str] = &[COMPILATION_GATEWAYS.id];
    const READER: Reader = Reader::CompilerAdmission;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl OwnRead for SharedCompilerAdmission {
    const SELECTS: Selects = CompilerAdmission::SELECTS;
    const SOURCES: &'static [&'static str] = CompilerAdmission::SOURCES;
    const READER: Reader = CompilerAdmission::READER;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for CompilerAdmission {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: SAMPLES,
        plain_subject: PlainSubject::Any,
        complete_without_scope: true,
        unscoped: Unscoped::NeedsInput,
        answered_by: None,
        read_by: ScanUse::<DatabaseAnalysis>::EvidenceOnly(EvidenceUse::Incidents),
    };
}

impl<Session: RequestSession, Lock: ActivityLock> ReadRow for CompilerWaiterObservation<RequestPoint<Session, Lock>> {
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &["request/**"],
        asked: &[],
        record: |waiter, fields| fields.add_request("request", &waiter.request),
        mask: |waiter, grammar| waiter.request.redact_for_grammar(grammar),
    });
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Server;
    fn key(&self) -> Result<String> {
        self.key()
    }
    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}
