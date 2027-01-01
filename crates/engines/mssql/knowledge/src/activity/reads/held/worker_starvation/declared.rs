//! What the question about a server's workers declares.
use super::sql;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    activity::reads::held::telemetry::resources::worker_budget,
    capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses},
    dataset::{DatabaseAnalysis, PlainSubject, SAMPLES, Unscoped},
    local_source::Detail,
    platform::CATALOG_EDITIONS,
    read_sources::activity::WORKER_QUEUE,
    reads::{
        Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, NestedTexts, OnStandby, OwnRead, ReadId, ReadRow,
        Recipe, Repeats, Shared, Texts, WithoutRights,
    },
    request_work::workers::{MssqlWorkerRequest, MssqlWorkerStarvationPoint},
    rights,
    safety::{
        Admission, DeclaredSql,
        activity::{load_and_final_proof, projections},
    },
    source_read::MssqlQuestion,
    statement_texts::{self, MODULE_NAMES},
};
use culprit_model::{MeasurementScope, Result, SharedResourceKind, derived_diagnosis::EvidenceUse, redact::public};
use culprit_protocol::{
    RecipePurpose,
    activity::{ActivityLock, RequestPoint, RequestSession},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};

/// Who has the workers of a server, and who waits for one.
pub struct WorkerStarvation;

impl DeclaredRecipe for WorkerStarvation {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.worker-starvation"),
        version: 3,
        purpose: RecipePurpose::Investigation,
        subjects: &[
            RecipeSubject::Database,
            RecipeSubject::Shared(SharedResourceKind::Instance),
            RecipeSubject::Shared(SharedResourceKind::Node),
            RecipeSubject::Shared(SharedResourceKind::Pool),
        ],
        editions: CATALOG_EDITIONS,
        rights: rights::SERVER_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[MODULE_NAMES],
        limit: CaptureLimit::Source(worker_budget),
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(704),
            // Compilation can refresh system statistics and write to the log on a cold server.
            log_writes: AtMost(1_870),
            memory_grants: AtMost(1_584),
            at_high_cpu: None,
            at_busy_disk: None,
        }),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Activity),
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
            "scheduler_work_queue_count": "1",
            "session_id": 42,
            "worker": { "address": "0000000000000002", "created_ms_ticks": "10" },
        })
    }
}

fn statements() -> Vec<String> {
    let mut statements = projections(sql::answer);
    statements.extend(load_and_final_proof(Detail::Activity));
    statements.extend([statement_texts::client_query(), statement_texts::query()]);
    statements
}

impl OwnRead for WorkerStarvation {
    const SELECTS: Selects = Selects::Question(MssqlQuestion::WorkerStarvation);
    const SOURCES: &'static [&'static str] = &[WORKER_QUEUE.id];
    const READER: Reader = Reader::WorkerStarvation;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for WorkerStarvation {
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

impl<Session: RequestSession, Lock: ActivityLock> ReadRow for MssqlWorkerStarvationPoint<RequestPoint<Session, Lock>> {
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &["requests/*/observation/**"],
        asked: &[],
        record: |point, fields| {
            for (index, request) in point.requests.iter().enumerate() {
                fields.add_request(format_args!("requests/{index}/observation"), &request.observation);
            }
        },
        mask: |point, grammar| {
            for MssqlWorkerRequest { observation, before_check, after_check } in &mut point.requests {
                public((before_check, after_check));
                observation.redact_for_grammar(grammar);
            }
        },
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
