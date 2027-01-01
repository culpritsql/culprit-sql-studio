//! What the question about the running statement's operators declares.
use super::profile_limit;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    activity::reads::held::{
        current_request_work::{FINISHED_RUNS, point_sql},
        participants::payloads,
        telemetry::statements::execution_budget,
        worker_starvation::sql as workers,
    },
    capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses},
    dataset::{DatabaseAnalysis, PlainSubject, SAMPLES, Unscoped},
    local_source::Detail,
    plan_cache::reads::relational_inputs::sql::VERIFY,
    plan_capture::layout,
    platform::CATALOG_EDITIONS,
    reads::{
        Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, Hidden, Lacking, NestedTexts, OnStandby, OwnRead,
        PartWithRights, ReadId, ReadRow, Recipe, Repeats, Shared, Texts, WithoutRights,
    },
    request_work::{
        execution_profile::{
            CURRENT_EXECUTION_PROFILE_SOURCE, MssqlCurrentExecutionProfilePoint, MssqlExecutionOperators,
            MssqlExecutionProfiles,
        },
        original::record_work,
        participant::measured_in,
        progress::reads::sql::{ProfileProjection, profiles_for},
    },
    rights,
    safety::{Admission, DeclaredSql, activity::projections},
    source_read::MssqlQuestion,
};
use culprit_model::{MeasurementScope, Result, SharedResourceKind, derived_diagnosis::EvidenceUse};
use culprit_protocol::{
    CollectionBudget,
    DefinitionContentKind::Expression,
    DefinitionFields, RecipePurpose, StatementPayload,
    activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};

/// Who works for the request and what each operator has done. The answer still has the request, its text and its plan. The
/// question about the workers looks for the right itself, and without it has a row about no worker.
const TASKS_AND_OPERATORS: PartWithRights = PartWithRights {
    rights: rights::TASKS,
    hides: &[Hidden::Column("worker_row_kind"), Hidden::View("sys.dm_exec_query_profiles")],
    lacks: &[Lacking::Field("workers"), Lacking::Field("profiles")],
};

/// What is known about the tables and the parameters of the statement comes with the finished runs of its plan.
const RUNS_AND_INPUTS: PartWithRights =
    PartWithRights { lacks: &[Lacking::Field("current_plan"), Lacking::Field("relational_inputs")], ..FINISHED_RUNS };

/// What the operators of a running statement have done so far.
pub struct CurrentExecutionProfile;

impl DeclaredRecipe for CurrentExecutionProfile {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.current-execution-profile"),
        version: 6,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: CATALOG_EDITIONS,
        rights: rights::STATE,
        without_rights: WithoutRights::Refused,
        parts: &[TASKS_AND_OPERATORS, RUNS_AND_INPUTS],
        limit: CaptureLimit::Source(execution_budget),
        // The highest number of the measured releases, on a small server.
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(1_103),
            log_writes: AtMost(2_940),
            memory_grants: AtMost(1_056),
            ..Uses::UNMEASURED
        }),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Activity),
            statements: |_, budget| Ok(statements(budget)),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        crate::activity::reads::held::current_execution_profile_fixture::recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "native_operator": "Table Scan", "object": "dbo.items" })
    }
}

fn statements(budget: &CollectionBudget) -> Vec<String> {
    let mut statements = projections(workers::of_request);
    statements.extend([
        point_sql(),
        layout::Detail::ThreadProfiles.query(),
        payloads::query(payloads::Kind::CurrentExecutionInputs),
        profiles_for(ProfileProjection::Threads { limit: profile_limit(budget) }),
        payloads::finished_runs().to_owned(),
        VERIFY.to_owned(),
    ]);
    statements
}

impl OwnRead for CurrentExecutionProfile {
    const SELECTS: Selects = Selects::Question(MssqlQuestion::CurrentExecutionProfile);
    const SOURCES: &'static [&'static str] = &[CURRENT_EXECUTION_PROFILE_SOURCE];
    const READER: Reader = Reader::CurrentExecutionProfile;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for CurrentExecutionProfile {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: SAMPLES,
        plain_subject: PlainSubject::Nobody,
        complete_without_scope: true,
        unscoped: Unscoped::NeedsInput,
        answered_by: None,
        read_by: ScanUse::<DatabaseAnalysis>::EvidenceOnly(EvidenceUse::Incidents),
    };
}

impl<Session: RequestSession, Lock: ActivityLock> ReadRow
    for MssqlCurrentExecutionProfilePoint<ActivityRequestFocus<RequestPoint<Session, Lock>>>
{
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &[
            "statement",
            "work/current_plan/plan",
            "profiles/operators/nodes/*/predicate",
            "profiles/operators/nodes/*/seek_predicate",
        ],
        asked: &["focus/original/**"],
        record: record_texts,
        mask: |point, _| point.redact(),
    });
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |row| measured_in(row.focus.original.scope);
    fn key(&self) -> Result<String> {
        self.key()
    }
    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}

fn record_texts<'a, Focus: StatementPayload>(
    point: &'a MssqlCurrentExecutionProfilePoint<Focus>,
    fields: &mut DefinitionFields<'a, '_>,
) {
    fields.add_request("focus/original", &*point.focus);
    record_work(fields, &point.statement, point.work.as_deref());
    let MssqlExecutionProfiles::Observed { operators: MssqlExecutionOperators::Observed { nodes, .. }, .. } =
        &point.profiles
    else {
        return;
    };
    for (index, node) in nodes.iter().enumerate() {
        let at = |side| format!("profiles/operators/nodes/{index}/{side}");
        fields.add(Expression, at("predicate"), &node.predicate);
        fields.add(Expression, at("seek_predicate"), &node.seek_predicate);
    }
}
