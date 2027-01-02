//! One bounded native read feeds interactive progress and retained current-request evidence.
use crate::{
    activity::consumers_query,
    capture_dataset::MysqlCaptureDataset,
    instance::connection_context_sql,
    own_scans::ServerAnalysis,
    read_request::A_DATABASE,
    reads::{
        Approval, DeclaredRecipe, Flavor, OnStandby, OwnRead, ReadId, Recipe, Repeats, SharedRead,
        capture::{profile::Approved, recipes::rights::RUNNING_STATEMENT},
        native::{self as source_native, local_context::Context},
        session::{QueryRead, SessionHost},
    },
    request_work::{
        MysqlCurrentRequestRead, MysqlCurrentRequestWork, MysqlCurrentRequestWorkObservation, MysqlProgress,
        MysqlStageObservation, MysqlStageUnavailable, stage_query, statement_query, valid_current_request_read,
    },
};
use culprit_model::{
    Result, StateSourceCoverage,
    coverage::{SourcePart, WhyPartial},
    derived_diagnosis::EvidenceUse,
    identity::{ActivityScopeBasis, FocusedRequestBinding, FocusedRequestMembership},
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, DatasetFields, NativeReadContext, RecipePurpose, SourcePartition,
    TelemetryCollection,
    recipes::RecipeSubject,
    request_work::{FocusedRequestOutcome, FocusedRequestRead, MAX_CURRENT_REQUEST_WORK_SQL_BYTES, RequestOrigin},
    saved_scan::ScanUse,
};

mod live;
mod native;
mod session;
#[cfg(any(test, feature = "native-test-support"))]
pub mod test_support;

pub struct CurrentRequest;

impl DeclaredRecipe for CurrentRequest {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.current-request-work"),
        version: 3,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::Measured(Approved::EVERY),
        on_standby: OnStandby::Answers,
        rights: RUNNING_STATEMENT,
        limit: bounded_budget,
        statements: |server| {
            let mut statements = vec![connection_context_sql()];
            // A MariaDB release without a server UID has no statement that names the instance.
            statements.extend(server.configuration());
            statements.extend([
                server.started(),
                consumers_query(true).into(),
                statement_query(server.flavor),
                stage_query(server.flavor, server.version),
            ]);
            Ok(statements)
        },
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        use crate::reads::{native::activity::test_support::consumers, session::Rec, testing::server::REQUEST_THREAD};
        // Somebody has switched on the list of the stages.
        let stages = [("name", "events_stages_current".into()), ("enabled", "YES".into())];
        let switches = || consumers(true).into_iter().chain([Rec::from_values(stages.clone().into())]);
        let stage = || test_support::stage(&[("thread_id", REQUEST_THREAD.into())]);
        ["8.4.6", "11.8.9-MariaDB"]
            .map(|version| {
                crate::reads::Recording::in_trouble(version, "LongRequest")
                    .gives(crate::activity::consumers_query(true), switches())
                    .gives("FROM performance_schema.events_stages_current", [stage()])
            })
            .into()
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "stage": { "event": { "work_completed": "9007199254740993" } } })
    }
}

impl OwnRead for CurrentRequest {
    const SUBJECTS: &'static [RecipeSubject] = A_DATABASE;
    const SOURCES: &'static [&'static str] = &[SOURCE];
}

impl SharedRead for CurrentRequest {
    const COLLECTS: TelemetryCollection<DatasetFields<MysqlCaptureDataset>> =
        TelemetryCollection::Snapshot(DatasetFields::CurrentRequestWork);
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
}

pub const MAX_SOURCE_QUERIES: u32 = 24;
const MAX_STATEMENT_MS: u32 = 1_000;
const MAX_TOTAL_MS: u32 = 5_000;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded(requested, MAX_SOURCE_QUERIES)
}
pub fn bounded(requested: &CollectionBudget, queries: u32) -> CollectionBudget {
    let mut budget = requested.intersection(&CollectionBudget::ordinary_read());
    budget.max_queries = budget.max_queries.min(queries);
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(1);
    budget.page_rows = budget.page_rows.min(1);
    budget.max_sql_bytes = budget.max_sql_bytes.min(MAX_CURRENT_REQUEST_WORK_SQL_BYTES as u32);
    budget.statement_timeout_ms = budget.statement_timeout_ms.min(MAX_STATEMENT_MS);
    budget.total_timeout_ms = budget.total_timeout_ms.min(MAX_TOTAL_MS);
    budget
}

const SOURCE: &str = crate::reads::sources::CURRENT_REQUEST_WORK.name;
#[derive(Clone, Copy)]
enum PlanRead {
    None,
    Live { with_plan: bool },
}
impl PlanRead {
    async fn context<R: QueryRead>(self, reader: &mut R, host: &impl SessionHost) -> Result<Context> {
        match self {
            Self::None => Context::capture(reader, host.target()).await,
            Self::Live { .. } => Context::capture_live(reader, host.target()).await,
        }
    }
    fn is_live(self) -> bool {
        matches!(self, Self::Live { .. })
    }
}
pub struct Captured {
    pub snapshot: MysqlCurrentRequestRead,
    point: Option<Box<native::StatementPoint>>,
    plan: live::PlanEvidence,
    flavor: Flavor,
    running: Option<bool>,
    session: Option<session::Capture>,
}

async fn capture_from<R: QueryRead>(
    reader: &mut R,
    host: &impl SessionHost,
    session: u64,
    origin: Option<RequestOrigin<'_>>,
    budget: &CollectionBudget,
    plan_read: PlanRead,
) -> Result<Captured> {
    if session == 0 {
        return Err(source_native::invalid());
    }
    if origin.is_some_and(|origin| origin.actor.session.id != session.to_string()) {
        return Err(source_native::invalid());
    }
    let before = plan_read.context(reader, host).await?;
    let initial = before.current_context().ok_or_else(|| CollectionStop::SourceChanged.error())?;
    let initial_binding = bind_original(origin, &initial)?;
    let statement = if before.instrumented {
        match native::statement(
            reader,
            session,
            before.connection.names(),
            before.instrumented,
            budget.max_sql_bytes as usize,
            host.owner().grammar(),
        )
        .await
        {
            Ok(statement) => statement,
            Err(error) if plan_read.is_live() && source_native::local_context::unavailable(&error) => {
                native::StatementRead::Unavailable
            }
            Err(error) => return Err(error),
        }
    } else {
        native::StatementRead::Unavailable
    };
    let mut running = match &statement {
        native::StatementRead::Observed(_) => Some(true),
        native::StatementRead::Idle => Some(false),
        _ => None,
    };
    let independent_session = if plan_read.is_live()
        && matches!(statement, native::StatementRead::Unavailable | native::StatementRead::NotObserved)
    {
        Some(session::read(reader, session, &before, budget.max_sql_bytes as usize).await?)
    } else {
        None
    };
    let (mut point, mut membership) = match statement {
        native::StatementRead::Observed(point) => (Some(point), FocusedRequestMembership::Observed),
        native::StatementRead::NotObserved | native::StatementRead::Idle => {
            (None, FocusedRequestMembership::NotObserved)
        }
        native::StatementRead::Unavailable | native::StatementRead::Foreign => {
            (None, FocusedRequestMembership::Unavailable)
        }
    };
    let mut binding = initial_binding;
    if let Some(current) = &point {
        if origin.is_some_and(|origin| {
            current.observation.actor != *origin.actor
                || Some(&current.observation.statement_identity) != origin.statement_identity
        }) {
            point = None;
            running = None;
            membership = FocusedRequestMembership::NotObserved;
            binding = changed_binding(initial_binding, false);
        } else {
            membership = FocusedRequestMembership::Observed;
        }
    } else if membership == FocusedRequestMembership::NotObserved {
        binding = changed_binding(initial_binding, true);
    }
    let mut plan = live::PlanEvidence::default();
    if let Some(current) = &mut point {
        if origin.is_none() {
            current.has_no_look_before();
        }
        let stage = read_stage(reader, &before, &current.observation.work).await?;
        current.observation.work.stage = stage;
        if let PlanRead::Live { with_plan } = plan_read {
            let server = (before.connection.flavor, before.connection.version.as_str());
            plan = if initial.has_qualified_local_owner() {
                let policy = host.owner().plan_policy();
                live::plan(reader, server, policy, session, current, with_plan, budget.max_plan_bytes as usize).await?
            } else {
                live::of_an_unknown_server(server)
            };
        }
        let rechecked = native::statement(
            reader,
            session,
            before.connection.names(),
            before.instrumented,
            budget.max_sql_bytes as usize,
            host.owner().grammar(),
        )
        .await?;
        match rechecked {
            native::StatementRead::Observed(after) if same_statement(&current.observation, &after.observation) => {
                current.seen_again(*after);
            }
            native::StatementRead::Unavailable => {
                point = None;
                running = None;
                plan = live::PlanEvidence::default();
                membership = FocusedRequestMembership::Unavailable;
                binding = initial_binding;
            }
            rechecked => {
                point = None;
                running = None;
                plan = live::PlanEvidence::default();
                membership = FocusedRequestMembership::NotObserved;
                binding = changed_binding(initial_binding, matches!(rechecked, native::StatementRead::NotObserved));
            }
        }
    }
    let after = plan_read.context(reader, host).await?;
    let context = before.checked_context(&after).ok_or_else(|| CollectionStop::SourceChanged.error())?;
    if let Some(session) = &independent_session {
        session.validate(&context)?;
    }
    if !after.instrumented {
        point = None;
        running = None;
        plan = live::PlanEvidence::default();
        membership = FocusedRequestMembership::Unavailable;
        binding = initial_binding;
    } else if let Some(reason) = unavailable_stage(&after)
        && let Some(point) = &mut point
    {
        point.observation.work.stage = MysqlStageObservation::Unavailable { reason };
    }
    let why = match &point {
        _ if !context.has_qualified_local_owner() => Some(WhyPartial::UnknownServer),
        _ if membership == FocusedRequestMembership::NotObserved => Some(WhyPartial::RequestsGone),
        Some(point) if membership == FocusedRequestMembership::Observed => why_partial(&point.observation),
        _ => Some(WhyPartial::LeftOut),
    };
    let mut coverage = StateSourceCoverage::collected(SOURCE.into(), u32::from(point.is_some()))
        .with_part(why.map(SourcePart::Because));
    coverage.stopped = why.map(|_| CollectionStop::SourceUnavailable);
    let observations = point.iter().map(|point| point.observation.clone()).collect();
    let snapshot =
        FocusedRequestRead { context, coverage, outcome: FocusedRequestOutcome { binding, membership }, observations };
    if !valid_current_request_read(&snapshot, origin) {
        return Err(source_native::invalid());
    }
    Ok(Captured { snapshot, point, plan, flavor: before.connection.flavor, running, session: independent_session })
}

fn why_partial(observation: &MysqlCurrentRequestWorkObservation) -> Option<WhyPartial> {
    match observation.work.stage {
        _ if observation.scope != ActivityScopeBasis::RequestDatabase => Some(WhyPartial::UnknownDatabase),
        MysqlStageObservation::Unavailable { reason: MysqlStageUnavailable::InstrumentationDisabled } => {
            Some(WhyPartial::FilteredLog)
        }
        MysqlStageObservation::Unavailable { .. } | MysqlStageObservation::Unlinked => Some(WhyPartial::LeftOut),
        _ => None,
    }
}

fn same_statement(before: &MysqlCurrentRequestWorkObservation, after: &MysqlCurrentRequestWorkObservation) -> bool {
    before.actor == after.actor
        && before.statement_identity == after.statement_identity
        && before.database == after.database
        && before.scope == after.scope
}
fn bind_original(origin: Option<RequestOrigin<'_>>, context: &NativeReadContext) -> Result<FocusedRequestBinding> {
    let Some(origin) = origin else { return Ok(FocusedRequestBinding::Independent) };
    if origin.scope_changed(context) {
        return Err(CollectionStop::SourceChanged.error());
    }
    if origin.matches_scope(context) {
        return Ok(FocusedRequestBinding::Matched);
    }
    if matches!(origin.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }) {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(FocusedRequestBinding::UnverifiedOriginalScope)
}
fn changed_binding(original: FocusedRequestBinding, missing: bool) -> FocusedRequestBinding {
    if original != FocusedRequestBinding::Matched {
        original
    } else if missing {
        FocusedRequestBinding::ParticipantMissing
    } else {
        FocusedRequestBinding::ParticipantChanged
    }
}

async fn read_stage<R: QueryRead>(
    reader: &mut R,
    context: &Context,
    request: &MysqlCurrentRequestWork,
) -> Result<MysqlStageObservation> {
    if let Some(reason) = unavailable_stage(context) {
        return Ok(MysqlStageObservation::Unavailable { reason });
    }
    match native::stage(reader, request, context.connection.flavor, &context.connection.version).await {
        Ok(stage) => Ok(stage),
        Err(error) if optional(&error) => Ok(MysqlStageObservation::Unavailable {
            reason: if error.code == culprit_model::ErrorCode::PermissionDenied {
                MysqlStageUnavailable::PermissionDenied
            } else {
                MysqlStageUnavailable::Unsupported
            },
        }),
        Err(error) => Err(error),
    }
}
fn unavailable_stage(context: &Context) -> Option<MysqlStageUnavailable> {
    match context.stages_instrumented {
        Some(true) => None,
        Some(false) => Some(MysqlStageUnavailable::InstrumentationDisabled),
        None => Some(MysqlStageUnavailable::NotCollected),
    }
}
fn optional(error: &culprit_model::Error) -> bool {
    error.detail.is_none()
        && matches!(
            error.code,
            culprit_model::ErrorCode::PermissionDenied
                | culprit_model::ErrorCode::Unsupported
                | culprit_model::ErrorCode::NotFound
        )
}

impl Captured {
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn has_plan(&self) -> bool {
        self.plan.plan.is_some()
    }
}

pub async fn current_request(
    reader: &mut impl QueryRead,
    host: &impl SessionHost,
    session: u64,
    origin: Option<RequestOrigin<'_>>,
    budget: &CollectionBudget,
) -> Result<Captured> {
    capture_from(reader, host, session, origin, budget, PlanRead::None).await
}

pub async fn interactive(
    reader: &mut impl QueryRead,
    host: &impl SessionHost,
    session: u64,
    budget: &CollectionBudget,
    with_plan: bool,
) -> Result<MysqlProgress> {
    capture_from(reader, host, session, None, budget, PlanRead::Live { with_plan })
        .await
        .map(|captured| live::project(&session.to_string(), captured, with_plan))
}
