//! An elastic pool shows the start of its server only to a server role. The collector's approval holds there for one
//! replica in one role on one connection, and each refusal names the role instead of a server that changed.
use super::MssqlBinding;
use crate::mssql::telemetry::*;
use crate::{SourceProfileAdmission, TelemetryProvider, TelemetryRequest};
use culprit_model::error::{DatabaseFailure, FailureClass, SourceRefusal};
use culprit_model::error_detail::CollectionStop;
use culprit_model::identity::{SharedResourceIdentity, SharedResourceKind};
use culprit_model::plan::digest;
use culprit_model::{DatabaseIdentity, Error, ErrorCode, NativeIdentity, SourceState, UnplacedAnswer};
use culprit_mssql::activity::reads::held::database_context::fixture::epoch_fields;
use culprit_mssql::row::NativeRow;
use culprit_mssql::session::{ReadResult, scripted::refusal};
use culprit_mssql_provider::native_test_support::scripted::{
    self, activity_metadata, azure_metadata, database_context, replace,
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CollectionTarget, NativeReadContext, SourcePartition, SourceShutdown,
    TelemetryStream,
};

const ROLE: &str = "##MS_ServerStateReader##";
const CONNECTION: Option<u64> = Some(7);

fn poll() -> (CollectionRequest, RecipeDescriptor) {
    let mut request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget::default(),
    };
    let mut recipes = crate::mssql::declaration().recipes.into_iter();
    let recipe = recipes.find(|recipe| recipe.accepts(&request)).unwrap();
    request.budget = request.budget.intersection(&recipe.budget);
    (request, recipe)
}

/// As the collector approves a read that it repeats by itself, or that it makes for a case.
fn approved(scope: Option<RecipeCostScope>) -> (CollectionRequest, SourceProfileAdmission) {
    let (request, recipe) = poll();
    let RecipeAdmission::BuiltinSafety(policy) = recipe.admission else { panic!("the collector's own approval") };
    let route = digest(b"pool-route");
    (request.clone(), SourceProfileAdmission::for_builtin(route, *policy, scope, request.budget, || true).unwrap())
}

fn hides(right: &str) -> UnplacedAnswer {
    UnplacedAnswer::new("sqlserver_start_time", Some("Hyperscale")).needs(right)
}

fn on(member: Option<&str>, start: Option<&str>, writable: Option<bool>) -> NativeReadContext {
    let mut database = DatabaseIdentity::server(engine_ids::MSSQL, "shop", "fixture.invalid", 1433, None);
    database.incarnation = Some("logical-database".into());
    let member = member.map(|replica| SharedResourceIdentity {
        engine: engine_ids::MSSQL,
        kind: SharedResourceKind::Node,
        namespace: NativeIdentity::new("logical-database"),
        native: NativeIdentity::new(replica),
    });
    let context = NativeReadContext {
        target: CollectionTarget::Database(database),
        partition: SourcePartition::InstanceLocal { member, epoch: start.map(str::to_owned) },
        database_writable: writable,
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
    };
    assert!(context.is_valid());
    context
}

fn pool(replica: &str, start: Option<&str>, writable: bool) -> NativeReadContext {
    on(Some(replica), start, Some(writable))
}

fn named_right(error: &Error) -> Option<Vec<String>> {
    match error.diagnostic()?.refusal.as_ref()? {
        SourceRefusal::MissingRight { rights, .. } => Some(rights.clone()),
        _ => None,
    }
}

fn says_that_it_changed(error: &Error) -> bool {
    CollectionStop::from_error(error) == CollectionStop::SourceChanged && named_right(error).is_none()
}

#[test]
fn a_hidden_start_is_spared_while_replica_role_and_connection_stay_the_same() {
    let (request, admission) = approved(None);
    let before = pool("one", None, true);
    for (after, connection, holds) in [
        (pool("one", None, true), CONNECTION, true),
        (pool("two", None, true), CONNECTION, false),
        (pool("one", None, false), CONNECTION, false),
        (pool("one", None, true), Some(8), false),
        (pool("one", None, true), None, false),
        // Somebody granted the right during the read. The next one can tell which run answers.
        (pool("one", Some("first"), true), CONNECTION, false),
    ] {
        let guard = admission.open_guard(&request).unwrap();
        guard.bind_server(&before, Some(&hides(ROLE)), CONNECTION).unwrap();
        guard.check_connection(CONNECTION).unwrap();
        let hidden = after.partition.hidden_part().map(|_| hides(ROLE));
        let verified = guard.verify_server(&after, hidden.as_ref(), connection);
        assert_eq!(verified.is_ok(), holds, "{after:?} {connection:?}");
        assert_eq!(guard.ensure_active().is_ok(), holds, "a refusal ends the approval");
        assert!(verified.err().iter().all(says_that_it_changed));
    }
}

#[test]
fn a_read_that_began_with_the_start_still_needs_exactly_this_start() {
    let (request, admission) = approved(None);
    let bound = || {
        let guard = admission.open_guard(&request).unwrap();
        guard.bind_native(&pool("one", Some("first"), true), CONNECTION).unwrap();
        guard
    };
    bound().verify_final(&pool("one", Some("first"), true), CONNECTION).unwrap();
    assert!(says_that_it_changed(&bound().verify_final(&pool("one", Some("second"), true), CONNECTION).unwrap_err()));

    let taken_away = bound().verify_server(&pool("one", None, true), Some(&hides(ROLE)), CONNECTION).unwrap_err();
    assert_eq!(named_right(&taken_away), Some(vec![ROLE.to_owned()]));
    assert_eq!(taken_away.code, ErrorCode::PermissionDenied);
    assert!(says_that_it_changed(&bound().verify_final(&pool("one", None, true), CONNECTION).unwrap_err()));
}

#[test]
fn a_reason_never_replaces_the_start_that_an_approval_was_given_for() {
    let (source, _) = culprit_core::telemetry::fixture::recorded::replica_activity_original();
    let whole = source.activity_read_context().unwrap();
    assert!(whole.partition.is_qualified());
    let mut hidden = whole.clone();
    let SourcePartition::InstanceLocal { epoch, .. } = &mut hidden.partition else { panic!("a replica") };
    *epoch = None;
    let (request, _) = poll();
    let measured = crate::baseline_profile::baseline_profile_expectation(&request, &whole, || true);
    measured.open_guard(&request).unwrap().bind_native(&whole, CONNECTION).unwrap();
    let refused =
        measured.open_guard(&request).unwrap().bind_server(&hidden, Some(&hides(ROLE)), CONNECTION).unwrap_err();
    assert_eq!(named_right(&refused), Some(vec![ROLE.to_owned()]));
}

#[test]
fn one_part_is_spared_and_only_if_a_right_would_show_it() {
    let (request, admission) = approved(None);
    let bind = |context: &NativeReadContext, hidden: Option<&UnplacedAnswer>| {
        admission.open_guard(&request).unwrap().bind_server(context, hidden, CONNECTION)
    };
    bind(&pool("one", Some("first"), true), None).unwrap();
    let no_right_shows_it = UnplacedAnswer::new("sqlserver_start_time", Some("Hyperscale"));
    for one_hidden in [pool("one", None, true), on(None, Some("first"), Some(true))] {
        bind(&one_hidden, Some(&hides(ROLE))).unwrap();
        assert!(says_that_it_changed(&bind(&one_hidden, None).unwrap_err()), "nobody said why");
        let refused = bind(&one_hidden, Some(&no_right_shows_it)).unwrap_err();
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceUnavailable);
    }

    let mut shared = pool("one", None, true);
    let member = shared.partition.member().unwrap().clone();
    shared.target = CollectionTarget::Shared(SharedResourceIdentity { kind: SharedResourceKind::Instance, ..member });
    shared.database_writable = None;
    for refused in [on(None, None, Some(true)), on(Some("one"), None, None), shared] {
        let error = bind(&refused, Some(&hides(ROLE))).unwrap_err();
        assert_eq!(named_right(&error), Some(vec![ROLE.to_owned()]), "{refused:?}");
    }
}

#[test]
fn a_part_that_no_right_shows_is_a_reason_of_its_own() {
    let (request, admission) = approved(None);
    let unnamed = on(None, Some("first"), Some(true));
    let answer = UnplacedAnswer::new("ReplicaID", Some("Hyperscale"));
    let error = admission.open_guard(&request).unwrap().bind_server(&unnamed, Some(&answer), CONNECTION).unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceUnavailable);
    assert_eq!(error.diagnostic().unwrap().refusal, Some(SourceRefusal::HiddenServer { answer }));
}

/// One poll of the collector, with what the server says about itself before and after the sessions.
async fn polled(before: NativeRow, after: NativeRow) -> (culprit_model::Result<CollectionDescription>, usize) {
    let sessions = vec![activity_metadata(42), activity_metadata(43)];
    answered(vec![Ok(vec![azure_metadata()]), Ok(vec![before]), Ok(sessions), Ok(vec![after])]).await
}

async fn answered(replies: Vec<ReadResult<Vec<NativeRow>>>) -> (culprit_model::Result<CollectionDescription>, usize) {
    let (request, admission) = approved(None);
    let (driver, _) = scripted::provider("fixture.invalid", 1433, CONNECTION, replies).unwrap();
    let mut source = MssqlBinding::bind(driver)
        .telemetry_source(TelemetryRequest::Profiled { request: &request, profile: &admission })
        .unwrap();
    let mut rows = 0;
    let described = source.describe().await;
    if described.is_ok() {
        let page = source.read_page(TelemetryStream::ActivityObservations, None).await.unwrap();
        let CollectionRead::Page { records, .. } = page else { panic!("a page of sessions") };
        rows = records.len();
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    }
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    (described, rows)
}

#[tokio::test]
async fn the_collectors_poll_answers_in_a_pool_and_names_the_role_that_shows_the_start() {
    let open = database_context(5);
    let closed = replace(&open, &epoch_fields(false));
    let (described, with_start) = polled(open.clone(), open.clone()).await;
    described.unwrap();

    let (described, rows) = polled(closed.clone(), closed.clone()).await;
    let description = described.unwrap();
    let poll = description.observation.activity().unwrap();
    assert_eq!((rows, poll.database_writable), (with_start, Some(true)));
    assert_eq!(description.activity_read_context().unwrap().partition.native_epoch(), None);
    assert_eq!((poll.coverage.state, &poll.coverage.unplaced), (SourceState::Collected, &None));
    assert_eq!(poll.coverage.hidden_start.as_ref().unwrap().answer.right.as_deref(), Some(ROLE));
    assert!(poll.coverage.missing_rows_message().unwrap().render().contains(ROLE));

    let (taken_away, _) = polled(open, closed).await;
    let error = taken_away.unwrap_err();
    assert_eq!(named_right(&error), Some(vec![ROLE.to_owned()]));
    let class = &error.diagnostic().unwrap().class;
    assert!(matches!(class, Some(FailureClass::Database { kind: DatabaseFailure::Permission, .. })), "{class:?}");
}

/// Every read asks this view first. Microsoft's page and a real pool disagree on whether a pool shows it.
#[tokio::test]
async fn a_poll_that_may_not_ask_which_database_answers_names_the_view_the_right_and_what_stays_unread() {
    let refused = refusal(ErrorCode::PermissionDenied, 300);
    let (described, _) = answered(vec![Ok(vec![azure_metadata()]), Err(refused)]).await;
    let error = described.unwrap_err();
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    assert_ne!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    let said = error.diagnostic().unwrap().refusal.as_ref().unwrap().message().render();
    for part in ["sys.dm_user_db_resource_governance", "VIEW DATABASE STATE", ROLE, "nothing can be collected here"] {
        assert!(said.contains(part), "{part}: {said}");
    }
}
