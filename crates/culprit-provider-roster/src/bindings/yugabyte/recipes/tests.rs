use super::*;
use crate::yugabyte::{
    focus_fixture::{foreign_dataset, original_focus},
    node_work_tests::node_work_question,
};
use culprit_model::{
    error::ErrorCode,
    error_detail::CollectionStop,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::connection::ConnectionSpec;
use culprit_protocol::recipes::recipe_catalog_is_valid;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown};

fn driver() -> YugabyteProvider {
    YugabyteProvider::new(&ConnectionSpec {
        engine: Some(engine_ids::YUGABYTE),
        host: "fixture.invalid".into(),
        port: Some(9),
        ..Default::default()
    })
    .unwrap()
}
fn request(registration: &Registration, budget: CollectionBudget) -> CollectionRequest {
    if matches!(registration.route, Route::NodeWork) {
        return CollectionRequest { budget, ..node_work_question() };
    }
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: match registration.route {
            Route::MaintenanceProgress => CollectionSelection::focused_request_snapshot(
                SnapshotDataset::MaintenanceProgress,
                Box::new(original_focus()),
            ),
            _ => match collection(registration.route) {
                TelemetryCollection::Activity => CollectionSelection::plain_activity(),
                TelemetryCollection::Snapshot(dataset) => CollectionSelection::plain_snapshot(dataset),
                _ => panic!("the catalog contains only implemented current sources"),
            },
        },
        budget,
    }
}

/// Core decides in which answers it looks for incidents, and no test here plays an answer of these two. The tests of the
/// running collector cause what they show, or `WITHOUT_A_PROOF` there names it.
const PLAYED_ONLY_IN_THE_COLLECTOR: [&str; 2] = ["yugabyte.operational", "yugabyte.statement-counters"];

#[test]
fn a_new_read_that_shows_incidents_first_is_played_here_or_listed() {
    let mut opening = culprit_yugabyte_host::native::recipes::DECLARED_READS.questions.opening_reads();
    assert!(opening.remove("yugabyte.activity").is_some(), "one test asks for the polls of all engines");
    let unplayed: Vec<_> = opening.into_keys().collect();
    assert_eq!(unplayed, PLAYED_ONLY_IN_THE_COLLECTOR, "ask `is_searched_for_incidents` about its played answer");
}

#[test]
fn every_public_declaration_has_one_actual_offline_constructor_and_only_the_approval_of_its_row() {
    let declarations = declarations();
    assert!(recipe_catalog_is_valid(&declarations));
    assert_eq!(declarations.len(), REGISTRATIONS.len());
    let driver = driver();
    for (registration, descriptor) in REGISTRATIONS.iter().zip(declarations) {
        let request = request(registration, CollectionBudget::default());
        assert_eq!(descriptor, bind_descriptor(registration));
        let approved = matches!(descriptor.admission, RecipeAdmission::BuiltinSafety(_));
        assert_eq!(approved, registration.is_guarded(), "{}", descriptor.id);
        assert!(approved || descriptor.admission == RecipeAdmission::Unqualified, "nobody measured this read");
        assert!(descriptor.accepts(&request));
        assert_eq!(REGISTRATIONS.iter().filter(|route| accepts(route, &request)).count(), 1);
        let source = open(&driver, &request).unwrap();
        assert_eq!(source.query_count(), 0, "{}", descriptor.id);
        assert!(source.read_metrics().is_none_or(|metrics| metrics.active_tasks == 0));
        drop(source);
        assert_eq!(driver.source_shutdown(), SourceShutdown::Quiescent);
    }
}

#[test]
fn unsupported_sources_and_shared_subjects_do_not_inherit_postgresql_routes() {
    let driver = driver();
    for dataset in [
        SnapshotDataset::Cleanup,
        SnapshotDataset::Sequences,
        SnapshotDataset::Replication,
        foreign_dataset("mssql", "page-wait-targets"),
        foreign_dataset("mysql", "runtime-distributions"),
        foreign_dataset("mssql", "task-space"),
        SnapshotDataset::NativeFailures,
    ] {
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(dataset),
            budget: CollectionBudget::default(),
        };
        assert!(REGISTRATIONS.iter().all(|route| !accepts(route, &request)));
        assert_eq!(open(&driver, &request).err().unwrap().code, ErrorCode::Unsupported);
        assert_eq!(driver.source_shutdown(), SourceShutdown::Quiescent);
    }
    let shared = CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: engine_ids::YUGABYTE,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("native-network"),
            native: NativeIdentity::new("native-instance"),
        },
    };
    for registration in REGISTRATIONS {
        let mut request = request(registration, CollectionBudget::default());
        request.subject = shared.clone();
        assert!(!accepts(registration, &request));
        // A question names its database, so nobody can ask it about a server.
        let is_question = matches!(registration.route, Route::NodeWork);
        let refused = if is_question { ErrorCode::QueryFailed } else { ErrorCode::Unsupported };
        assert_eq!(open(&driver, &request).err().unwrap().code, refused, "{}", registration.id);
    }
    assert!(
        declarations()
            .iter()
            .all(|recipe| !matches!(recipe.selector, RecipeSelector::Focused(FocusedRecipeKind::Mssql(_))))
    );
}

#[test]
fn activity_uses_its_existing_native_profile_while_generic_recipes_keep_larger_valid_caller_budgets() {
    let maximum = CollectionBudget::upper_limits();
    maximum.validate().unwrap();
    for registration in REGISTRATIONS {
        let request = request(registration, maximum.clone());
        let bounded = bounded_request(registration, &request);
        bounded.validate().unwrap();
        if matches!(registration.route, Route::Activity) {
            assert_eq!(bounded.budget.max_queries, 7, "one of them asks the lock view once more");
            assert_eq!(bounded.budget.max_snapshot_rows, culprit_protocol::activity::MOST_SESSIONS);
            assert_eq!(bounded.budget.statement_timeout_ms, 1_000);
            assert_eq!(bounded.budget.total_timeout_ms, 5_000);
        } else if matches!(registration.route, Route::MaintenanceProgress) {
            assert_eq!(bounded.budget.max_queries, 10);
            assert_eq!(bounded.budget.max_snapshot_rows, 1);
            assert_eq!(bounded.budget.page_rows, 1);
            assert_eq!(bounded.budget.statement_timeout_ms, 1_000);
            assert_eq!(bounded.budget.total_timeout_ms, 5_000);
        } else if matches!(registration.route, Route::NodeWork) {
            assert_eq!(bounded.budget.max_queries, 8);
            assert_eq!(bounded.budget.max_snapshot_rows, 1, "one answer for the whole node");
            assert_eq!(bounded.budget.statement_timeout_ms, 1_500);
            assert_eq!(bounded.budget.total_timeout_ms, 10_000);
        } else {
            let has_its_own = registration.is_guarded() || matches!(registration.route, Route::Operational);
            let own = if has_its_own { &registration.limit } else { &maximum };
            assert_eq!(&bounded.budget, own, "{}", registration.id);
            assert!(bounded.budget.max_snapshot_rows > CollectionBudget::default().max_snapshot_rows);
        }
        assert_eq!(bind_descriptor(registration).budget, bounded.budget);
        assert_eq!(open(&driver(), &request).unwrap().query_count(), 0);
    }
}

#[test]
fn invalid_activity_deadlines_are_rejected_before_profile_intersection() {
    let driver = driver();
    let activity = REGISTRATIONS.iter().find(|registration| matches!(registration.route, Route::Activity)).unwrap();
    // A one-second profile would hide this inversion if it ran before request validation.
    let budget = CollectionBudget { statement_timeout_ms: 2_001, total_timeout_ms: 2_000, ..Default::default() };
    let invalid = request(activity, budget);
    assert_eq!(open(&driver, &invalid).err().unwrap().code, ErrorCode::InvalidInput);
    assert_eq!(driver.source_shutdown(), SourceShutdown::Quiescent);
}

#[test]
fn every_stricter_caller_dimension_survives_catalog_and_source_construction() {
    let strict = CollectionBudget {
        page_rows: 1,
        max_snapshot_rows: 1,
        page_bytes: 1024,
        total_bytes: 2048,
        max_sql_bytes: 1024,
        max_plan_bytes: 1024,
        max_pages: 1,
        max_queries: 2,
        statement_timeout_ms: 10,
        total_timeout_ms: 20,
    };
    strict.validate().unwrap();
    for registration in REGISTRATIONS {
        let request = request(registration, strict.clone());
        assert_eq!(bounded_request(registration, &request).budget, strict, "{}", registration.id);
        assert_eq!(open(&driver(), &request).unwrap().query_count(), 0);
    }
}

#[test]
fn maintenance_progress_requires_an_original_focus_before_any_native_constructor() {
    let driver = driver();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::MaintenanceProgress),
        budget: CollectionBudget::default(),
    };
    assert!(REGISTRATIONS.iter().all(|route| !accepts(route, &request)));
    let error = open(&driver, &request).err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
    assert_eq!(driver.source_shutdown(), SourceShutdown::Quiescent);
}
