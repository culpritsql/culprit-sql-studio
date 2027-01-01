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
use culprit_yugabyte_knowledge::reads::{Listed, activity::Activity};

fn driver() -> YugabyteProvider {
    YugabyteProvider::new(&ConnectionSpec {
        engine: Some(engine_ids::YUGABYTE),
        host: "fixture.invalid".into(),
        port: Some(9),
        ..Default::default()
    })
    .unwrap()
}
/// What somebody asks to get this read.
pub(in crate::bindings::yugabyte) fn request(read: &Read, budget: CollectionBudget) -> CollectionRequest {
    if matches!(read.form, Form::NodeWork) {
        return CollectionRequest { budget, ..node_work_question() };
    }
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: match read.form {
            Form::MaintenanceProgress => CollectionSelection::focused_request_snapshot(
                SnapshotDataset::MaintenanceProgress,
                Box::new(original_focus()),
            ),
            _ => match collection(read) {
                TelemetryCollection::Activity => CollectionSelection::plain_activity(),
                TelemetryCollection::Snapshot(dataset) => CollectionSelection::plain_snapshot(dataset),
                _ => panic!("the catalog contains only implemented current sources"),
            },
        },
        budget,
    }
}

#[test]
fn every_public_declaration_has_one_actual_offline_constructor_and_only_the_approval_of_its_row() {
    let declarations = declarations();
    assert!(recipe_catalog_is_valid(&declarations));
    assert_eq!(declarations.len(), READS.len());
    let driver = driver();
    for (read, descriptor) in READS.iter().zip(declarations) {
        let request = request(read, CollectionBudget::default());
        assert_eq!(descriptor, bind_descriptor(read));
        let approved = matches!(descriptor.admission, RecipeAdmission::BuiltinSafety(_));
        assert_eq!(approved, read.declared.is_guarded(), "{}", descriptor.id);
        assert!(approved || descriptor.admission == RecipeAdmission::Unqualified, "nobody measured this read");
        assert!(descriptor.accepts(&request));
        assert_eq!(READS.iter().filter(|read| accepts(read, &request)).count(), 1);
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
        assert!(READS.iter().all(|read| !accepts(read, &request)));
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
    for read in READS {
        let mut request = request(read, CollectionBudget::default());
        request.subject = shared.clone();
        assert!(!accepts(read, &request));
        // A question names its database, so nobody can ask it about a server.
        let is_question = matches!(read.form, Form::NodeWork);
        let refused = if is_question { ErrorCode::QueryFailed } else { ErrorCode::Unsupported };
        assert_eq!(open(&driver, &request).err().unwrap().code, refused, "{}", read.declared.id);
    }
    assert!(
        declarations()
            .iter()
            .all(|recipe| !matches!(recipe.selector, RecipeSelector::Focused(FocusedRecipeKind::Mssql(_))))
    );
}

#[test]
fn nobody_gets_more_from_a_read_than_its_declaration_allows() {
    let maximum = CollectionBudget::upper_limits();
    maximum.validate().unwrap();
    for read in READS {
        let request = request(read, maximum.clone());
        let bounded = bounded_request(read, &request);
        bounded.validate().unwrap();
        assert_eq!(bounded.budget, read.declared.limit, "{}", read.declared.id);
        assert_eq!(bind_descriptor(read).budget, bounded.budget);
        assert_eq!(open(&driver(), &request).unwrap().query_count(), 0);
    }
}

#[test]
fn invalid_activity_deadlines_are_rejected_before_profile_intersection() {
    let driver = driver();
    // A one-second profile would hide this inversion if it ran before request validation.
    let budget = CollectionBudget { statement_timeout_ms: 2_001, total_timeout_ms: 2_000, ..Default::default() };
    let invalid = request(<Activity as Listed>::READ, budget);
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
    for read in READS {
        let request = request(read, strict.clone());
        assert_eq!(bounded_request(read, &request).budget, strict, "{}", read.declared.id);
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
    assert!(READS.iter().all(|read| !accepts(read, &request)));
    let error = open(&driver, &request).err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
    assert_eq!(driver.source_shutdown(), SourceShutdown::Quiescent);
}
