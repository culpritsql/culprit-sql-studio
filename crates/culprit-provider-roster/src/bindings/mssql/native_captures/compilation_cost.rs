//! Exercise the real collector writer and native qualification decisions on controlled scripted read work.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql::resources::session_read::{MssqlSessionReadInterval, NativeReadSettlement, NativeReadWorkIssue};

use culprit_mssql::dataset::MssqlDataset;

use crate::mssql::captures::LogicalBinding;
use crate::mssql::outbox_capture;
use crate::mssql::telemetry::*;
use culprit_core::RecipeQualificationAssessment;
use culprit_mssql_provider::{
    LogicalRead,
    native_test_support::{CompilationCostFixture, compilation_cost_fixture},
};
use culprit_protocol::RecipeQualificationGap;
use culprit_protocol::{CollectionBudget, CollectionStatus, CollectionSubject, CollectionTarget, SourcePartition};

const FIRST: &str = "2020-01-01T08:01:00Z";
const LAST: &str = "2020-01-01T08:01:01Z";
/// All queries of the read, the last one proves that it still is the same database.
const QUERIES: u32 = 7;
/// What the independent observer asks before the read and around it.
const PREPARES: u32 = 3;
const OBSERVES: u32 = 6;

async fn capture_measurement(fixture: CompilationCostFixture) -> CollectionManifest {
    capture_source(fixture, CollectionBudget { max_queries: QUERIES, ..Default::default() }).await
}

async fn capture_source(fixture: CompilationCostFixture, budget: CollectionBudget) -> CollectionManifest {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::QueryCompilation,
        ))),
        budget,
    };
    let (binding, focus) = LogicalBinding::admit(&request, LogicalRead::QueryCompilation).unwrap();
    assert!(focus.is_none());
    let reader = compilation_cost_fixture(fixture, &request.budget);
    let source = culprit_read::SnapshotSource::new(reader, binding, &request).unwrap();
    let (_directory, _outbox, manifest, _path) =
        outbox_capture::capture("mssql-cost-script", request, Box::new(source)).await;
    manifest
}

#[tokio::test]
async fn measurement_capture_uses_its_original_queries_and_real_same_reader_counters_without_incident_lineage() {
    let manifest = capture_measurement(CompilationCostFixture::SelfCounters).await;
    assert_eq!(manifest.status, CollectionStatus::Complete);
    assert_eq!(manifest.source_queries, QUERIES);
    assert!(manifest.investigation.is_none());
    let source = manifest.description.as_ref().unwrap();
    assert_eq!(source.partition, SourcePartition::Target);
    assert!(matches!(source.observation, SourceObservation::Snapshot { header: None, scope: None, .. }));
    assert!(source.observation.execution_context().is_none());
    let metrics = manifest.read_metrics.as_ref().unwrap();
    let culprit_core::telemetry::NativeSessionReadWork::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::mssql::MssqlFact::MssqlSessionReadWork(work),
    )) = metrics.native_session_work.as_deref().unwrap()
    else {
        panic!()
    };
    assert_eq!(work.settlement, NativeReadSettlement::Quiescent);
    assert_eq!(work.issue, None);
    let interval = work.interval.as_ref().unwrap();
    assert!(interval.context.has_qualified_local_owner());
    assert_eq!(interval.initial.query_ordinal, 2);
    assert_eq!(interval.latest.as_ref().unwrap().query_ordinal, QUERIES);
    assert_eq!(interval.initial.cpu_ms, Some(culprit_model::Counter::new(10)));
    assert_eq!(interval.latest.as_ref().unwrap().cpu_ms, Some(culprit_model::Counter::new(17)));
    let RecipeQualificationAssessment::Refuse(gaps) =
        crate::mssql::captures::assess_recipe_qualification(&manifest, source).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        gaps,
        [
            RecipeQualificationGap::PartialNativeMeasurementWindow,
            RecipeQualificationGap::NativeGrantEvidenceUnavailable,
            RecipeQualificationGap::ActiveCancellationUnproved,
        ]
    );
    let public = serde_json::to_string(&metrics.summary(Some(source)).unwrap()).unwrap();
    assert!(
        !public.contains("reader_generation")
            && !public.contains("collector_login")
            && !public.contains("fixture.invalid")
    );
}

fn native_interval(manifest: &mut CollectionManifest) -> &mut MssqlSessionReadInterval {
    let culprit_core::telemetry::NativeSessionReadWork::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::mssql::MssqlFact::MssqlSessionReadWork(work),
    )) = manifest.read_metrics.as_mut().unwrap().native_session_work.as_deref_mut().unwrap()
    else {
        panic!()
    };
    work.interval.as_deref_mut().unwrap()
}

fn qualification_gaps(manifest: &CollectionManifest, source: &CollectionDescription) -> Vec<RecipeQualificationGap> {
    let RecipeQualificationAssessment::Refuse(gaps) =
        crate::mssql::captures::assess_recipe_qualification(manifest, source).unwrap()
    else {
        panic!("a complete numerical window cannot supply missing grant or cancellation evidence")
    };
    assert!(gaps.contains(&RecipeQualificationGap::NativeGrantEvidenceUnavailable));
    assert!(gaps.contains(&RecipeQualificationGap::ActiveCancellationUnproved));
    gaps
}

#[tokio::test]
async fn relabelled_endpoints_without_paid_phase_accounting_remain_a_partial_window() {
    let manifest = capture_measurement(CompilationCostFixture::SelfCounters).await;
    let source = manifest.description.as_ref().unwrap();
    for (first, last, partial) in [(0, 9, true), (1, 9, true), (2, 9, true), (0, 8, true), (0, 10, true)] {
        let mut changed = manifest.clone();
        let interval = native_interval(&mut changed);
        interval.initial.query_ordinal = first;
        interval.latest.as_mut().unwrap().query_ordinal = last;
        assert_eq!(
            qualification_gaps(&changed, source).contains(&RecipeQualificationGap::PartialNativeMeasurementWindow),
            partial,
            "{first} to {last} versus the original capture queries"
        );
    }
}

#[tokio::test]
async fn malformed_foreign_or_unsettled_proof_cannot_acquire_native_measurement_availability() {
    let mut manifest = capture_measurement(CompilationCostFixture::SelfCounters).await;
    native_interval(&mut manifest).initial.query_ordinal = 0;
    let source = manifest.description.as_ref().unwrap().clone();
    for invalid in ["database", "namespace", "decrease", "unconfirmed", "active", "tracked-active", "description"] {
        let mut changed = manifest.clone();
        match invalid {
            "description" => changed.description.as_mut().unwrap().source.push_str("-another-source"),
            "tracked-active" => changed.read_metrics.as_mut().unwrap().active_tasks = 1,
            "active" => {
                let culprit_core::telemetry::NativeSessionReadWork::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::mssql::MssqlFact::MssqlSessionReadWork(work),
                )) = changed.read_metrics.as_mut().unwrap().native_session_work.as_deref_mut().unwrap()
                else {
                    panic!()
                };
                work.settlement = NativeReadSettlement::Pending;
            }
            "unconfirmed" => {
                let culprit_core::telemetry::NativeSessionReadWork::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::mssql::MssqlFact::MssqlSessionReadWork(work),
                )) = changed.read_metrics.as_mut().unwrap().native_session_work.as_deref_mut().unwrap()
                else {
                    panic!()
                };
                work.settlement = NativeReadSettlement::Unconfirmed;
            }
            "decrease" => {
                native_interval(&mut changed).latest.as_mut().unwrap().cpu_ms = Some(culprit_model::Counter::new(1))
            }
            change => {
                let CollectionTarget::Database(database) = &mut native_interval(&mut changed).context.target else {
                    unreachable!()
                };
                if change == "database" {
                    database.incarnation = Some("another-native-database".into());
                } else {
                    database.incarnation = None;
                }
            }
        }
        assert!(
            qualification_gaps(&changed, &source).contains(&RecipeQualificationGap::NativeMeasurementsUnavailable),
            "{invalid}"
        );
    }
}

#[tokio::test]
async fn endpoint_fallback_cannot_replace_missing_native_database_namespaces() {
    let mut manifest = capture_measurement(CompilationCostFixture::SelfCounters).await;
    native_interval(&mut manifest).initial.query_ordinal = 0;
    for namespace in ["", " ", "\t\n"] {
        let mut changed = manifest.clone();
        let CollectionTarget::Database(database) = &mut changed.description.as_mut().unwrap().target else {
            unreachable!()
        };
        database.incarnation = Some(namespace.into());
        let CollectionTarget::Database(database) = &mut native_interval(&mut changed).context.target else {
            unreachable!()
        };
        database.incarnation = Some(namespace.into());
        assert!(
            qualification_gaps(&changed, changed.description.as_ref().unwrap())
                .contains(&RecipeQualificationGap::NativeMeasurementsUnavailable),
            "{namespace:?}"
        );
    }
}

#[tokio::test]
async fn native_counter_clocks_must_bracket_the_original_acquisition() {
    let mut manifest = capture_measurement(CompilationCostFixture::SelfCounters).await;
    native_interval(&mut manifest).initial.query_ordinal = 0;
    let source = manifest.description.as_ref().unwrap();
    for (from, until, available) in [
        (FIRST, LAST, true),
        ("2020-01-01T08:00:59Z", "2020-01-01T08:01:02Z", true),
        ("2020-01-01T07:00:00Z", "2020-01-01T07:00:01Z", false),
        ("2020-01-01T09:00:00Z", "2020-01-01T09:00:01Z", false),
        ("2020-01-01T08:01:00.000000001Z", LAST, false),
        (FIRST, "2020-01-01T08:01:00.999999999Z", false),
    ] {
        let mut changed = manifest.clone();
        let context = &mut native_interval(&mut changed).context;
        context.observed_from = from.into();
        context.observed_until = until.into();
        assert_eq!(
            qualification_gaps(&changed, source).contains(&RecipeQualificationGap::NativeMeasurementsUnavailable),
            !available,
            "{from} to {until}"
        );
    }
}

#[tokio::test]
async fn optional_self_counters_never_break_source_data_or_mint_native_measurements() {
    let manifest = capture_measurement(CompilationCostFixture::MissingSelfCounters).await;
    assert_eq!(manifest.status, CollectionStatus::Complete);
    assert_eq!(manifest.source_queries, QUERIES);
    let source = manifest.description.as_ref().unwrap();
    assert_eq!(source.observation.snapshot().unwrap().records, 1);
    let culprit_core::telemetry::NativeSessionReadWork::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::mssql::MssqlFact::MssqlSessionReadWork(work),
    )) = manifest.read_metrics.as_ref().unwrap().native_session_work.as_deref().unwrap()
    else {
        panic!()
    };
    assert_eq!(work.settlement, NativeReadSettlement::Quiescent);
    assert_eq!(work.issue, Some(NativeReadWorkIssue::MissingSession));
    assert!(work.interval.is_none());
    let RecipeQualificationAssessment::Refuse(gaps) =
        crate::mssql::captures::assess_recipe_qualification(&manifest, source).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        gaps,
        [
            RecipeQualificationGap::NativeMeasurementsUnavailable,
            RecipeQualificationGap::NativeGrantEvidenceUnavailable,
            RecipeQualificationGap::ActiveCancellationUnproved,
        ]
    );
}

#[tokio::test]
async fn independent_original_boundaries_and_paid_phases_remove_only_the_partial_window_gap() {
    let manifest = capture_source(CompilationCostFixture::IndependentObserver, CollectionBudget::default()).await;
    assert_eq!(manifest.status, CollectionStatus::Complete);
    assert_eq!(manifest.source_queries, QUERIES);
    let original = manifest.description.as_ref().unwrap();
    assert_eq!(
        qualification_gaps(&manifest, original),
        [RecipeQualificationGap::NativeGrantEvidenceUnavailable, RecipeQualificationGap::ActiveCancellationUnproved]
    );
    let culprit_core::telemetry::NativeSessionReadWork::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::mssql::MssqlFact::MssqlSessionReadWork(work),
    )) = manifest.read_metrics.as_ref().unwrap().native_session_work.as_deref().unwrap()
    else {
        panic!()
    };
    let paid = work.qualification_work.as_ref().unwrap();
    assert_eq!(paid.preparation.queries, PREPARES);
    assert_eq!(paid.observer.queries, OBSERVES);
    assert_eq!(work.interval.as_ref().unwrap().initial.query_ordinal, 0);
    assert_eq!(work.interval.as_ref().unwrap().latest.as_ref().unwrap().query_ordinal, QUERIES);
    let public =
        serde_json::to_string(&manifest.read_metrics.as_ref().unwrap().summary(Some(original)).unwrap()).unwrap();
    assert!(!public.contains("qualification_work"));
    assert!(!public.contains("fixture.invalid"));
}
#[tokio::test]
async fn changed_original_session_with_independent_observer_cannot_supply_a_complete_window() {
    let manifest = capture_source(CompilationCostFixture::ChangedOriginalSession, CollectionBudget::default()).await;
    assert_ne!(manifest.status, CollectionStatus::Complete);
    assert!(
        qualification_gaps(&manifest, manifest.description.as_ref().unwrap())
            .contains(&RecipeQualificationGap::NativeMeasurementsUnavailable)
    );
}
#[tokio::test]
async fn aggregate_query_exhaustion_preserves_partial_evidence_and_never_borrows_the_source_allowance() {
    const ONE_TOO_FEW: u32 = PREPARES + OBSERVES + QUERIES - 1;
    let manifest = capture_source(
        CompilationCostFixture::IndependentObserver,
        CollectionBudget { max_queries: ONE_TOO_FEW, ..Default::default() },
    )
    .await;
    assert_ne!(manifest.status, CollectionStatus::Complete);
    let metrics = manifest.read_metrics.as_ref().unwrap();
    let culprit_core::telemetry::NativeSessionReadWork::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::mssql::MssqlFact::MssqlSessionReadWork(work),
    )) = metrics.native_session_work.as_deref().unwrap()
    else {
        panic!()
    };
    let paid = work.qualification_work.as_ref().unwrap();
    assert_eq!(paid.aggregate_budget.max_queries, ONE_TOO_FEW);
    assert!(!paid.covers_source(metrics, manifest.source_queries));
    assert!(
        qualification_gaps(&manifest, manifest.description.as_ref().unwrap())
            .contains(&RecipeQualificationGap::NativeMeasurementsUnavailable)
    );
}
