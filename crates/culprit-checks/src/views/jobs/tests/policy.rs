use super::*;
use culprit_core::{ComparisonReason, SourceState};
use culprit_model::DatabaseIdentity;

fn snapshot() -> Box<culprit_core::SnapshotDraft> {
    let mut snapshot: Box<culprit_core::SnapshotDraft> =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/postgres-demo.json")))
            .unwrap();
    let read = input();
    let database = read.context.target.database().unwrap().clone();
    snapshot.server.engine = database.engine.clone();
    snapshot.server.database = database.database.clone();
    snapshot.bind_identity(database);
    snapshot.set_jobs_fact(Some(culprit_core::facts::EngineFact::Postgres(
        culprit_core::facts::PostgresFact::TimescaleJobs { snapshot: Box::new(read), read_complete: true },
    )));
    snapshot
}
fn replace_target(snapshot: &mut culprit_core::SnapshotDraft, change: &str) {
    let culprit_core::facts::EngineFact::Postgres(culprit_core::facts::PostgresFact::TimescaleJobs {
        snapshot: read,
        ..
    }) = snapshot.jobs_fact_mut().unwrap()
    else {
        panic!()
    };
    let target = &mut read.context.target;
    let CollectionTarget::Database(database) = target else { panic!() };
    match change {
        "database" => database.database = "another-database".into(),
        "endpoint" => {
            *database = DatabaseIdentity::server(
                culprit_core::engine_ids::POSTGRES,
                &database.database,
                "another-host.invalid",
                5432,
                None,
            )
        }
        "port" => {
            *database = DatabaseIdentity::server(
                culprit_core::engine_ids::POSTGRES,
                &database.database,
                "private-host",
                55432,
                None,
            )
        }
        "incarnation" => {
            database.incarnation = Some("captured-native-db".into());
            snapshot.identity.as_mut().unwrap().incarnation = Some("different-native-db".into());
        }
        _ => panic!("unknown controlled namespace change"),
    }
}
#[test]
fn matching_namespace_reuses_the_raw_view_without_modification_or_inferred_attribution() {
    let snapshot = snapshot();
    let raw = snapshot.jobs_fact().unwrap();
    let expected = explain(raw, crate::test_access(&culprit_core::engine_ids::POSTGRES)).unwrap();
    let before = serde_json::to_value(raw).unwrap();
    let actual = explain_snapshot(&snapshot, crate::test_engine_access(&snapshot)).unwrap().unwrap();
    assert_eq!(serde_json::to_value(actual).unwrap(), serde_json::to_value(expected).unwrap());
    assert_eq!(serde_json::to_value(raw).unwrap(), before);
}
#[test]
fn valid_foreign_job_namespaces_are_rejected_without_invalidating_independent_archive_evidence() {
    for change in ["database", "endpoint", "port", "incarnation", "outer-engine"] {
        let mut snapshot = snapshot();
        if change == "outer-engine" {
            snapshot.server.engine = culprit_core::engine_ids::MYSQL;
        } else {
            replace_target(&mut snapshot, change);
        }
        let read = snapshot.jobs_fact().unwrap();
        assert!(read.is_valid_jobs_read(), "{change}: the original source remains individually valid");
        let before = serde_json::to_value(read).unwrap();
        assert!(explain_snapshot(&snapshot, crate::test_engine_access(&snapshot)).is_err(), "{change}");
        let independent = explain(read, crate::test_access(&culprit_core::engine_ids::POSTGRES)).unwrap();
        assert_eq!((independent.native_rows, independent.observed_rows), (1, 1));
        assert!(independent.entries[0].metrics.iter().any(|metric| metric.text.as_deref() == Some("9007199254740993")));
        assert_eq!(serde_json::to_value(read).unwrap(), before);
    }
}
#[test]
fn unknown_outer_identity_keeps_exact_independent_positives_with_explicit_namespace_limits() {
    for unknown in ["missing", "unknown-location", "one-unknown-incarnation"] {
        let mut snapshot = snapshot();
        match unknown {
            "missing" => snapshot.identity = None,
            "unknown-location" => {
                snapshot.identity.as_mut().unwrap().location = culprit_core::DatabaseLocation::Unknown
            }
            _ => snapshot.identity.as_mut().unwrap().incarnation = Some("known-outer-db".into()),
        }
        let read = snapshot.jobs_fact().unwrap();
        assert_eq!(
            read.jobs_context().unwrap().target.snapshot_namespace_comparison(&snapshot).reason(),
            Some(&ComparisonReason::UnknownIdentity)
        );
        let actual = explain_snapshot(&snapshot, crate::test_engine_access(&snapshot)).unwrap().unwrap();
        assert_eq!(
            actual.context,
            *read.jobs_context().unwrap(),
            "the enclosing scan cannot replace original ownership"
        );
        assert!(actual.limitations.contains(&t!("view.observations.limit.namespace")));
        assert_eq!((actual.native_rows, actual.observed_rows), (1, 1));
    }
}
#[test]
fn the_scan_pipeline_retains_conflicting_raw_facts_but_emits_an_unavailable_source_instead_of_a_job_report() {
    let mut snapshot = snapshot();
    replace_target(&mut snapshot, "database");
    let original = serde_json::to_value(snapshot.jobs_fact()).unwrap();
    let report = {
        let snapshot = *snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(report.jobs.is_none());
    assert_eq!(serde_json::to_value(report.snapshot.jobs_fact()).unwrap(), original);
    assert!(report.snapshot.sources.iter().any(|source| source.source == TIMESCALE_JOBS_SOURCE
        && source.state == SourceState::Unavailable
        && source.reason.as_ref().and_then(culprit_core::LocalizedText::source).cloned()
            == Some(culprit_core::message!("view.jobs.invalid"))));
}

#[test]
fn shared_jobs_only_place_a_run_with_both_clock_and_namespace_proof() {
    use culprit_model::{JobState, LocalizedText, SourceId};
    let mut snapshot = snapshot();
    let sources = [SourceId::parse(TIMESCALE_JOB_RUNS_SOURCE).unwrap()];
    let project = |snapshot: &culprit_core::SnapshotDraft| {
        section_snapshot(
            snapshot,
            crate::test_engine_access(snapshot),
            &sources,
            LocalizedText::raw(t!("view.jobs.title")),
        )
        .unwrap()
        .unwrap()
    };

    let placed = project(&snapshot);
    let [row] = placed.rows.as_slice() else { panic!("one declared run") };
    assert_eq!(row.state, Some(JobState::Failed));
    assert_eq!(row.occurred_at.as_ref().map(culprit_model::UtcInstant::as_str), Some("2020-01-02T11:00:00Z"));
    assert!(row.metrics.iter().all(|metric| metric.text.as_deref() != Some("9007199254740993")));

    snapshot.identity = None;
    let unplaced = project(&snapshot);
    let [row] = unplaced.rows.as_slice() else { panic!("one independent run") };
    assert_eq!(row.state, Some(JobState::Failed));
    assert!(row.occurred_at.is_none());
}
