use super::{TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE, input};
use crate::analysis::views::jobs::{explain, explain_snapshot};
use culprit_model::DatabaseIdentity;
use culprit_model::{coverage::SourceState, time::ComparisonReason};
use culprit_mysql_knowledge::jobs::SOURCE as MYSQL_SCHEDULED_EVENTS_SOURCE;
use culprit_protocol::CollectionTarget;

fn snapshot() -> Box<crate::SnapshotDraft> {
    let mut snapshot: Box<crate::SnapshotDraft> =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/postgres-demo.json")))
            .unwrap();
    let read = input();
    let database = read.context.target.database().unwrap().clone();
    assert_eq!(snapshot.server.engine, database.engine);
    snapshot.server.database = database.database.clone();
    snapshot.bind_identity(database);
    snapshot
        .set_jobs_fact(Some(crate::facts::EngineFact::Postgres(
            culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobs {
                snapshot: Box::new(read),
                read_complete: true,
            },
        )))
        .unwrap();
    snapshot
}
fn replace_target(snapshot: &mut crate::SnapshotDraft, change: &str) {
    let crate::facts::EngineFact::Postgres(culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobs {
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
                culprit_portable_roster::engine_ids::POSTGRES,
                &database.database,
                "another-host.invalid",
                5432,
                None,
            )
        }
        "port" => {
            *database = DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::POSTGRES,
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
    let raw = snapshot.jobs_fact().unwrap().unwrap();
    let expected = explain(
        raw,
        crate::analysis::test_access(&culprit_portable_roster::engine_ids::POSTGRES),
        &culprit_portable_roster::builtin_roster(),
    )
    .unwrap();
    let before = serde_json::to_value(raw).unwrap();
    let actual = explain_snapshot(
        &snapshot,
        crate::analysis::test_engine_access(&snapshot),
        &culprit_portable_roster::builtin_roster(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(serde_json::to_value(actual).unwrap(), serde_json::to_value(expected).unwrap());
    assert_eq!(serde_json::to_value(raw).unwrap(), before);
}
#[test]
fn valid_foreign_job_namespaces_are_rejected_without_invalidating_independent_archive_evidence() {
    for change in ["database", "endpoint", "port", "incarnation", "outer-engine"] {
        let mut snapshot = snapshot();
        if change == "outer-engine" {
            snapshot.server.engine = culprit_portable_roster::engine_ids::MYSQL;
        } else {
            replace_target(&mut snapshot, change);
        }
        let read = snapshot
            .observations
            .iter()
            .find(|row| row.source == TIMESCALE_JOBS_SOURCE)
            .and_then(|row| row.body.engine_fact())
            .unwrap();
        assert!(read.is_valid_jobs_read(), "{change}: the original source remains individually valid");
        if change == "outer-engine" {
            assert!(snapshot.jobs_fact().is_err());
        } else {
            assert_eq!(snapshot.jobs_fact().unwrap(), Some(read));
        }
        let before = serde_json::to_value(read).unwrap();
        assert!(
            explain_snapshot(
                &snapshot,
                crate::analysis::test_engine_access(&snapshot),
                &culprit_portable_roster::builtin_roster()
            )
            .is_err(),
            "{change}"
        );
        let independent = explain(
            read,
            crate::analysis::test_access(&culprit_portable_roster::engine_ids::POSTGRES),
            &culprit_portable_roster::builtin_roster(),
        )
        .unwrap();
        assert_eq!((independent.native_rows, independent.observed_rows), (1, 1));
        assert!(
            independent.entries[0].row.metrics.iter().any(|metric| metric.text.as_deref() == Some("9007199254740993"))
        );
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
                snapshot.identity.as_mut().unwrap().location = culprit_model::identity::DatabaseLocation::Unknown
            }
            _ => snapshot.identity.as_mut().unwrap().incarnation = Some("known-outer-db".into()),
        }
        let read = snapshot.jobs_fact().unwrap().unwrap();
        assert_eq!(
            snapshot.compare_target_namespace(&read.jobs_context().unwrap().target).reason(),
            Some(&ComparisonReason::UnknownIdentity)
        );
        let actual = explain_snapshot(
            &snapshot,
            crate::analysis::test_engine_access(&snapshot),
            &culprit_portable_roster::builtin_roster(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            actual.context,
            *read.jobs_context().unwrap(),
            "the enclosing scan cannot replace original ownership"
        );
        let namespace_limit = culprit_model::message!("view.observations.limit.namespace");
        assert!(actual.limitations.iter().any(|line| line.source() == Some(&namespace_limit)));
        assert_eq!((actual.native_rows, actual.observed_rows), (1, 1));
    }
}
#[test]
fn the_scan_pipeline_retains_conflicting_raw_facts_but_emits_an_unavailable_source_instead_of_a_job_report() {
    let mut snapshot = snapshot();
    replace_target(&mut snapshot, "database");
    let original = serde_json::to_value(snapshot.jobs_fact().unwrap()).unwrap();
    let report = {
        let snapshot = *snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(report.sections.job_history().is_none());
    let section = report.sections.jobs().unwrap();
    assert_eq!(section.header.status, culprit_model::SectionStatus::Unavailable);
    assert!(section.rows.is_empty());
    assert_eq!(serde_json::to_value(report.snapshot.jobs_fact().unwrap()).unwrap(), original);
    assert!(report.snapshot.sources.iter().any(|source| source.source == TIMESCALE_JOBS_SOURCE
        && source.state == SourceState::Unavailable
        && source.reason.as_ref().and_then(culprit_model::LocalizedText::source).cloned()
            == Some(culprit_model::message!("view.jobs.invalid"))));
}

#[test]
fn shared_jobs_only_place_a_run_with_both_clock_and_namespace_proof() {
    use culprit_model::JobState;
    let mut snapshot = snapshot();
    let project = |snapshot: &crate::SnapshotDraft| {
        let report = analyze(snapshot.clone());
        report.sections.jobs().expect("the built-in PostgreSQL slot publishes Jobs").clone()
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

fn analyze(snapshot: crate::SnapshotDraft) -> crate::Report {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let owner = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
}

#[test]
fn live_timescale_coverage_distinguishes_denied_empty_missing_and_foreign_sources() {
    use culprit_model::{LocalizedText, SectionStatus, SourceId};

    let mut snapshot = snapshot();
    snapshot.set_jobs_fact(None).unwrap();
    snapshot.sources.clear();
    let outcome = |name, state, reason| culprit_model::coverage::SourceOutcome {
        source: SourceId::parse(name).unwrap(),
        state,
        reason,
    };
    snapshot.sources.push(outcome(MYSQL_SCHEDULED_EVENTS_SOURCE, SourceState::Empty, None));
    assert!(analyze((*snapshot).clone()).sections.jobs().is_none());

    for (state, expected, rows) in [
        (SourceState::Unavailable, SectionStatus::Unavailable, None),
        (SourceState::Empty, SectionStatus::Empty, Some(0)),
        (SourceState::Collected, SectionStatus::Unknown, None),
    ] {
        let mut snapshot = (*snapshot).clone();
        let reason = (state == SourceState::Unavailable).then(|| LocalizedText::engine("Fixture denial"));
        snapshot.sources.extend([
            outcome(TIMESCALE_JOBS_SOURCE, state, reason),
            outcome(TIMESCALE_JOB_RUNS_SOURCE, state, None),
            outcome(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, state, None),
        ]);
        let report = analyze(snapshot);
        assert!(report.sections.job_history().is_none());
        let section = report.sections.jobs().unwrap();
        assert_eq!((section.header.status, section.header.observed_rows), (expected, rows));
        assert!(section.rows.is_empty());
        assert_eq!(
            section.header.sources.iter().find(|source| source.source.as_str() == TIMESCALE_JOBS_SOURCE).unwrap().state,
            Some(state)
        );
        if expected == SectionStatus::Unknown {
            assert!(
                section
                    .header
                    .limitations
                    .iter()
                    .any(|reason| reason.source() == Some(&culprit_model::message!("view.jobs.invalid")))
            );
        }
        assert!(section.header.sources.iter().all(|source| source.source != MYSQL_SCHEDULED_EVENTS_SOURCE));
        assert_eq!(section.header.unavailable_reasons.len(), usize::from(state == SourceState::Unavailable));
    }
}

fn mysql_with_foreign_jobs() -> crate::SnapshotDraft {
    let postgres = snapshot();
    let mut mysql = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
    let before = mysql.observations.clone();
    assert!(mysql.set_jobs_fact(postgres.jobs_fact().unwrap().cloned()).is_err());
    assert_eq!(mysql.observations, before);

    // Reproduce a corrupt saved payload without letting a duplicate mask the owner mismatch.
    mysql.set_jobs_fact(None).unwrap();
    let row = postgres.observations.iter().find(|row| row.source == TIMESCALE_JOBS_SOURCE).unwrap();
    mysql.observations.push(row.clone());
    assert!(mysql.jobs_fact().is_err());
    mysql
}

#[test]
fn a_foreign_jobs_fact_cannot_supply_a_live_section_under_the_full_roster() {
    let mysql = mysql_with_foreign_jobs();
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&mysql.server.engine).unwrap();
    let error = crate::analysis::analyze_admitted(mysql, &[], &roster, owner).unwrap_err();
    assert_eq!(error.message, culprit_model::error::Error::from(culprit_model::EngineRefusal::InvalidSource).message);
}

#[test]
fn unavailable_coverage_cannot_mask_duplicate_or_foreign_jobs_evidence() {
    let mut duplicate = snapshot();
    duplicate.record_unavailable_evidence(TIMESCALE_JOBS_SOURCE, culprit_model::message!("view.jobs.invalid"));
    let original = duplicate.observations.iter().find(|row| row.source == TIMESCALE_JOBS_SOURCE).unwrap().clone();
    duplicate.observations.push(original);
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&duplicate.server.engine).unwrap();
    let access = culprit_model::engine_access::EngineAccess::admitted(owner);
    assert!(explain_snapshot(&duplicate, access, &roster).is_err());

    let mut mysql = mysql_with_foreign_jobs();
    mysql.record_unavailable_evidence(MYSQL_SCHEDULED_EVENTS_SOURCE, culprit_model::message!("view.jobs.invalid"));
    mysql.record_unavailable_evidence(TIMESCALE_JOBS_SOURCE, culprit_model::message!("view.jobs.invalid"));
    let access = culprit_model::engine_access::EngineAccess::admitted(roster.require(&mysql.server.engine).unwrap());
    let err = explain_snapshot(&mysql, access, &roster).unwrap_err();
    assert_eq!(err.message, culprit_model::error::Error::from(culprit_model::EngineRefusal::InvalidSource).message);
}

#[test]
fn a_supplied_jobs_slot_must_agree_with_the_qualified_rows_and_receipt() {
    use culprit_check_kit::Contributions;

    let snapshot = *snapshot();
    let baseline = analyze(snapshot.clone());
    let section = baseline.sections.jobs().unwrap().clone();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let pipeline = crate::analysis::Pipeline::builtin();
    let mut supplied = Contributions { jobs: Some(section.clone()), ..Default::default() };
    let projected = pipeline.run_with_contributions(snapshot.clone(), &roster, owner, &supplied).unwrap();
    assert_eq!(projected.sections.jobs(), Some(&section));
    assert_eq!(projected.sections.jobs().unwrap().rows.len(), 1);
    for malformed in [
        {
            let mut section = section.clone();
            section.header.provenance.scan_id = Some("different-scan".into());
            section
        },
        {
            let mut section = section;
            section.rows[0].occurred_at = None;
            section
        },
    ] {
        supplied.jobs = Some(malformed);
        let error = pipeline.run_with_contributions(snapshot.clone(), &roster, owner, &supplied).unwrap_err();
        assert_eq!(
            error.message,
            culprit_model::error::Error::from(culprit_model::EngineRefusal::InvalidSource).message
        );
    }
}
