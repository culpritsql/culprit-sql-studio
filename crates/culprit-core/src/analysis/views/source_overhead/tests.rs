use super::explain;
use crate::SourceOverheadEvidence;
use crate::telemetry::ReadWorkMetrics;
use culprit_model::format;
use culprit_model::{CaptureIdentity, plan::digest, t};
use culprit_protocol::CollectionStatus;
use culprit_protocol::ReadQueryMetrics;

fn metric(seed: &str, elapsed: f64) -> ReadQueryMetrics {
    ReadQueryMetrics {
        template_id: digest(seed.as_bytes()),
        statement: {
            let engine_id = culprit_portable_roster::engine_ids::POSTGRES;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            culprit_model::plan::DefinitionPayload::sql_with_grammar(
                "SELECT value FROM native_catalog WHERE id=9561",
                owner.grammar(),
            )
        },
        completed_tasks: 4,
        failures: 1,
        timeouts: 1,
        cancellations: 0,
        unconfirmed_cancellations: 0,
        stop_causes: vec![],
        rows_decoded: culprit_model::Counter::new(18_446_744_073_709_551_615),
        charged_value_bytes: culprit_model::Counter::new(9_007_199_254_740_993),
        client_elapsed_ms: elapsed,
        slowest: None,
    }
}
fn evidence() -> SourceOverheadEvidence {
    SourceOverheadEvidence {
        capture: CaptureIdentity { observation_id: "capture".into(), revision: None },
        engine: Some(culprit_portable_roster::engine_ids::POSTGRES),
        source: None,
        status: CollectionStatus::Complete,
        started_at: "2026-11-17T12:00:00.000000001Z".into(),
        finished_at: Some("2026-11-17T12:00:05.000000009Z".into()),
        source_queries: Some(91),
        read_metrics: Some(ReadWorkMetrics {
            connection_work: None,
            native_session_work: None,
            active_tasks: 0,
            untracked_tasks: 40,
            passed_loads: vec![],
            templates: vec![metric("slower", 900.25), metric("faster", 20.0)],
        }),
    }
}

fn native_evidence() -> SourceOverheadEvidence {
    use crate::telemetry::*;
    use culprit_model::DatabaseIdentity;
    use culprit_model::{
        NativeActivityIdentity,
        identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    };
    use culprit_mssql::resources::session_read::{
        MssqlSessionReadInterval, MssqlSessionReadPoint, NativeReadSettlement,
        qualification::accounting::RecordedSessionWork,
    };
    use culprit_protocol::{NativeReadContext, SourcePartition};
    let mut input = evidence();
    input.engine = None;
    let context = NativeReadContext {
        target: DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "private-reader-db",
            "private-reader-host.invalid",
            1433,
            None,
        )
        .into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("private-reader-machine"),
                native: NativeIdentity::new("private-reader-instance"),
            }),
            epoch: Some("private-reader-process".into()),
        },
        observed_from: "2026-11-17T12:00:01.000000001Z".into(),
        observed_until: "2026-11-17T12:00:03.000000009Z".into(),
        database_writable: Some(true),
    };
    input.read_metrics.as_mut().unwrap().native_session_work =
        Some(Box::new(crate::telemetry::NativeSessionReadWork::from(RecordedSessionWork {
            qualification_work: None,
            settlement: NativeReadSettlement::Quiescent,
            issue: None,
            interval: Some(Box::new(MssqlSessionReadInterval {
                context,
                session: NativeActivityIdentity { id: "81".into(), generation: "2026-11-17T11:00:00.0030000".into() },
                reader_generation: "1".into(),
                initial: MssqlSessionReadPoint {
                    query_ordinal: 3,
                    cpu_ms: Some(culprit_model::Counter::new(10)),
                    reads: Some(culprit_model::Counter::new(9_007_199_254_740_993)),
                    logical_reads: None,
                    dirty_marks: Some(culprit_model::Counter::new(1)),
                    memory_pages: Some(culprit_model::Counter::new(30)),
                },
                latest: Some(MssqlSessionReadPoint {
                    query_ordinal: 90,
                    cpu_ms: Some(culprit_model::Counter::new(10)),
                    reads: Some(culprit_model::Counter::new(9_007_199_254_740_996)),
                    logical_reads: None,
                    dirty_marks: Some(culprit_model::Counter::new(2)),
                    memory_pages: Some(culprit_model::Counter::new(20)),
                }),
            })),
        })));
    input
}

#[test]
fn recorded_profile_explains_exact_session_values_without_cost_attribution_or_private_authority() {
    let input = native_evidence();
    let original = serde_json::to_vec(input.read_metrics.as_ref().unwrap()).unwrap();
    let report = explain(&input).unwrap();
    let native = report.native_interval.as_ref().unwrap();
    assert_eq!(native.summary, t!("view.source_overhead.native.summary.settled"));
    assert!(native.measurements.contains(&t!(
        "view.source_overhead.native.counters",
        cpu = format::digits("0".into()),
        reads = format::digits("3".into()),
        logical = t!("view.source_overhead.native.unknown"),
        dirty = format::digits("1".into())
    )));
    assert!(native.measurements.contains(&t!(
        "view.source_overhead.native.memory",
        before = format::digits("30".into()),
        after = format::digits("20".into())
    )));
    for limitation in [
        t!("view.source_overhead.native.limit.interval"),
        t!("view.source_overhead.native.limit.io"),
        t!("view.source_overhead.native.limit.memory"),
        t!("view.source_overhead.native.limit.resolution"),
        t!("view.source_overhead.native.limit.mapping"),
    ] {
        assert!(native.limitations.contains(&limitation));
    }
    assert!(!report.limitations.contains(&t!("view.source_overhead.limit.native")));
    assert_eq!(report.evidence.read_metrics.as_ref().unwrap().templates[0].client_elapsed_ms, 900.25);
    assert_eq!(serde_json::to_vec(input.read_metrics.as_ref().unwrap()).unwrap(), original);
    let public = serde_json::to_string(&report).unwrap();
    for canary in ["private-reader", "2026-11-17T11:00:00.0030000", "reader_generation", "native-session-id"] {
        assert!(!public.contains(canary), "{canary}");
    }
}

#[test]
fn native_provisional_shutdown_and_poison_states_withhold_all_numeric_deltas() {
    use culprit_mssql::resources::session_read::{NativeReadSettlement, NativeReadWorkIssue, NativeSessionReadSummary};
    for (settlement, issue) in [
        (NativeReadSettlement::Pending, None),
        (NativeReadSettlement::Unconfirmed, None),
        (NativeReadSettlement::Quiescent, Some(NativeReadWorkIssue::CounterDecreased)),
        (NativeReadSettlement::Unconfirmed, Some(NativeReadWorkIssue::SourceChanged)),
    ] {
        let mut input = native_evidence();
        let crate::telemetry::NativeSessionReadWork::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlSessionReadWork(body),
        )) = input.read_metrics.as_mut().unwrap().native_session_work.as_deref_mut().unwrap()
        else {
            panic!()
        };
        body.settlement = settlement;
        body.issue = issue;
        let report = explain(&input).unwrap();
        let native = report.native_interval.as_ref().unwrap();
        assert_eq!(
            native.summary,
            if settlement == NativeReadSettlement::Pending && issue.is_none() {
                t!("view.source_overhead.native.summary.observing")
            } else {
                t!("view.source_overhead.native.summary.unavailable")
            }
        );
        let NativeSessionReadSummary { interval: Some(interval), .. } =
            report.evidence.read_metrics.as_ref().unwrap().native_session_work.as_deref().unwrap()
        else {
            panic!()
        };
        assert!(
            interval.cpu_ms.is_none()
                && interval.reads.is_none()
                && interval.memory_pages_initial.is_none()
                && interval.memory_pages_latest.is_none()
        );
        assert_eq!(native.measurements.len(), 2, "only original proof and observed bounds remain");
        if issue == Some(NativeReadWorkIssue::CounterDecreased) {
            assert!(native.limitations.contains(&t!("view.source_overhead.native.issue.decreased")));
        }
        if settlement == NativeReadSettlement::Unconfirmed {
            assert!(native.limitations.contains(&t!("view.source_overhead.native.limit.unconfirmed")));
        }
    }
}
