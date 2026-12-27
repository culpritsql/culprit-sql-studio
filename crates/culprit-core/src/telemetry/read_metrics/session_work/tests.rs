use super::NativeSessionReadWork;
use crate::telemetry::NativeDataset;
use crate::telemetry::{
    CollectionDescription, ReadWorkMetrics, SnapshotDataset, SourceObservation, StateSnapshotDescription,
};
use culprit_model::plan::{DefinitionPayload, REDACTION_VERSION, digest};
use culprit_model::{NativeActivityIdentity, SourceContinuity, StateSourceCoverage};
use culprit_mssql::resources::session_read::qualification::accounting::RecordedSessionWork;
use culprit_mssql::resources::session_read::{
    MssqlSessionReadInterval, MssqlSessionReadPoint, NativeReadOwnerBinding, NativeReadSettlement, NativeReadWorkIssue,
    NativeReadWorkState, NativeSessionIntervalSummary, NativeSessionReadSummary, SessionReadSource,
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::ReadQueryMetrics;
use culprit_protocol::read_metrics::{NativeSummary, NativeWork, session_work::HoldsSessionWork};
use culprit_protocol::{CollectionTarget, SourcePartition};

pub(super) fn work() -> NativeSessionReadWork {
    let mut context = crate::telemetry::native_read_context::tests::read_context();
    let CollectionTarget::Database(database) = &mut context.target else { panic!() };
    database.database = "private-native-cost-db-canary".into();
    crate::telemetry::NativeSessionReadWork::from(RecordedSessionWork {
        qualification_work: None,
        settlement: NativeReadSettlement::Quiescent,
        issue: None,
        interval: Some(Box::new(MssqlSessionReadInterval {
            context,
            session: NativeActivityIdentity { id: "71".into(), generation: "2020-01-01T10:00:00.0030000".into() },
            reader_generation: "1".into(),
            initial: MssqlSessionReadPoint {
                query_ordinal: 3,
                cpu_ms: Some(culprit_model::Counter::new(12)),
                reads: Some(culprit_model::Counter::new(9_007_199_254_740_993)),
                logical_reads: Some(culprit_model::Counter::new(9_223_372_036_854_775_803)),
                dirty_marks: Some(culprit_model::Counter::new(21)),
                memory_pages: Some(culprit_model::Counter::new(30)),
            },
            latest: Some(MssqlSessionReadPoint {
                query_ordinal: 9,
                cpu_ms: Some(culprit_model::Counter::new(17)),
                reads: Some(culprit_model::Counter::new(9_007_199_254_740_997)),
                logical_reads: Some(culprit_model::Counter::new(9_223_372_036_854_775_807)),
                dirty_marks: Some(culprit_model::Counter::new(24)),
                memory_pages: Some(culprit_model::Counter::new(20)),
            }),
        })),
    })
}
fn source(work: &NativeSessionReadWork) -> CollectionDescription {
    let crate::telemetry::NativeSessionReadWork::Engine(crate::facts::EngineFact::Mssql(
        crate::facts::MssqlFact::MssqlSessionReadWork(work),
    )) = work
    else {
        unreachable!()
    };
    let interval = work.interval.as_ref().unwrap();
    CollectionDescription {
        target: interval.context.target.clone(),
        partition: interval.context.partition.clone(),
        source: "native-source-control".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation)),
            observed_from: interval.context.observed_from.clone(),
            observed_until: interval.context.observed_until.clone(),
            records: 0,
            sources: vec![StateSourceCoverage::observed("native-source-control".into(), 0, true)],
        }),
    }
}
fn observed(summary: &NativeSessionReadSummary) -> &NativeSessionIntervalSummary {
    let NativeSessionReadSummary { interval: Some(interval), .. } = summary else { panic!() };
    interval
}

#[test]
fn exact_session_deltas_keep_large_native_counts_and_decreasing_memory_as_a_gauge() {
    let work = work();
    assert!(work.is_valid());
    let summary = work.summary(Some(&source(&work))).unwrap();
    let NativeSessionReadSummary { state, binding, .. } = &summary;
    assert_eq!(*state, NativeReadWorkState::Settled);
    assert_eq!(*binding, NativeReadOwnerBinding::Matched);
    let interval = observed(&summary);
    assert_eq!(interval.cpu_ms, Some(culprit_model::Counter::new(5)));
    assert_eq!(interval.reads, Some(culprit_model::Counter::new(4)));
    assert_eq!(interval.logical_reads, Some(culprit_model::Counter::new(4)));
    assert_eq!(interval.dirty_marks, Some(culprit_model::Counter::new(3)));
    assert_eq!(interval.memory_pages_initial, Some(culprit_model::Counter::new(30)));
    assert_eq!(interval.memory_pages_latest, Some(culprit_model::Counter::new(20)));
    assert_eq!(interval.first_query_ordinal, 3);
    assert_eq!(interval.last_query_ordinal, Some(9));
}

#[test]
fn an_initial_zero_dispatch_boundary_can_cover_the_whole_source_but_no_dispatch_cannot_settle() {
    let mut native = work();
    let crate::telemetry::NativeSessionReadWork::Engine(crate::facts::EngineFact::Mssql(
        crate::facts::MssqlFact::MssqlSessionReadWork(body),
    )) = &mut native
    else {
        unreachable!()
    };
    body.interval.as_mut().unwrap().initial.query_ordinal = 0;
    assert!(native.is_valid());
    let summary = native.summary(Some(&source(&native))).unwrap();
    assert_eq!(observed(&summary).first_query_ordinal, 0);
    assert_eq!(observed(&summary).last_query_ordinal, Some(9));
    assert_eq!(observed(&summary).cpu_ms, Some(culprit_model::Counter::new(5)));

    let crate::telemetry::NativeSessionReadWork::Engine(crate::facts::EngineFact::Mssql(
        crate::facts::MssqlFact::MssqlSessionReadWork(body),
    )) = &mut native
    else {
        unreachable!()
    };
    body.interval.as_mut().unwrap().latest.as_mut().unwrap().query_ordinal = 0;
    assert!(!native.is_valid(), "a final zero boundary proves no original dispatch");
    assert!(native.summary(None).is_err());
}

#[test]
fn public_summary_retains_an_opaque_original_proof_receipt_and_no_private_identity_or_preview_bytes() {
    let native = work();
    let raw = serde_json::to_value(&native).unwrap();
    let NativeSessionReadSummary { reference, .. } = native.summary(Some(&source(&native))).unwrap();
    assert_eq!(reference, digest(&serde_json::to_vec(&native).unwrap()));
    let text = "authorization=private-source-template-canary";
    let metrics = ReadWorkMetrics {
        connection_work: None,
        active_tasks: 0,
        untracked_tasks: 0,
        measured_loads: Default::default(),
        templates: vec![ReadQueryMetrics {
            template_id: digest(b"template"),
            statement: DefinitionPayload::Available {
                text: text.into(),
                sha256: culprit_model::Digest::sha256(text.as_bytes()),
                redaction_version: REDACTION_VERSION,
                recompile_on_execution: None,
                is_cut: false,
            },
            completed_tasks: 1,
            failures: 0,
            timeouts: 0,
            cancellations: 0,
            unconfirmed_cancellations: 0,
            stop_causes: vec![],
            rows_decoded: culprit_model::Counter::new(1),
            charged_value_bytes: culprit_model::Counter::new(9_007_199_254_740_993),
            client_elapsed_ms: 2.0,
            slowest: None,
        }],
        native_session_work: Some(Box::new(native.clone())),
    };
    let projected = metrics.summary(Some(&source(&native))).unwrap();
    let public = serde_json::to_string(&projected).unwrap();
    for private in [
        "private-native-cost-db-canary",
        "owned.invalid",
        "owned-machine",
        "owned-instance",
        "owned-process-epoch",
        "2020-01-01T10:00:00.0030000",
        "authorization=",
        "private-source-template-canary",
    ] {
        assert!(!public.contains(private), "{private}");
    }
    assert_eq!(serde_json::to_value(&native).unwrap(), raw, "projection cannot mask or re-sign the private proof");
    assert!(public.contains(&reference));
    assert!(public.contains("9007199254740993"));
    assert!(
        serde_json::from_str::<ReadWorkMetrics>(&public).is_err(),
        "a public projection is not the original private measurement"
    );
}

#[test]
fn provisional_and_unconfirmed_source_work_never_exposes_native_deltas() {
    for settlement in [NativeReadSettlement::Pending, NativeReadSettlement::Unconfirmed] {
        let mut native = work();
        let crate::telemetry::NativeSessionReadWork::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlSessionReadWork(body),
        )) = &mut native
        else {
            unreachable!()
        };
        body.settlement = settlement;
        let summary = native.summary(Some(&source(&native))).unwrap();
        let interval = observed(&summary);
        assert!(interval.cpu_ms.is_none() && interval.reads.is_none() && interval.memory_pages_latest.is_none());
        let NativeSessionReadSummary { state, .. } = summary;
        assert_eq!(
            state,
            if settlement == NativeReadSettlement::Pending {
                NativeReadWorkState::Observing
            } else {
                NativeReadWorkState::Unavailable
            }
        );
        assert_eq!(native.has_unconfirmed_work(), settlement == NativeReadSettlement::Unconfirmed);
    }
}

#[test]
fn source_poison_and_unconfirmed_shutdown_remain_independent_and_do_not_heal() {
    let mut native = work();
    let crate::telemetry::NativeSessionReadWork::Engine(crate::facts::EngineFact::Mssql(
        crate::facts::MssqlFact::MssqlSessionReadWork(body),
    )) = &mut native
    else {
        unreachable!()
    };
    body.issue = Some(NativeReadWorkIssue::SourceChanged);
    body.settlement = NativeReadSettlement::Unconfirmed;
    let summary = native.summary(Some(&source(&native))).unwrap();
    let NativeSessionReadSummary { issue, settlement, state, .. } = &summary;
    assert_eq!(*issue, Some(NativeReadWorkIssue::SourceChanged));
    assert_eq!(*settlement, NativeReadSettlement::Unconfirmed);
    assert_eq!(*state, NativeReadWorkState::Unavailable);
    assert!(observed(&summary).cpu_ms.is_none());
}

#[test]
fn a_missing_original_counter_is_unknown_even_when_the_final_counter_is_recorded() {
    let mut native = work();
    let crate::telemetry::NativeSessionReadWork::Engine(crate::facts::EngineFact::Mssql(
        crate::facts::MssqlFact::MssqlSessionReadWork(body),
    )) = &mut native
    else {
        unreachable!()
    };
    body.interval.as_mut().unwrap().initial.cpu_ms = None;
    let summary = native.summary(Some(&source(&native))).unwrap();
    assert!(observed(&summary).cpu_ms.is_none());
    assert_eq!(observed(&summary).reads, Some(culprit_model::Counter::new(4)));
}

#[test]
fn a_counter_decrease_must_be_explicit_and_never_wraps_into_a_positive_delta() {
    let mut native = work();
    let crate::telemetry::NativeSessionReadWork::Engine(crate::facts::EngineFact::Mssql(
        crate::facts::MssqlFact::MssqlSessionReadWork(body),
    )) = &mut native
    else {
        unreachable!()
    };
    body.interval.as_mut().unwrap().latest.as_mut().unwrap().cpu_ms = Some(culprit_model::Counter::new(1));
    assert!(!native.is_valid());
    let crate::telemetry::NativeSessionReadWork::Engine(crate::facts::EngineFact::Mssql(
        crate::facts::MssqlFact::MssqlSessionReadWork(body),
    )) = &mut native
    else {
        unreachable!()
    };
    body.issue = Some(NativeReadWorkIssue::CounterDecreased);
    assert!(native.is_valid());
    let summary = native.summary(Some(&source(&native))).unwrap();
    assert!(observed(&summary).cpu_ms.is_none());
}

#[test]
fn logical_or_unknown_dataset_mapping_does_not_become_a_false_session_owner_conflict() {
    let native = work();
    let mut original = source(&native);
    original.partition = SourcePartition::Target;
    let summary = native.summary(Some(&original)).unwrap();
    let NativeSessionReadSummary { binding, state, .. } = &summary;
    assert_eq!(*binding, NativeReadOwnerBinding::Unverified);
    assert_eq!(*state, NativeReadWorkState::Settled);
    assert_eq!(observed(&summary).cpu_ms, Some(culprit_model::Counter::new(5)));
}

#[test]
fn shared_dataset_and_application_database_session_remain_separate_scopes() {
    let native = work();
    let mut original = source(&native);
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &original.partition else { panic!() };
    original.target = CollectionTarget::Shared(member.clone());
    let summary = native.summary(Some(&original)).unwrap();
    let NativeSessionReadSummary { binding, state, .. } = &summary;
    assert_eq!(*binding, NativeReadOwnerBinding::Unverified);
    assert_eq!(*state, NativeReadWorkState::Settled);
    assert_eq!(observed(&summary).cpu_ms, Some(culprit_model::Counter::new(5)));
}

#[test]
fn known_foreign_member_or_same_scope_epoch_withholds_native_values_without_rewriting_proof() {
    for field in ["member", "epoch", "engine"] {
        let native = work();
        let mut original = source(&native);
        match field {
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut original.partition else {
                    panic!()
                };
                member.native.id = "other-native-reader".into();
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut original.partition else { panic!() };
                *epoch = Some("other-process".into());
            }
            "engine" => {
                let CollectionTarget::Database(database) = &mut original.target else { panic!() };
                database.engine = culprit_portable_roster::engine_ids::POSTGRES;
            }
            _ => unreachable!(),
        }
        let summary = native.summary(Some(&original)).unwrap();
        let NativeSessionReadSummary { binding, state, .. } = &summary;
        assert_eq!(*binding, NativeReadOwnerBinding::Contradictory, "{field}");
        assert_eq!(*state, NativeReadWorkState::Unavailable);
        assert!(observed(&summary).cpu_ms.is_none());
        assert!(native.is_valid());
    }
}

#[test]
fn counters_beyond_their_native_type_and_impossible_identities_are_refused() {
    for field in ["cpu", "memory", "reads", "ordinal", "session", "login", "generation"] {
        let mut native = work();
        let crate::telemetry::NativeSessionReadWork::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlSessionReadWork(body),
        )) = &mut native
        else {
            unreachable!()
        };
        let interval = body.interval.as_mut().unwrap();
        match field {
            "cpu" => interval.initial.cpu_ms = Some(culprit_model::Counter::new(i32::MAX as u64 + 1)),
            "memory" => interval.initial.memory_pages = Some(culprit_model::Counter::new(i32::MAX as u64 + 1)),
            "reads" => interval.initial.reads = Some(culprit_model::Counter::new(i64::MAX as u64 + 1)),
            "ordinal" => {
                interval.initial.query_ordinal = 0;
                interval.latest.as_mut().unwrap().query_ordinal = 0;
            }
            "session" => interval.session.id = "0".into(),
            "login" => interval.session.generation = "1900-01-01T00:00:00.0000000".into(),
            "generation" => interval.reader_generation = "0".into(),
            _ => unreachable!(),
        }
        assert!(!native.is_valid(), "{field}");
        assert!(native.summary(None).is_err());
    }
}

#[test]
fn a_session_proof_requires_its_connected_database_context_independent_of_any_shared_dataset() {
    let mut native = work();
    let crate::telemetry::NativeSessionReadWork::Engine(crate::facts::EngineFact::Mssql(
        crate::facts::MssqlFact::MssqlSessionReadWork(body),
    )) = &mut native
    else {
        unreachable!()
    };
    let interval = body.interval.as_mut().unwrap();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &interval.context.partition else { panic!() };
    interval.context.target = CollectionTarget::Shared(member.clone());
    assert!(
        interval.context.is_valid(),
        "the shared resource is valid independently, but is not the connected-session database"
    );
    assert!(!native.is_valid());
    assert!(native.summary(None).is_err());
}

#[test]
fn curated_native_summary_replays_only_its_closed_numeric_shape_and_cannot_restore_a_private_native_owner() {
    let raw = work();
    let summary = raw.summary(Some(&source(&raw))).unwrap();
    assert!(summary.is_valid());
    let value = serde_json::to_value(&summary).unwrap();
    let replay: NativeSessionReadSummary = serde_json::from_value(value.clone()).unwrap();
    assert!(replay.is_valid());
    assert_eq!(summary, replay);
    for mutation in ["reference", "state", "raw-owner", "interval-clock", "ordinal", "wide-counter", "missing"] {
        let mut value = value.clone();
        match mutation {
            "reference" => value["reference"] = serde_json::json!("not-a-digest"),
            "state" => value["state"] = serde_json::json!("observing"),
            "raw-owner" => value["interval"]["context"] = serde_json::json!({"host":"private"}),
            "interval-clock" => value["interval"]["observed_until"] = serde_json::json!("invalid"),
            "ordinal" => value["interval"]["last_query_ordinal"] = serde_json::json!(0),
            "wide-counter" => value["interval"]["cpu_ms"] = serde_json::json!("2147483648"),
            _ => {
                value["interval"].as_object_mut().unwrap().remove("reads");
            }
        }
        assert!(
            serde_json::from_value::<NativeSessionReadSummary>(value).map_or(true, |value| !value.is_valid()),
            "{mutation}"
        );
    }
}

#[test]
fn session_role_is_checked_only_after_the_original_member_and_partition_match() {
    let recording = work();
    let interval = recording.session_work().unwrap().interval.as_deref().unwrap();
    let source = source(&recording);
    let read = SessionReadSource { target: &source.target, partition: &source.partition };
    assert_eq!(interval.binding(Some(read), || interval.context.database_writable), NativeReadOwnerBinding::Matched,);
    let read = SessionReadSource { target: &source.target, partition: &source.partition };
    let contrary_role = interval.context.database_writable.map(|role| !role);
    assert_eq!(interval.binding(Some(read), || contrary_role), NativeReadOwnerBinding::Contradictory);
    let mut foreign_target = source.target.clone();
    let CollectionTarget::Database(database) = &mut foreign_target else { unreachable!() };
    database.engine = culprit_portable_roster::engine_ids::POSTGRES;
    let read = SessionReadSource { target: &foreign_target, partition: &source.partition };
    assert_eq!(
        interval.binding(Some(read), || panic!("a foreign source cannot establish the native request role")),
        NativeReadOwnerBinding::Contradictory,
    );
}

#[test]
fn scheduler_only_charges_deltas_from_a_quiescent_matching_native_owner() {
    use culprit_protocol::read_metrics::ReadCost;

    let mut native = work();
    let owner = native.session_work().unwrap().interval.as_ref().unwrap().context.clone();
    let recorded = |work: &NativeSessionReadWork, owner: &culprit_protocol::NativeReadContext| {
        let mut cost = ReadCost { statements: 7, bytes: Some(512), ..Default::default() };
        work.session_work().unwrap().charge(owner, &mut cost);
        assert_eq!((cost.statements, cost.bytes), (7, Some(512)));
        (cost.cpu_ms, cost.logical_reads)
    };
    assert_eq!(recorded(&native, &owner), (Some(5), Some(4)));
    let mut changed = owner.clone();
    changed.database_writable = owner.database_writable.map(|role| !role);
    assert_eq!(recorded(&native, &changed), (None, None));
    changed.partition = SourcePartition::Target;
    assert_eq!(recorded(&native, &changed), (None, None));
    native.session_work_mut().unwrap().settlement = NativeReadSettlement::Unconfirmed;
    assert_eq!(recorded(&native, &owner), (None, None));
    let body = native.session_work_mut().unwrap();
    body.settlement = NativeReadSettlement::Quiescent;
    body.interval.as_mut().unwrap().latest.as_mut().unwrap().cpu_ms = Some(culprit_model::Counter::new(1));
    assert_eq!(recorded(&native, &owner), (None, None));
}
