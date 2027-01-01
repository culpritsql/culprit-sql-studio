use crate::telemetry::NativeDataset;
use crate::telemetry::{
    CollectionDescription, DiagnosticEpisode, DiagnosticOriginalRow, ExportedRecord, HeavyStatementEvidence,
    MssqlAnswer, MssqlPrerequisite, RuntimeMeasurement, SnapshotCaptureHeader, SnapshotDataset, SourceObservation,
    SourceReadAnswer, SourceReadExecutionScope, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion,
    SourceReadStage, SourceReadStageState, StateSnapshotDescription, TelemetryRecord,
};
use crate::test_support::{failing_hour, unpartitioned};
use culprit_model::Counter;
use culprit_model::error::Result;
use culprit_model::{
    CaptureIdentity, CaptureRevision, NativeIdentity, NativePlanIdentity, NativeQueryIdentity, SourceContinuity,
    StateSourceCoverage, TelemetryInterval,
};
use culprit_model::{
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    runtime_measurement::{NativeDefinitionReference, NativeMeasurementKey, StatementReferences},
    workload::StatementOrigin,
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::query_store::compilation::{
    MssqlCompilationTimings, MssqlQueryCompilation, baseline::MAX_QUERY_COMPILATION_OBSERVATIONS,
};
use culprit_mssql::source_read::query_compilation::{
    QueryCompilationAnswer, QueryCompilationGap, QueryCompilationSelection,
};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::query_definitions::NativeDefinitionIdentity;
use culprit_protocol::{
    CollectionTarget, DiagnosisRefusal, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeRecordIdentity,
    QueryIdGeneration, SourcePartition,
};
use culprit_protocol::{QueryHistoryDescription, QueryHistoryPopulationBinding, SourceReadHeader};

struct Originals {
    original_source: CollectionDescription,
    original: ExportedRecord,
    focus: SourceReadFocus,
    source: CollectionDescription,
    capture: DiagnosticCaptureRef,
    rows: Vec<(DiagnosticEvidenceRef, ExportedRecord)>,
}
impl Originals {
    fn answer(&self) -> Result<QueryCompilationAnswer> {
        let SourceReadAnswer::Mssql(MssqlAnswer::QueryCompilation(answer)) = self.focus.answer_from_originals(
            &self.original_source,
            &self.original,
            &self.source,
            &self.capture,
            &self.rows.iter().map(|(reference, row)| (reference, row)).collect::<Vec<_>>(),
        )?
        else {
            panic!("expected QueryCompilation")
        };
        Ok(*answer)
    }
    fn replace_points(&mut self, points: Vec<MssqlQueryCompilation>, complete: bool) {
        let roster = culprit_portable_roster::builtin_roster();
        let SourceObservation::Snapshot { snapshot, .. } = &mut self.source.observation else { panic!() };
        snapshot.records = points.len() as u32;
        snapshot.sources = vec![StateSourceCoverage::observed(
            culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id.into(),
            points.len() as u32,
            complete,
        )];
        self.rows = points
            .into_iter()
            .enumerate()
            .map(|(ordinal, point)| {
                let row = ExportedRecord::new_in(
                    &self.source,
                    &self.capture.capture,
                    TelemetryRecord::Operational(crate::Observation::sample(
                        culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id,
                        point.key().unwrap(),
                        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                            crate::facts::MssqlFact::MssqlQueryCompilation(Box::new(point)),
                        )),
                    )),
                    crate::test_support::engine(&roster, &self.source.target.engine()),
                )
                .unwrap();
                (
                    DiagnosticEvidenceRef::from_export(
                        &self.source,
                        &self.capture.manifest_sha256,
                        &row,
                        ordinal as u32,
                    )
                    .unwrap(),
                    row,
                )
            })
            .filter(|(_, row)| self.focus.retains_result_record(&row.record))
            .collect();
    }
}
/// The incident that opens because its query failed in this hour.
fn incident(values: &Originals) -> DiagnosticEpisode {
    let (hour, ledger) = failing_hour(query());
    let input = values.focus.basis.capture_ref();
    let row = DiagnosticOriginalRow { reference: &values.focus.basis, record: &values.original.record };
    let evidence = HeavyStatementEvidence::new(&values.original_source, &input, &[row], &hour).unwrap();
    let update = evidence.observe(None, &ledger, "2020-01-01T12:00:01.000000000Z").unwrap().unwrap();
    let [episode] = update.checkpoint.episodes.as_slice() else { panic!("one incident") };
    episode.clone()
}

fn query() -> NativeQueryIdentity {
    NativeQueryIdentity {
        query_id: "3".into(),
        qualifiers: [
            ("context_settings_id".into(), "5".into()),
            ("object_id".into(), "0".into()),
            ("query_hash".into(), "0123456789ABCDEF".into()),
            ("initial_compile_at".into(), "2020-01-01T10:00:00.000000000Z".into()),
        ]
        .into(),
    }
}
fn point() -> MssqlQueryCompilation {
    MssqlQueryCompilation {
        query_ids: culprit_protocol::QueryIdGeneration::InTarget,
        identity: query(),
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        origin: StatementOrigin::Application,
        last_compile_at: "2020-01-01T11:00:00.000000000Z".into(),
        compilations: Counter::new(9_007_199_254_740_993),
        average_duration_us: 123.5,
        timings: MssqlCompilationTimings::default(),
        memory: None,
        seconds_since_first_compile: 7203,
        reset: culprit_model::time::ResetMarker::Unknown,
    }
}
fn originals() -> Originals {
    originals_for(query())
}

fn originals_for(nomination: NativeQueryIdentity) -> Originals {
    let roster = culprit_portable_roster::builtin_roster();
    let mut context = crate::telemetry::native_read_context::tests::read_context();
    let CollectionTarget::Database(database) = &mut context.target else { panic!() };
    database.incarnation = Some("owned-native-logical-database".into());
    let interval = TelemetryInterval {
        native_id: "8".into(),
        from: "2020-01-01T11:00:00.000000000Z".into(),
        until: "2020-01-01T12:00:00.000000000Z".into(),
    };
    let original_source = CollectionDescription {
        target: context.target.clone(),
        partition: SourcePartition::Target,
        source: culprit_mssql::read_sources::query_store::QUERY_STORE.id.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::QueryHistory(QueryHistoryDescription {
            interval,
            recording: culprit_protocol::IntervalRecording::Throughout,
            query_ids: culprit_protocol::QueryIdGeneration::InTarget,
            acquisition_owner: Some(Box::new(context.clone())),
            population_catalog: Some(unpartitioned()),
            population_binding: QueryHistoryPopulationBinding::Unpartitioned,
            waits: None,
            unlisted: vec![],
            dimensions: Default::default(),
            native_properties: Default::default(),
        }),
    };
    let query = query();
    let plan = NativePlanIdentity {
        plan_id: "7".into(),
        query: query.clone(),
        qualifiers: [("initial_compile_at".into(), "2020-01-01T10:00:01.000000000Z".into())].into(),
    };
    let references = StatementReferences {
        query: Some(NativeDefinitionReference {
            native: query.native(),
            definition_id: Some(query.definition_id(&original_source).unwrap()),
        }),
        plan: Some(NativeDefinitionReference {
            native: plan.native(),
            definition_id: Some(plan.definition_id(&original_source).unwrap()),
        }),
    };
    let native = NativeIdentity::new("101").qualified("plan_id", "7").qualified("execution_type", "4");
    let mut cohort = native.clone();
    cohort.id = "query-store-execution-population".into();
    cohort.qualifiers.remove("plan_id");
    let capture = CaptureIdentity {
        observation_id: "owned-original-history".into(),
        revision: Some(CaptureRevision {
            outbox_id: "owned-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let original = ExportedRecord::new_in(
        &original_source,
        &capture,
        TelemetryRecord::QueryRuntime(RuntimeMeasurement {
            key: NativeMeasurementKey { native, references, cohort: Some(cohort) },
            executions: Counter::new(5),
            metrics: vec![],
            page_server_reads: None,
            is_forced: None,
            first_execution_at: None,
            last_execution_at: None,
        }),
        crate::test_support::engine(&roster, &original_source.target.engine()),
    )
    .unwrap();
    let basis =
        DiagnosticEvidenceRef::from_export(&original_source, &digest(b"original-history-manifest"), &original, 0)
            .unwrap();
    let focus = SourceReadFocus {
        basis: Box::new(basis),
        target: original_source.target.clone(),
        question: SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory),
        prerequisite: SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedQueryHistoryFailure {
            query: nomination,
            query_ids: QueryIdGeneration::InTarget,
        }),
    };
    context.observed_from = "2020-01-01T12:00:02.000000000Z".into();
    context.observed_until = "2020-01-01T12:00:03.000000000Z".into();
    let source = CollectionDescription {
        target: original_source.target.clone(),
        partition: SourcePartition::Target,
        source: "query-compilation-state".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::source_read(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation)),
                records: 0,
                observed_from: context.observed_from.clone(),
                observed_until: context.observed_until.clone(),
                sources: vec![StateSourceCoverage::collected(
                    culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id.into(),
                    0,
                )],
            },
            SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory),
            focus.key().unwrap(),
            Box::new(context),
        ),
    };
    let capture = DiagnosticCaptureRef {
        capture: CaptureIdentity { observation_id: "owned-compilation-answer".into(), revision: capture.revision },
        manifest_sha256: digest(b"compilation-manifest").into(),
        source_scope_id: source.captured_range().unwrap().scope_id,
    };
    let mut values = Originals { original_source, original, focus, source, capture, rows: vec![] };
    values.replace_points(vec![point()], true);
    values
}

#[test]
fn exact_query_incarnation_keeps_original_plan_population_and_independent_lifetime_totals_without_cause() {
    let values = originals();
    let answer = values.answer().unwrap();
    assert!(answer.is_valid());
    assert_eq!(answer.execution_type, 4);
    assert_eq!(answer.original_interval.native_id, "8");
    assert_eq!(answer.plan.plan_id, "7");
    assert_eq!(answer.unresolved, QueryCompilationGap::ALL);
    let QueryCompilationSelection::Observed { observation, counters } = &answer.selection else { panic!() };
    assert_eq!(observation.as_ref(), &values.rows[0].0);
    assert_eq!(counters.compilations, Counter::new(9_007_199_254_740_993));
    assert_eq!(counters.average_duration_us, 123.5);
    assert_eq!(counters.reset, culprit_model::time::ResetMarker::Unknown);
    assert_eq!(answer.references().count(), 2);
    let wire = serde_json::to_value(&answer).unwrap();
    assert!(wire.get("harmful_reuse").is_none());
    assert!(wire.get("statement").is_none());
    assert_eq!(serde_json::from_value::<QueryCompilationAnswer>(wire).unwrap(), answer);
}
#[test]
fn an_equivalent_compile_instant_selects_the_candidate_without_rewriting_the_original_identity() {
    let mut nominee = query();
    nominee.qualifiers.insert("initial_compile_at".into(), "2020-01-01T12:00:00+02:00".into());
    let originals = originals_for(nominee);
    let answer = originals.answer().unwrap();
    assert_eq!(answer.query, query());
    assert_eq!(answer.plan.query, answer.query);
    assert!(matches!(answer.selection, QueryCompilationSelection::Observed { .. }));
    let stored = SourceReadAnswer::Mssql(MssqlAnswer::QueryCompilation(Box::new(answer)));
    assert!(stored.matches_focus(&originals.focus));
}

#[test]
fn a_compilation_lookup_cannot_claim_the_scope_of_its_runtime_basis() {
    let mut answer = originals().answer().unwrap();
    assert!(answer.is_valid());
    let QueryCompilationSelection::Observed { observation, .. } = &mut answer.selection else { panic!() };
    answer.result.source_scope_id = answer.basis.source_scope_id.clone();
    observation.source_scope_id = answer.result.source_scope_id.clone();
    assert!(observation.is_valid() && observation.belongs_to(&answer.result));
    assert_ne!(answer.result.capture, answer.basis.capture);
    assert!(!answer.is_valid());
}

#[test]
fn detached_compilation_answers_stay_with_their_failed_runtime_population_and_original_query() {
    let values = originals();
    let answer = values.answer().unwrap();
    assert!(answer.is_valid());
    for (field, replacement) in [("plan_id", "8"), ("execution_type", "3"), ("replica_group_id", "7")] {
        let mut changed = answer.clone();
        let culprit_protocol::NativeRecordIdentity::Runtime(native) = &mut changed.basis.native_key else { panic!() };
        native.qualifiers.insert(field.into(), replacement.into());
        assert!(changed.basis.is_valid());
        assert!(!changed.is_valid(), "{field}");
    }
    let mut changed = answer.clone();
    changed.original_references.plan.as_mut().unwrap().definition_id = Some("unbound".into());
    assert!(!changed.is_valid());
    let mut changed = answer.clone();
    changed.cohort.id = "different-population".into();
    assert!(!changed.is_valid());
    let mut changed = answer.clone();
    changed.cohort.qualifiers.insert("plan_id".into(), answer.plan.plan_id.clone());
    assert!(!changed.is_valid());
    let mut changed = answer.clone();
    let QueryCompilationSelection::Observed { observation, .. } = &mut changed.selection else { panic!() };
    observation.row_ordinal = MAX_QUERY_COMPILATION_OBSERVATIONS as u32;
    assert!(!changed.is_valid());

    let saved = SourceReadAnswer::Mssql(MssqlAnswer::QueryCompilation(Box::new(answer)));
    assert!(saved.matches_focus(&values.focus));
    let mut forged = values.focus;
    let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedQueryHistoryFailure { query, .. }) =
        &mut forged.prerequisite
    else {
        panic!()
    };
    query.qualifiers.insert("context_settings_id".into(), "6".into());
    assert!(forged.is_valid());
    assert!(!saved.matches_focus(&forged));
}

#[test]
fn native_compilation_selection_bounds_the_complete_roster_before_filtering() {
    let values = originals();
    let select = |capture: &DiagnosticCaptureRef, records| {
        QueryCompilationSelection::from_candidates(&query(), capture, records, std::iter::empty())
    };
    let limit = MAX_QUERY_COMPILATION_OBSERVATIONS as u32;
    assert_eq!(select(&values.capture, limit).unwrap(), QueryCompilationSelection::NotObserved);
    assert!(select(&values.capture, limit + 1).is_err());
    let mut invalid = values.capture;
    invalid.manifest_sha256 = Default::default();
    assert!(select(&invalid, 0).is_err());
}

/// Whoever reads that a check failed also reads its rule, and this one says what was wrong with the answer.
#[test]
fn a_compilation_of_another_source_is_refused_under_a_rule_that_says_so() {
    let values = originals();
    let point = point();
    let (own, _) = &values.rows[0];
    let mut foreign = own.clone();
    foreign.native_key =
        NativeRecordIdentity::Operational { source: "foreign-native-profile".into(), key: point.key().unwrap() };
    let select = |reference| {
        let candidates = std::iter::once(Ok((reference, &point)));
        QueryCompilationSelection::from_candidates(&query(), &values.capture, 1, candidates)
    };
    assert!(matches!(select(own).unwrap(), QueryCompilationSelection::Observed { .. }));
    let rule = DiagnosisRefusal::rule_of(&select(&foreign).unwrap_err());
    assert_eq!(rule.as_deref(), Some("source_read.query_compilation.row_of_another_source"));
}

#[test]
fn reused_query_number_and_changed_context_hash_object_or_initial_compile_never_replace_original() {
    for (qualifier, replacement) in [
        ("initial_compile_at", "2020-01-01T12:00:02.000000000Z"),
        ("context_settings_id", "6"),
        ("object_id", "1999"),
        ("query_hash", "FEDCBA9876543210"),
    ] {
        let mut values = originals();
        let mut changed = point();
        changed.identity.qualifiers.insert(qualifier.into(), replacement.into());
        values.replace_points(vec![changed], true);
        assert_eq!(values.answer().unwrap().selection, QueryCompilationSelection::IncarnationChanged, "{qualifier}");
    }
    let mut values = originals();
    let mut unrelated = point();
    unrelated.identity.query_id = "99".into();
    values.replace_points(vec![unrelated], true);
    assert_eq!(values.answer().unwrap().selection, QueryCompilationSelection::NotObserved);
}
#[test]
fn selected_row_keeps_original_position_and_ambiguous_native_query_candidates_refuse() {
    let mut values = originals();
    let mut other = point();
    other.identity.query_id = "2".into();
    values.replace_points(vec![other, point()], true);
    let QueryCompilationSelection::Observed { observation, .. } = values.answer().unwrap().selection else { panic!() };
    assert_eq!(observation.row_ordinal, 1);
    values.rows[0].0.row_ordinal = 2;
    assert!(values.answer().is_err());
    let mut values = originals();
    values.replace_points(vec![point(), point()], true);
    assert!(values.answer().is_err(), "ambiguous complete rosters yield no plausible survivor");
    let mut values = originals();
    let SourceObservation::Snapshot { snapshot, .. } = &mut values.source.observation else { panic!() };
    snapshot.records = MAX_QUERY_COMPILATION_OBSERVATIONS as u32 + 1;
    snapshot.sources = vec![StateSourceCoverage::collected(
        culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id.into(),
        snapshot.records,
    )];
    assert!(values.answer().is_err(), "filtering cannot widen the complete native roster ceiling");
}
#[test]
fn partial_empty_and_unavailable_sources_retain_unknowns_instead_of_false_recovery_or_healthy_zero() {
    let mut values = originals();
    values.replace_points(vec![point()], false);
    let answer = values.answer().unwrap();
    assert_eq!(answer.source_state, culprit_model::coverage::SourceState::Partial);
    assert!(matches!(answer.selection, QueryCompilationSelection::Observed { .. }));
    values.replace_points(vec![], true);
    let answer = values.answer().unwrap();
    assert_eq!(answer.source_state, culprit_model::coverage::SourceState::Empty);
    assert_eq!(answer.selection, QueryCompilationSelection::NotObserved);
    let SourceObservation::Snapshot { snapshot, .. } = &mut values.source.observation else { panic!() };
    snapshot.sources = vec![StateSourceCoverage::unavailable(
        culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id.into(),
        culprit_model::error::ErrorCode::PermissionDenied,
        None,
    )];
    let answer = values.answer().unwrap();
    assert_eq!(answer.source_state, culprit_model::coverage::SourceState::Unavailable);
    assert_eq!(answer.selection, QueryCompilationSelection::NotObserved);
    assert_eq!(answer.unresolved, QueryCompilationGap::ALL);
}
#[test]
fn missing_namespace_acquisition_owner_process_or_role_withholds_current_read_authority() {
    for missing in ["namespace", "owner", "process", "role"] {
        let mut values = originals();
        match missing {
            "namespace" => {
                let CollectionTarget::Database(db) = &mut values.original_source.target else { panic!() };
                db.incarnation = None;
            }
            _ => {
                let SourceObservation::QueryHistory(history) = &mut values.original_source.observation else {
                    panic!()
                };
                match missing {
                    "owner" => history.acquisition_owner = None,
                    "role" => history.acquisition_owner.as_mut().unwrap().database_writable = None,
                    _ => {
                        let SourcePartition::InstanceLocal { epoch, .. } =
                            &mut history.acquisition_owner.as_mut().unwrap().partition
                        else {
                            panic!()
                        };
                        *epoch = None;
                    }
                }
            }
        }
        assert!(values.answer().is_err(), "{missing}");
    }
}
#[test]
fn foreign_or_changed_native_read_owner_and_backward_bounds_cannot_answer_original_namespace() {
    for changed in ["database", "process", "role", "clock"] {
        let mut values = originals();
        let SourceObservation::Snapshot {
            header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { execution, .. })),
            ..
        } = &mut values.source.observation
        else {
            panic!()
        };
        match changed {
            "database" => {
                let CollectionTarget::Database(db) = &mut execution.target else { panic!() };
                db.incarnation = Some("foreign-db".into());
            }
            "process" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut execution.partition else { panic!() };
                *epoch = Some("replacement-process".into());
            }
            "role" => execution.database_writable = Some(false),
            _ => {
                execution.observed_from = "2020-01-01T11:59:59.000000000Z".into();
            }
        }
        assert!(values.answer().is_err(), "{changed}");
    }
}
#[test]
fn a_valid_native_row_does_not_authorize_an_altered_export_envelope() {
    let values = originals();
    let (reference, row) = &values.rows[0];
    reference.validate_export(&values.source, row).unwrap();
    for field in ["format", "representation", "capture", "batch", "record"] {
        let mut changed = row.clone();
        match field {
            "format" => changed.format_version += 1,
            "representation" => changed.representation_version += 1,
            "capture" => changed.capture.observation_id.push_str("-other"),
            "batch" => changed.batch_id = digest(b"other-batch"),
            "record" => changed.record_id = Some(digest(b"other-record").into()),
            _ => unreachable!(),
        }
        assert_eq!(changed.record, row.record);
        assert!(reference.validate_export(&values.source, &changed).is_err(), "{field}");
    }
}

#[test]
fn answer_requires_original_receipts_and_cannot_drop_competing_evidence_or_relabel_counters() {
    let mut values = originals();
    values.rows[0].1.batch_id = digest(b"other-batch");
    assert!(values.answer().is_err());
    let mut values = originals();
    values.rows[0].0.payload_sha256 = digest(b"other-content").into();
    assert!(values.answer().is_err());
    let mut answer = originals().answer().unwrap();
    answer.unresolved.pop();
    assert!(!answer.is_valid());
    let mut answer = originals().answer().unwrap();
    let QueryCompilationSelection::Observed { counters, .. } = &mut answer.selection else { panic!() };
    counters.identity.qualifiers.insert("initial_compile_at".into(), "2020-01-01T10:01:00.000000000Z".into());
    assert!(!answer.is_valid());
}

#[test]
fn only_a_row_with_failed_runs_of_the_same_query_starts_the_question() {
    let values = originals();
    let SourceReadFocus { basis, target, prerequisite, .. } = &values.focus;
    let starts = |row| prerequisite.matches_original((basis, target), &values.original_source, &row);
    let saved = serde_json::to_vec(&values.original.record).unwrap();
    let TelemetryRecord::QueryRuntime(row) = serde_json::from_slice(&saved).unwrap() else { panic!() };
    assert!(starts(TelemetryRecord::QueryRuntime(row.clone())));
    let mut never_ran = row.clone();
    never_ran.executions = Counter::new(0);
    assert!(!starts(TelemetryRecord::QueryRuntime(never_ran)));
    let mut other_plan = row.clone();
    other_plan.key.native.qualifiers.insert("plan_id".into(), "8".into());
    assert!(!starts(TelemetryRecord::QueryRuntime(other_plan)), "its two names contradict each other");
    let mut finished = row;
    finished.key.native.qualifiers.insert("execution_type".into(), "0".into());
    finished.key.cohort.as_mut().unwrap().qualifiers.insert("execution_type".into(), "0".into());
    assert!(!starts(TelemetryRecord::QueryRuntime(finished)));
}

#[test]
fn sealed_question_selects_changed_incarnation_candidates_but_cannot_change_the_original_query_context() {
    let values = originals();
    let mut changed = point();
    changed.identity.qualifiers.insert("context_settings_id".into(), "6".into());
    let candidate = TelemetryRecord::Operational(crate::Observation::sample(
        culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id,
        changed.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlQueryCompilation(Box::new(changed)),
        )),
    ));
    assert!(values.focus.retains_result_record(&candidate), "keep a changed native incarnation for explicit refusal");
    let mut other = point();
    other.identity.query_id = "99".into();
    let unrelated = TelemetryRecord::Operational(crate::Observation::sample(
        culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id,
        other.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlQueryCompilation(Box::new(other)),
        )),
    ));
    assert!(!values.focus.retains_result_record(&unrelated));
    let mut foreign = unrelated.clone();
    let TelemetryRecord::Operational(row) = &mut foreign else { panic!() };
    row.source = "foreign-native-profile".into();
    assert!(
        values.focus.retains_result_record(&foreign),
        "foreign families must reach refusal, not disappear as unrelated queries"
    );
    let mut forged = values.focus.clone();
    let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedQueryHistoryFailure { query, .. }) =
        &mut forged.prerequisite
    else {
        panic!()
    };
    query.qualifiers.insert("context_settings_id".into(), "6".into());
    let execution = SourceReadExecutionScope::from_context(
        values.focus.question,
        &values.original_source.source_read_context().unwrap(),
    )
    .unwrap();
    assert!(!forged.matches_basis(&values.original_source, &values.original, &execution));
    let episode = &incident(&values);
    let stage = SourceReadStage::new(values.focus.clone(), SourceReadStageState::Pending);
    assert!(stage.matches_episode(episode));
    let wrong = SourceReadStage::new(forged, SourceReadStageState::Pending);
    assert!(!wrong.matches_episode(episode));
}
