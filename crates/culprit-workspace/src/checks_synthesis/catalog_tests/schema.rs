//! Real canonical originals feed the same native catalog projections; these are controlled facts, not native runs.

use super::*;
use crate::capture_fixtures::mssql_schema_catalogs::MssqlSchemaCatalogCase as Case;
use crate::capture_fixtures::mssql_test_ext::TableMssqlTestExt;
use culprit_core::SnapshotDraft;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::NativeProjection;
#[cfg(feature = "collector")]
use culprit_model::derived_diagnosis::DerivedInputRole;
use culprit_model::{
    Capability,
    coverage::{SourceState, sources},
    derived_diagnosis::DerivedContextIssue,
};
use culprit_mssql::catalog::tables::MssqlTableSnapshot;

async fn schemas(primary: &NativeProjection<'_>, case: Case) -> Vec<EvidenceCapture> {
    let mut originals = Vec::new();
    for (position, (mut source, rows)) in
        crate::capture_fixtures::mssql_schema_catalogs::mssql_schema_catalog_evidence(case).into_iter().enumerate()
    {
        source.target = primary.source().target.clone();
        originals.push(
            capture(source, rows, 100 + position as u64, "2020-01-01T10:10:00Z", EvidenceFamily::ObjectDefinitions)
                .await,
        );
    }
    originals
}
pub(super) fn project(
    primary: &NativeProjection<'_>,
    originals: &[&NativeProjection<'_>],
) -> (CatalogContext, SnapshotDraft) {
    let context =
        CatalogContext::from_originals_in(primary, originals, crate::fixture_admission::fixture_roster()).unwrap();
    let mut snapshot = crate::collected_evidence::settings_snapshot_in(
        primary,
        vec![],
        primary.collected_until(),
        &culprit_core::analysis::Pipeline::builtin(),
        crate::fixture_admission::fixture_roster(),
    )
    .unwrap();
    context.apply(&mut snapshot);
    (context, snapshot)
}
/// The catalogs without the query capture. The one that read the constraints comes first, because it reports them.
fn judged_by_their_constraints<'a, 'b>(originals: &[&'a NativeProjection<'b>]) -> Vec<&'a NativeProjection<'b>> {
    let dataset = |original: &NativeProjection<'_>| Some(original.source().observation.snapshot()?.dataset);
    let mut catalogs: Vec<_> = originals.iter().copied().filter(|original| dataset(original).is_some()).collect();
    catalogs.sort_by_key(|original| dataset(original) != Some(SnapshotDataset::CheckConstraints));
    catalogs
}
fn is_untrusted(finding: &culprit_core::Finding) -> bool {
    finding.id.starts_with("untrusted-constraint:")
}
fn state(snapshot: &SnapshotDraft, source: &str) -> SourceState {
    snapshot.sources.iter().find(|outcome| outcome.source == source).unwrap().state
}
fn options(snapshot: &SnapshotDraft) -> &[String] {
    &snapshot.tables[0].storage.as_ref().unwrap().options
}

#[tokio::test]
async fn sealed_schema_relations_and_options_reach_existing_checks_without_module_or_fresh_fix_authority() {
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let table = table(&primary, "2020-01-01T10:00:00Z", 110, false).await;
    let columns = columns(&primary, "2020-01-01T10:01:00Z", 111).await;
    let table = table.verified_original().unwrap();
    let columns = columns.verified_original().unwrap();
    let frames = schemas(&primary, Case::Exact).await;
    let frames = frames.iter().map(|frame| frame.verified_original().unwrap()).collect::<Vec<_>>();
    let mut originals: Vec<&NativeProjection<'_>> = vec![&primary, &table, &columns];
    originals.extend(frames.iter());
    let raw = originals
        .iter()
        .map(|original| {
            serde_json::to_vec(&original.records().iter().map(|row| row.row()).collect::<Vec<_>>()).unwrap()
        })
        .collect::<Vec<_>>();
    let (context, snapshot) = project(&primary, &originals);
    assert_eq!(context.inputs().len(), 7);
    assert_eq!(snapshot.foreign_keys.len(), 1);
    let key = &snapshot.foreign_keys[0];
    assert_eq!(key.columns, ["status"]);
    assert_eq!(key.ref_columns, ["status"]);
    assert_eq!(key.delete_rule.as_deref(), Some("CASCADE"));
    assert_eq!(snapshot.constraints.len(), 2);
    assert!(
        snapshot
            .constraints
            .iter()
            .any(|issue| issue.kind == culprit_model::catalog::ConstraintKind::ForeignKey && issue.disabled)
    );
    assert!(
        snapshot
            .constraints
            .iter()
            .any(|issue| issue.kind == culprit_model::catalog::ConstraintKind::Check && !issue.disabled)
    );
    assert!(options(&snapshot).iter().any(|option| option == "trigger=Audit:Documents:IU"));
    assert!(
        options(&snapshot)
            .iter()
            .any(|option| { option == "partition_bound=VALUES LESS THAN ('?'):p1" && !option.contains("2020-02-01") })
    );
    assert_eq!(state(&snapshot, source_id::CONSTRAINTS), SourceState::Collected);
    assert!(!snapshot.server.has(Capability::TableStats));
    let analyses = crate::collected_evidence::analyze_original_with_catalogs_in(
        &primary,
        &primary.original().key().unwrap(),
        &culprit_core::analysis::Pipeline::builtin(),
        &context,
        crate::fixture_admission::fixture_roster(),
    )
    .unwrap();
    assert!(analyses.len() > 1, "the original retains independent native workload populations");
    assert!(analyses.iter().all(|analysis| !analysis.findings.iter().any(is_untrusted)), "they only explain a query");
    let output = policy().analyze_originals(&originals, "2020-01-01T12:02:00Z", &display(), vec![]).unwrap();
    assert!(!output.findings.iter().any(|row| is_untrusted(&row.finding)));
    let catalogs = judged_by_their_constraints(&originals);
    let reported = policy().analyze_originals(&catalogs, "2020-01-01T12:02:00Z", &display(), vec![]).unwrap();
    let untrusted: Vec<_> = reported.findings.iter().filter(|row| is_untrusted(&row.finding)).collect();
    let [finding] = untrusted.as_slice() else { panic!("{untrusted:?}") };
    let expected = originals
        .iter()
        .filter_map(|input| {
            let dataset = input.source().observation.snapshot()?.dataset;
            matches!(
                dataset,
                SnapshotDataset::Tables | SnapshotDataset::ForeignKeys | SnapshotDataset::CheckConstraints
            )
            .then(|| input.reference(0).unwrap())
        })
        .collect::<Vec<_>>();
    assert_eq!(expected.len(), 3);
    assert_eq!(finding.inputs.len(), 3, "only the table and both constraint originals establish this finding");
    assert!(expected.iter().all(|input| finding.inputs.contains(input)));
    assert_eq!(output.description.finding_evaluations.assessment_count as usize, analyses.len());
    assert_eq!(output.description.finding_evaluations.assessments.len(), analyses.len());
    let mut findings = output.findings.iter().chain(&reported.findings);
    assert!(findings.all(|row| row.finding.fix.as_ref().is_none_or(|fix| fix.sql.is_none())));
    assert!(
        output
            .description
            .finding_evaluations
            .assessments
            .iter()
            .all(|assessment| assessment.catalog_inputs.len() == 7)
    );
    assert!(
        output.changes.is_empty() && output.description.change_evaluations.is_empty(),
        "offset-free object dates are not UTC DDL events"
    );
    assert_eq!(
        originals
            .iter()
            .map(|original| serde_json::to_vec(&original.records().iter().map(|row| row.row()).collect::<Vec<_>>())
                .unwrap())
            .collect::<Vec<_>>(),
        raw
    );
    for output in [output, reported] {
        assert!(!serde_json::to_string(&output).unwrap().contains("private-schema-canary"));
        output.validate().unwrap();
    }
}

#[tokio::test]
async fn a_retained_table_keeps_its_native_options_when_the_table_capture_arrives_last() {
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let table = table(&primary, "2020-01-01T10:00:00Z", 112, false).await;
    let table = table.verified_original().unwrap();
    let captures = schemas(&primary, Case::Exact).await;
    let frames = captures.iter().map(|frame| frame.verified_original().unwrap()).collect::<Vec<_>>();
    let mut originals: Vec<&NativeProjection<'_>> = vec![&primary];
    originals.extend(frames.iter());
    let (missing, without_parent) = project(&primary, &originals);
    assert!(missing.issues().contains(&DerivedContextIssue::PartialCatalog));
    assert!(without_parent.tables.is_empty());

    originals.push(&table);
    let (context, with_parent) = project(&primary, &originals);
    assert!(!context.issues().contains(&DerivedContextIssue::PartialCatalog));
    assert!(with_parent.tables[0].mssql().is_some());
    assert!(options(&with_parent).iter().any(|option| option == "trigger=Audit:Documents:IU"));
    assert!(options(&with_parent).iter().any(|option| option == "partition_bound=VALUES LESS THAN ('?'):p1"));
}

#[tokio::test]
async fn partial_or_incoherent_native_rosters_withhold_only_their_context_and_never_mean_no_constraints_or_bounds() {
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let table = table(&primary, "2020-01-01T10:00:00Z", 120, false).await;
    let table = table.verified_original().unwrap();
    for case in [
        Case::PartialForeignKeys,
        Case::UnknownTriggerEvents,
        Case::MissingPartitionBoundary,
        Case::AmbiguousPartitionLayout,
        Case::ConflictingFunctionAcrossIndexes,
    ] {
        let frames = schemas(&primary, case).await;
        let frames = frames.iter().map(|frame| frame.verified_original().unwrap()).collect::<Vec<_>>();
        let mut originals: Vec<&NativeProjection<'_>> = vec![&primary, &table];
        originals.extend(frames.iter());
        let (context, snapshot) = project(&primary, &originals);
        assert!(context.issues().contains(&DerivedContextIssue::PartialCatalog), "{case:?}");
        assert!(!snapshot.server.has(Capability::TableStats));
        match case {
            Case::PartialForeignKeys => {
                assert!(snapshot.foreign_keys.is_empty());
                assert_eq!(state(&snapshot, source_id::CONSTRAINTS), SourceState::Partial);
            }
            Case::UnknownTriggerEvents => {
                assert!(!options(&snapshot).iter().any(|option| option.starts_with("trigger=")))
            }
            Case::MissingPartitionBoundary
            | Case::AmbiguousPartitionLayout
            | Case::ConflictingFunctionAcrossIndexes => {
                assert!(!options(&snapshot).iter().any(|option| option.starts_with("partition_bound=")))
            }
            _ => unreachable!(),
        }
    }
}

#[tokio::test]
async fn hidden_check_text_preserves_native_trust_flags_without_reconstructing_a_predicate_or_module() {
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let table = table(&primary, "2020-01-01T10:00:00Z", 130, false).await;
    let table = table.verified_original().unwrap();
    let frames = schemas(&primary, Case::UnavailableCheckText).await;
    let frames = frames.iter().map(|frame| frame.verified_original().unwrap()).collect::<Vec<_>>();
    let mut originals: Vec<&NativeProjection<'_>> = vec![&primary, &table];
    originals.extend(frames.iter());
    let (_, snapshot) = project(&primary, &originals);
    assert_eq!(snapshot.constraints.len(), 2);
    assert_eq!(state(&snapshot, source_id::CONSTRAINTS), SourceState::Collected);
    let catalogs = judged_by_their_constraints(&originals);
    let output = policy().analyze_originals(&catalogs, "2020-01-01T12:02:00Z", &display(), vec![]).unwrap();
    assert!(output.findings.iter().any(|row| is_untrusted(&row.finding)));
    assert!(output.findings.iter().all(|row| row.finding.fix.as_ref().is_none_or(|fix| fix.sql.is_none())));
    assert!(output.changes.is_empty() && output.description.change_evaluations.is_empty());
}

#[tokio::test]
async fn contradictory_parent_generation_or_object_kind_withdraws_schema_while_settings_remain_independent() {
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let table = table(&primary, "2020-01-01T10:00:00Z", 140, false).await;
    let table = table.verified_original().unwrap();
    let setting = settings(&primary, "2020-01-01T10:01:00Z", 141, Some("8"), false).await;
    let setting = setting.verified_original().unwrap();
    for case in [Case::ChangedParent, Case::ChangedObjectKind] {
        let frames = schemas(&primary, case).await;
        let frames = frames.iter().map(|frame| frame.verified_original().unwrap()).collect::<Vec<_>>();
        let mut originals: Vec<&NativeProjection<'_>> = vec![&primary, &table, &setting];
        originals.extend(frames.iter());
        let (context, snapshot) = project(&primary, &originals);
        assert!(context.issues().contains(&DerivedContextIssue::ChangedCatalogSubject), "{case:?}");
        assert!(snapshot.tables.is_empty() && snapshot.foreign_keys.is_empty() && snapshot.constraints.is_empty());
        assert_eq!(state(&snapshot, source_id::CONSTRAINTS), SourceState::Collected, "never that there are none");
        assert_eq!(snapshot.setting("MAXDOP").unwrap().value, "8");
    }
}

fn table_record(table: MssqlTableSnapshot) -> TelemetryRecord {
    use crate::capture_fixtures::MssqlFact;
    use culprit_core::{Observation, ObservationBody, facts::EngineFact};
    let key = table.identity.key().unwrap();
    let body = ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlTable(Box::new(table))));
    TelemetryRecord::Operational(Observation::sample(sources::TABLES, key, body))
}

/// A capture that read exactly these rows and nothing less.
async fn whole_capture(
    mut source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
    sequence: u64,
    at: &str,
    family: EvidenceFamily,
) -> EvidenceCapture {
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
    snapshot.records = rows.len() as u32;
    snapshot.sources = vec![StateSourceCoverage::collected(snapshot.sources[0].source.clone(), rows.len() as u32)];
    capture(source, rows, sequence, at, family).await
}

/// A nightly rebuild of all indexes gives every table a new time. Nothing is known then until both captures are newer.
#[tokio::test]
async fn a_rebuild_of_every_table_between_two_captures_says_how_many_rows_are_missing_and_why() {
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let mut rebuilt = native_table();
    rebuilt.modified_without_offset = "2020-01-01T09:30:00.007".into();
    let (tables, _) = table_rows(&primary, "2020-01-01T10:00:00Z", false);
    let (indexes, mut of_indexes) = index_rows(&primary, "2020-01-01T10:01:00Z", false, false);
    of_indexes.truncate(1);
    let family = EvidenceFamily::OperationalSamples;
    let tables = whole_capture(tables, vec![table_record(rebuilt)], 163, "2020-01-01T10:00:00Z", family).await;
    let indexes = whole_capture(indexes, of_indexes, 164, "2020-01-01T10:01:00Z", family).await;
    let captures = [&tables, &indexes].map(|capture| capture.verified_original().unwrap());
    let (context, snapshot) = project(&primary, &[&primary, &captures[0], &captures[1]]);

    assert!(snapshot.tables.is_empty() && snapshot.indexes.is_empty());
    let issues = context.issues();
    assert!(issues.contains(&DerivedContextIssue::ChangedCatalogSubject), "{issues:?}");
    assert!(!issues.contains(&DerivedContextIssue::PartialCatalog), "both lists were read to their end: {issues:?}");
    for source in ["tables", "indexes"] {
        let read = snapshot.sources.iter().find(|read| read.source == source).unwrap();
        assert_eq!(read.state, SourceState::Partial, "{source}");
        let reason = read.reason.as_ref().unwrap().to_string();
        assert!(reason.starts_with("The only row of this source is about a table that was changed"), "{reason}");
    }
}

/// Before, one table that somebody changed between two captures silenced every check of the database's indexes.
#[tokio::test]
async fn one_changed_table_costs_only_itself_and_the_others_keep_their_own_options() {
    use crate::capture_fixtures::MssqlFact;
    use culprit_core::{ObservationBody, facts::EngineFact};
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let mut changed = native_table();
    changed.modified_without_offset = "2020-01-01T09:30:00.007".into();
    let mut invoices = native_table();
    (invoices.identity.object_id, invoices.name) = (invoices.identity.object_id + 1000, "Invoices".into());

    // The changed table comes first, so what follows it is no longer where it was.
    let (tables, _) = table_rows(&primary, "2020-01-01T10:00:00Z", false);
    let of_tables = vec![table_record(changed), table_record(invoices.clone())];

    let (indexes, mut of_indexes) = index_rows(&primary, "2020-01-01T10:01:00Z", false, false);
    of_indexes.truncate(1);
    let mut other = of_indexes[0].clone();
    let TelemetryRecord::Operational(row) = &mut other else { panic!() };
    let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlIndex(index))) = &mut row.body else { panic!() };
    (index.parent_object, index.parent_name) = (invoices.identity.clone(), invoices.name.clone());
    row.key = index.key().unwrap();
    of_indexes.push(other);

    let schema = crate::capture_fixtures::mssql_schema_catalogs::mssql_schema_catalog_evidence(Case::Exact);
    let is_triggers =
        |source: &CollectionDescription| source.observation.snapshot_dataset() == Some(SnapshotDataset::Triggers);
    let (mut triggers, of_triggers) = schema.into_iter().find(|(source, _)| is_triggers(source)).unwrap();
    triggers.target = primary.source().target.clone();
    let [TelemetryRecord::ObjectDefinition(row)] = of_triggers.as_slice() else { panic!() };
    let ObjectDefinitionFact::Engine(EngineFact::Mssql(MssqlFact::MssqlDmlTrigger(trigger))) = &row.fact else {
        panic!()
    };
    let mut trigger = trigger.clone();
    (trigger.parent, trigger.parent_name) = (invoices.identity, invoices.name);
    let trigger = ObjectDefinitionFact::Engine(EngineFact::Mssql(MssqlFact::MssqlDmlTrigger(trigger)));
    let trigger = ObjectDefinitionRecord::new(row.source.clone(), trigger).unwrap();
    let of_triggers = vec![TelemetryRecord::ObjectDefinition(trigger)];

    let mut captures = Vec::new();
    for (sequence, at, family, source, rows) in [
        (160, "2020-01-01T10:00:00Z", EvidenceFamily::OperationalSamples, tables, of_tables),
        (161, "2020-01-01T10:01:00Z", EvidenceFamily::OperationalSamples, indexes, of_indexes),
        (162, "2020-01-01T10:10:00Z", EvidenceFamily::ObjectDefinitions, triggers, of_triggers),
    ] {
        captures.push(whole_capture(source, rows, sequence, at, family).await);
    }
    let captures = captures.iter().map(|capture| capture.verified_original().unwrap()).collect::<Vec<_>>();
    let mut originals = vec![&primary];
    originals.extend(&captures);
    let (context, snapshot) = project(&primary, &originals);
    let issues = context.issues();
    assert!(issues.contains(&DerivedContextIssue::ChangedCatalogSubject), "{issues:?}");
    assert!(!issues.contains(&DerivedContextIssue::PartialCatalog), "every other table was read: {issues:?}");
    assert_eq!(context.inputs().len(), 3);
    let tables = snapshot.tables.iter().map(|table| table.name.as_str()).collect::<Vec<_>>();
    let indexes = snapshot.indexes.iter().map(|index| index.table.as_str()).collect::<Vec<_>>();
    assert_eq!((tables, indexes), (vec!["Invoices"], vec!["Invoices"]));
    assert!(options(&snapshot).iter().any(|option| option == "trigger=Audit:Documents:IU"), "{:?}", options(&snapshot));
}

#[tokio::test]
async fn weak_statistic_reference_never_hides_a_later_conflicting_modification_witness_in_either_order() {
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let statistic = statistics(&primary, "2020-01-01T10:00:00Z", 150).await;
    let statistic = statistic.verified_original().unwrap();
    let index = index(&primary, "2020-01-01T10:01:00Z", 151, false, false).await;
    let index = index.verified_original().unwrap();
    let (source, mut rows) = table_rows(&primary, "2020-01-01T10:02:00Z", false);
    let TelemetryRecord::Operational(row) = &mut rows[0] else { panic!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::capture_fixtures::MssqlFact::MssqlTable(table),
    )) = &mut row.body
    else {
        panic!()
    };
    table.modified_without_offset = "2020-01-01T09:00:00.007".into();
    let changed = capture(source, rows, 152, "2020-01-01T10:02:00Z", EvidenceFamily::OperationalSamples).await;
    let changed = changed.verified_original().unwrap();
    for ordered in [[&statistic, &index, &changed], [&statistic, &changed, &index]] {
        let mut originals = vec![&primary];
        originals.extend(ordered);
        let (context, snapshot) = project(&primary, &originals);
        assert!(context.issues().contains(&DerivedContextIssue::ChangedCatalogSubject));
        assert!(snapshot.tables.is_empty() && snapshot.indexes.is_empty() && snapshot.statistics.is_empty());
    }
}

#[cfg(feature = "collector")]
#[tokio::test(start_paused = true)]
async fn sealed_local_schema_originals_publish_one_source_free_diagnosis_through_the_real_writer() {
    use culprit_model::limits::OperationGuard;
    use culprit_native_collector::collector::{
        analytical::test_support::LocalCaptureFixture, synthesis::SynthesisRequest,
    };
    let query = query().await;
    let original = query.verified_original().unwrap();
    let (source, rows) = table_rows(&original, "2020-01-01T10:00:00Z", false);
    let mut fixture = Box::pin(LocalCaptureFixture::snapshot(source, rows)).await;
    let mut context = vec![fixture.original_reference()];
    for (mut source, rows) in crate::capture_fixtures::mssql_schema_catalogs::mssql_schema_catalog_evidence(Case::Exact)
    {
        source.target = original.source().target.clone();
        context.push(Box::pin(fixture.append_original(source, rows)).await);
    }
    let query = crate::capture_fixtures::query_compilation_followup::query_compilation_followup_original();
    let primary = Box::pin(fixture.append_original(query.source, query.records)).await;
    let guard = OperationGuard::until_dropped();
    let outbox = fixture.outbox.as_mut().unwrap();
    let reference = outbox
        .delivery()
        .synthesize(
            SynthesisRequest { primary, context, budget: Default::default() },
            guard.handle(),
            (),
            Arc::new(policy()),
        )
        .await
        .unwrap();
    let sealed = outbox.verify(&reference.capture.observation_id).await.unwrap();
    assert_eq!(sealed.source_queries, 0);
    assert_eq!(outbox.status(10, None).await.unwrap().source_debts, 0);
    let SourceObservation::DerivedDiagnosis(description) = &sealed.description.as_ref().unwrap().observation else {
        panic!()
    };
    assert!(description.counts.findings > 0);
    assert_eq!(description.inputs.len(), 7);
    assert!(
        description.inputs.iter().filter(|input| input.role == DerivedInputRole::Catalog).all(|input| input
            .catalog
            .as_ref()
            .unwrap()
            .native_time
            .is_some())
    );
}

#[tokio::test]
async fn disabled_triggers_and_nonbase_index_boundaries_never_become_active_base_storage_options() {
    let query = query().await;
    let primary = query.verified_original().unwrap();
    let table = table(&primary, "2020-01-01T10:00:00Z", 160, false).await;
    let table = table.verified_original().unwrap();
    for case in [Case::DisabledTrigger, Case::NonbasePartition] {
        let frames = schemas(&primary, case).await;
        let frames = frames.iter().map(|frame| frame.verified_original().unwrap()).collect::<Vec<_>>();
        let mut originals: Vec<&NativeProjection<'_>> = vec![&primary, &table];
        originals.extend(frames.iter());
        let (_, snapshot) = project(&primary, &originals);
        let prefix = if case == Case::DisabledTrigger { "trigger=" } else { "partition_bound=" };
        assert!(!options(&snapshot).iter().any(|option| option.starts_with(prefix)), "{case:?}");
    }
}

#[tokio::test]
async fn native_trusted_and_replication_only_constraints_match_the_ordinary_issue_policy_without_global_health() {
    let query = query().await;
    let primary = query.verified_original().unwrap();
    for case in [Case::TrustedConstraints, Case::ReplicationConstraints] {
        let frames = schemas(&primary, case).await;
        let frames = frames.iter().map(|frame| frame.verified_original().unwrap()).collect::<Vec<_>>();
        let mut originals: Vec<&NativeProjection<'_>> = vec![&primary];
        originals.extend(frames.iter());
        let (_, snapshot) = project(&primary, &originals);
        assert!(snapshot.constraints.is_empty(), "{case:?}");
        assert_eq!(state(&snapshot, source_id::CONSTRAINTS), SourceState::Empty);
        assert_eq!(snapshot.foreign_keys.len(), 1);
        assert_eq!(state(&snapshot, culprit_model::coverage::sources::TABLES), SourceState::Unavailable);
        assert!(!snapshot.server.has(Capability::TableStats));
    }
}
