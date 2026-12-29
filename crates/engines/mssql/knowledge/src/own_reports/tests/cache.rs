//! Replay uses the cache population and the original row identities, even for the short published list.
use super::{
    super::{MssqlReport, completed_spills, statement_grants},
    granted_policy, redacted_policy,
};
use crate::{
    authority::fixture,
    plan_cache::{
        reads::{cached_runtime, grants},
        runtime::spills_report::CompletedSpillReference,
    },
    plan_capture::cache::CacheRead,
    reads::DeclaredRead,
    test_support::saved::{Fact, Row, Source, admitted, capture, receipt},
};
use culprit_model::{MeasurementScope, t, valid_digest};
use culprit_protocol::{DatasetFields, NativeRecordIdentity, SourcePartition};

pub(super) fn description(which: CacheRead, records: u32) -> Source {
    let mut source = Source::snapshot(fixture::local().0, which.dataset(), which.source(), records, false);
    source.name = which.name().into();
    source
}

fn runtime_row(source: &Source, generation: u32) -> Row {
    let mut sample = cached_runtime::decode(&cached_runtime::fixture::row()).unwrap();
    sample.context.identity.plan_generation = generation.to_string();
    let runtime = Fact::MssqlCachedRuntime(Box::new(sample));
    source.row(runtime.sample_key().unwrap(), runtime)
}

#[test]
fn the_grant_belongs_to_a_database_statement_in_a_plain_read() {
    let read = DeclaredRead::StatementGrants;
    let mut source =
        Source::snapshot(fixture::local().0, DatasetFields::Native(read.dataset()), read.source(), 1, false);
    source.name = read.capture().into();
    let id = capture("grant");
    let grant = grants::decode(&grants::fixture::row(), &grants::fixture::layout()).unwrap();
    let fact = Fact::MssqlStatementGrants(Box::new(grant));
    let rows = [source.row(fact.sample_key().unwrap(), fact)];
    let read = source.read(&id, &rows);
    let MssqlReport::StatementGrants(report) = statement_grants::saved(&read, &admitted()).unwrap() else { panic!() };
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.reads.len(), 1);

    let mut scoped = read.clone();
    scoped.scope = Some(&Fact::ReadableSecondaryRecoveryScope);
    assert!(statement_grants::saved(&scoped, &admitted()).is_err());
    let mut execution = read.clone();
    execution.execution = Some(&source.context);
    assert!(statement_grants::saved(&execution, &admitted()).is_err());
    let mut server = read;
    server.rows[0].sample.scope = MeasurementScope::Server;
    assert!(statement_grants::saved(&server, &admitted()).is_err());
}

#[test]
fn a_runtime_read_must_be_a_well_formed_database_sample_from_one_member() {
    let source = description(CacheRead::Runtime, 1);
    let id = capture("statement");
    let rows = [runtime_row(&source, 1)];
    let read = source.read(&id, &rows);
    let replay = |read: &_| completed_spills::saved(read, &admitted());
    replay(&read).unwrap();

    let mut scoped = read.clone();
    scoped.scope = Some(&Fact::ReadableSecondaryRecoveryScope);
    assert!(replay(&scoped).is_err());
    let mut execution = read.clone();
    execution.execution = Some(&source.context);
    assert!(replay(&execution).is_err());
    let mut anonymous = read.clone();
    anonymous.source = "";
    assert!(replay(&anonymous).is_err());
    let mut mismatched = read.clone();
    mismatched.records += 1;
    assert!(replay(&mismatched).is_err());
    let mut no_time = read.clone();
    no_time.context.observed_until.clear();
    assert!(replay(&no_time).is_err());
    let mut pooled = read.clone();
    pooled.context.partition = SourcePartition::InstanceLocal { member: None, epoch: None };
    assert!(replay(&pooled).is_err());
    let mut server = read;
    server.rows[0].sample.scope = MeasurementScope::Server;
    assert!(replay(&server).is_err());
}

#[test]
fn a_native_spill_reference_is_a_pair_of_digests_even_when_sql_is_granted() {
    let source = description(CacheRead::Runtime, 1);
    let id = capture("statement");
    let rows = [runtime_row(&source, 1)];
    let read = source.read(&id, &rows);
    let MssqlReport::CompletedSpills(mut report) = completed_spills::saved(&read, &admitted()).unwrap() else {
        panic!()
    };
    let shown = completed_spills::try_shown(&report, redacted_policy()).unwrap();
    let reference = &shown["entries"][0]["reference"];
    assert_eq!(reference["kind"], "native-read");
    assert!(valid_digest(reference["read_reference"].as_str().unwrap()));
    assert!(valid_digest(reference["observation_reference"].as_str().unwrap()));
    assert_eq!(shown, completed_spills::try_shown(&report, granted_policy()).unwrap());
    assert_eq!(shown["entries_limited"], false);

    let CompletedSpillReference::NativeRead { observation_key, .. } = &mut report.entries[0].observation else {
        panic!()
    };
    *observation_key = "arbitrary observation text".into();
    for policy in [granted_policy(), redacted_policy()] {
        assert!(completed_spills::try_shown(&report, policy).is_err());
    }
}

#[test]
fn the_short_spill_list_keeps_five_original_receipts_and_counts_the_rest() {
    let source = description(CacheRead::Runtime, 6);
    let id = capture("statement");
    let rows: Vec<_> = (1..=6).map(|generation| runtime_row(&source, generation)).collect();
    let mut read = source.read(&id, &rows);
    for (i, row) in read.rows.iter_mut().enumerate() {
        let key =
            NativeRecordIdentity::Operational { source: row.sample.source.as_str().into(), key: row.sample.key.into() };
        row.receipt = Some(receipt(&id, key, i as u32));
    }
    let MssqlReport::CompletedSpills(report) = completed_spills::saved(&read, &admitted()).unwrap() else { panic!() };
    let shown = completed_spills::try_shown(&report, redacted_policy()).unwrap();
    assert_eq!(shown["entries_retained"], 6);
    assert_eq!(shown["entries_presented"], 5);
    assert_eq!(shown["entries_limited"], true);
    let entries = shown["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 5);
    for (shown, retained) in entries.iter().zip(&report.entries) {
        let receipt = retained.observation.captured().unwrap();
        assert_eq!(shown["reference"]["kind"], "captured");
        assert_eq!(shown["reference"]["reference"], receipt.key().unwrap());
    }
    assert_eq!(
        completed_spills::text(&report).contains(&t!("evidence.cli.completed_spills.payload_unavailable")),
        report.entries[0].statement_unavailable.is_some()
    );
    let other = capture("other");
    read.capture = &other;
    assert!(completed_spills::saved(&read, &admitted()).is_err());
}

#[test]
fn absent_cache_evidence_is_distinct_from_an_observed_empty_cache() {
    use crate::{plan_cache::PlanCacheUse, snapshot_facts::MssqlSnapshotFacts};
    use culprit_model::own_facts::DescribesScan;
    let mut facts = MssqlSnapshotFacts::default();
    assert!(!facts.has_plan_cache());
    facts.plan_cache =
        Some(PlanCacheUse { single_use_plans: 0.0, single_use_bytes: 0.0, total_plans: 0.0, total_bytes: 0.0 });
    assert!(facts.has_plan_cache());
}

#[test]
fn the_statement_that_explains_a_spill_must_come_from_its_own_definition_capture() {
    use crate::plan_cache::reads::cached_definitions::{
        Limits,
        fixture::{decode, row},
    };
    use culprit_model::coverage::read_outcome;
    use culprit_protocol::{
        CollectionBudget, capture_digest,
        saved_report::{ReadObjectDefinition, SavedObjectDefinitions},
    };

    let (observed, resolved) = (capture("runtime"), capture("definitions"));
    let runtime = description(CacheRead::Runtime, 1);
    let rows = [runtime_row(&runtime, 1)];
    let read = runtime.read(&observed, &rows);
    let definitions = description(CacheRead::Definitions, 1);
    let limits = Limits::from_budget(&CollectionBudget::default()).unwrap();
    let statement = decode(&row(), &limits, None).unwrap();
    let key = statement.context.identity.row_name().unwrap().into_text();
    let version = capture_digest(&statement).unwrap().into();
    let fact = Fact::MssqlCachedDefinition(Box::new(statement));
    let source = CacheRead::Definitions.source();
    let original =
        receipt(&resolved, NativeRecordIdentity::ObjectDefinition { source: source.into(), key: key.clone() }, 0);
    let other = capture("other-definitions");
    let mut companions = admitted();
    companions.object_definitions = Some(SavedObjectDefinitions {
        source: &definitions,
        capture: &resolved,
        context: definitions.context.clone(),
        sources: vec![read_outcome(&definitions.snapshot.sources[0], 1, true).unwrap()],
        rows: vec![ReadObjectDefinition {
            source,
            key: &key,
            version: &version,
            fact: &fact,
            receipt: Some(original.clone()),
        }],
        read_complete: true,
    });
    let MssqlReport::CompletedSpills(report) = completed_spills::saved(&read, &companions).unwrap() else { panic!() };
    assert_eq!(report.entries[0].definition.as_ref().and_then(CompletedSpillReference::captured), Some(&original));
    assert!(report.entries[0].statement_preview.is_some());
    companions.object_definitions.as_mut().unwrap().capture = &other;
    assert!(completed_spills::saved(&read, &companions).is_err());
    let mut same_read = read;
    same_read.capture = &resolved;
    companions.object_definitions.as_mut().unwrap().capture = &resolved;
    assert!(completed_spills::saved(&same_read, &companions).is_err());
}
