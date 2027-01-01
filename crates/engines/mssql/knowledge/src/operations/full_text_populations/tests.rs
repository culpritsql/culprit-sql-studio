//! Which index and which read a population belongs to.
use super::*;
use crate::{
    authority::fixture::local,
    reads::{ListedAbout, Scope},
};
use culprit_model::{SourceState, StateSourceCoverage};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::SourcePartition;

#[test]
fn an_invalid_original_loses_its_context_and_keeps_explicit_unavailability_without_a_fake_zero_point() {
    let reason = culprit_model::message!("view.full_text_populations.invalid");
    let report = crate::operations::full_text_populations::unavailable(&reason);
    assert!(report.original.is_none());
    assert!(report.native_rows.is_none());
    assert_eq!(report.source.state, SourceState::Unavailable);
    assert!(report.entries.is_empty());
}

fn target() -> MssqlFullTextPopulationTarget {
    let created = "2020-01-01T00:00:00.000";
    MssqlFullTextPopulationTarget {
        table: MssqlObjectIdentity { database_id: 7, object_id: 100, created_without_offset: created.into() },
        table_modified_without_offset: created.into(),
        catalog_id: 5,
        unique_index_id: 1,
    }
}

fn metadata(context: &NativeReadContext) -> MssqlFullTextPopulationMetadata {
    MssqlFullTextPopulationMetadata {
        observed_at: context.observed_from.clone(),
        schema: Some("dbo".into()),
        table: Some("orders".into()),
    }
}

/// The first population of the read. The server left every detail of it out.
fn population(context: &NativeReadContext) -> MssqlFullTextPopulation {
    MssqlFullTextPopulation {
        context: context.clone(),
        target: target(),
        observed_at: context.observed_from.clone(),
        position: 1,
        population_type: None,
        population_type_description: None,
        status: None,
        status_description: None,
        completion_type: None,
        completion_type_description: None,
        queued_population_type: None,
        queued_population_type_description: None,
        clustered_index_scan: None,
        range_count: None,
        completed_range_count: None,
        outstanding_batch_count: None,
        started_without_offset: None,
    }
}

fn coverage(records: u32) -> StateSourceCoverage {
    StateSourceCoverage::collected(MSSQL_FULL_TEXT_POPULATIONS_SOURCE.into(), records)
}

fn original<'a>(
    context: &NativeReadContext,
    target: &'a MssqlFullTextPopulationTarget,
    seen: &'a <FullTextPopulations as ListedAbout>::Seen,
    coverage: &'a StateSourceCoverage,
) -> Result<Original<'a, FullTextPopulations>> {
    Original::new(context.clone(), Scope { target, seen, database_writable: true }, coverage)
}

/// A population is shown only beside the index, the server and the moment it was read for.
#[test]
fn a_population_of_another_read_is_never_shown_with_this_one() {
    let (context, _) = local();
    let (target, metadata, coverage) = (target(), Box::new(metadata(&context)), coverage(1));
    let own = population(&context);
    let read = original(&context, &target, &metadata, &coverage).unwrap();
    let fits = |point: &MssqlFullTextPopulation| {
        assert!(point.is_valid());
        read.contains(point)
    };
    assert!(fits(&own));
    let mut other_index = own.clone();
    other_index.target.unique_index_id = 2;
    let later = MssqlFullTextPopulation { observed_at: context.observed_until.clone(), ..own.clone() };
    let mut read_only = own.clone();
    read_only.context.database_writable = Some(false);
    let mut other_server = own.clone();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut other_server.context.partition else {
        unreachable!()
    };
    member.native.id = "another-instance".into();
    let after_the_last = MssqlFullTextPopulation { position: 2, ..own.clone() };
    for changed in [other_index, later, read_only, other_server, after_the_last] {
        assert!(!fits(&changed), "{changed:?}");
    }
    assert!(!read.contains(&MssqlFullTextPopulation { position: 0, ..own }));
}

#[test]
fn populations_are_explained_only_from_their_own_read_and_within_its_limit() {
    let (context, _) = local();
    let (target, metadata) = (target(), Box::new(metadata(&context)));
    let explained = |source: &str, records: u32| {
        let coverage = StateSourceCoverage::collected(source.into(), records);
        original(&context, &target, &metadata, &coverage).is_ok()
    };
    assert!(explained(MSSQL_FULL_TEXT_POPULATIONS_SOURCE, MAX_FULL_TEXT_POPULATIONS));
    assert!(!explained(MSSQL_FULL_TEXT_POPULATIONS_SOURCE, MAX_FULL_TEXT_POPULATIONS + 1));
    assert!(!explained("another-read", 1));
    let coverage = coverage(1);
    for observed_at in ["later".to_owned(), "2019-01-01T00:00:00Z".into()] {
        let elsewhen = Box::new(MssqlFullTextPopulationMetadata { observed_at, ..(*metadata).clone() });
        assert!(original(&context, &target, &elsewhen, &coverage).is_err());
    }
    let elsewhere = NativeReadContext { partition: SourcePartition::Target, ..context.clone() };
    assert!(original(&elsewhere, &target, &metadata, &coverage).is_err());
}

#[test]
fn a_summary_says_when_only_some_populations_are_there() {
    let (context, _) = local();
    let (target, metadata, coverage) = (target(), Box::new(metadata(&context)), coverage(2));
    let own = population(&context);
    let key = crate::reads::ReadRow::key(&own).unwrap();
    let summary = |rows: &[(&str, &MssqlFullTextPopulation)]| {
        let read = original(&context, &target, &metadata, &coverage).unwrap();
        report::explain(crate::reads::Reported::new(read, rows.iter().copied().map(Ok), false).unwrap())
            .unwrap()
            .summary
    };
    assert_eq!(summary(&[(&key, &own)]), culprit_model::t!("view.full_text_populations.partial_summary", count = "1"));
    assert_eq!(summary(&[]), culprit_model::t!("view.full_text_populations.unavailable"));
}
