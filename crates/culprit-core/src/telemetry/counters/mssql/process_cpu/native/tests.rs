use super::cpu_profile_header_is_valid;
use crate::source_id;
use crate::telemetry::{
    CollectionDescription, NativeDataset, SnapshotDataset, SourceObservation, StateSnapshotDescription,
};
use culprit_model::{SourceContinuity, StateSourceCoverage};
use culprit_mssql::resources::processor::{MSSQL_CPU_HISTORY_SOURCE, MSSQL_CPU_POOLS_SOURCE, MSSQL_CPU_PROFILE_SOURCE};
use culprit_mssql::test_support::cpu_pools::{context, pool};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{CollectionTarget, SourcePartition};

fn description() -> CollectionDescription {
    let context = context();
    CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: MSSQL_CPU_PROFILE_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ProcessCpu)),
            observed_from: context.observed_from,
            observed_until: context.observed_until,
            records: 2,
            sources: vec![
                StateSourceCoverage::unavailable(
                    source_id::PROCESSOR_TOPOLOGY.into(),
                    culprit_model::error::ErrorCode::PermissionDenied,
                    None,
                ),
                StateSourceCoverage::collected(MSSQL_CPU_POOLS_SOURCE.into(), 1),
                StateSourceCoverage::collected(MSSQL_CPU_HISTORY_SOURCE.into(), 1),
            ],
        }),
    }
}

#[test]
fn only_three_declared_cpu_populations_and_exact_instance_scope_accept_original_records() {
    let source = description();
    assert!(cpu_profile_header_is_valid(&source));
    assert!(source.partition_is_consistent());
    let row = crate::Observation::from_counters(MSSQL_CPU_POOLS_SOURCE, pool()).unwrap();
    assert!(source.accepts_processor_row(culprit_mssql::resources::processor_capture::ProcessorRead::ProcessCpu, &row));
    let mut wrong = source.clone();
    let CollectionTarget::Shared(target) = &mut wrong.target else { panic!() };
    target.engine = culprit_portable_roster::engine_ids::POSTGRES;
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut wrong.partition else { panic!() };
    member.engine = culprit_portable_roster::engine_ids::POSTGRES;
    assert!(!cpu_profile_header_is_valid(&wrong));
    assert!(!wrong.accepts_processor_row(culprit_mssql::resources::processor_capture::ProcessorRead::ProcessCpu, &row));
    let mut unknown = source.clone();
    unknown.partition = SourcePartition::Target;
    assert!(!cpu_profile_header_is_valid(&unknown));
    let mut extra = source.clone();
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut extra.observation else {
        panic!()
    };
    header.sources.push(StateSourceCoverage::collected("foreign".into(), 0));
    assert!(!cpu_profile_header_is_valid(&extra));
}
