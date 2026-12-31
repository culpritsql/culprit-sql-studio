use super::*;
use crate::{
    activity::MssqlActivityPoint,
    agent_jobs,
    replica::{HYPERSCALE_REPLICA, LOGICAL_DATABASE},
    replication::hyperscale::{MSSQL_HYPERSCALE_REPLICAS_SOURCE, MssqlReplicationScope},
    resources::pool::settings::{
        MSSQL_POOL_SETTING_NAMES, MSSQL_POOL_SETTINGS_SOURCE, MssqlPoolSettingsPoint, report::tests::membership,
    },
};
use culprit_model::{
    DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity, StateSourceCoverage,
};
use culprit_protocol::{SourcePartition, own_rows::test_support::SavedRead};

pub(crate) type Own = MssqlFact<MssqlActivityPoint, Read, ()>;
pub(crate) type Read = SavedRead<MssqlDataset>;

const DATABASE: &str = "11111111-1111-1111-1111-111111111111";
pub(crate) const REPLICA: &str = "33333333-3333-3333-3333-333333333333";

pub(crate) fn saved(
    dataset: DatasetFields<MssqlDataset>,
    partition: SourcePartition,
    source: &str,
    sources: Vec<StateSourceCoverage>,
) -> Read {
    let mut target = DatabaseIdentity::server(crate::ID, "shop", "recorded-server", 1433, None);
    target.incarnation = Some(DATABASE.into());
    SavedRead {
        target: target.into(),
        partition,
        source: source.into(),
        snapshot: StateSnapshotDescription {
            dataset,
            observed_from: "2020-01-01T00:00:01Z".into(),
            observed_until: "2020-01-01T00:00:03Z".into(),
            records: 0,
            sources,
        },
        continuity: SourceContinuity::Unverified,
        bare: false,
    }
}

/// Azure SQL Database has no Agent, and says so in each source of the jobs.
fn jobs() -> (Own, Read) {
    let sources = agent_jobs::SOURCES.map(|source| StateSourceCoverage::not_applicable(source.into())).to_vec();
    let read = saved(DatasetFields::Jobs, SourcePartition::Target, agent_jobs::JOBS, sources);
    (Own::MssqlAgentJobsScope { metadata: Box::new(agent_jobs::tests::metadata(5)) }, read)
}

/// The view of the pool's settings couldn't be read.
fn pool_settings() -> (Own, Read) {
    let source = StateSourceCoverage {
        state: culprit_model::SourceState::Unavailable,
        ..StateSourceCoverage::observed(MSSQL_POOL_SETTINGS_SOURCE.into(), 0, false)
    };
    let read = saved(DatasetFields::Settings, SourcePartition::Target, MSSQL_POOL_SETTINGS_SOURCE, vec![source]);
    (Own::MssqlPoolSettingsScope { membership: Box::new(membership(None, None)) }, read)
}

/// One replica of a Hyperscale database.
pub(crate) fn member() -> SourcePartition {
    let member = SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Node,
        namespace: NativeIdentity::new(DATABASE).qualified("kind", LOGICAL_DATABASE),
        native: NativeIdentity::new(REPLICA).qualified("kind", HYPERSCALE_REPLICA),
    };
    SourcePartition::InstanceLocal { member: Some(member), epoch: Some("started".into()) }
}

/// It tells what it sees of the others.
pub(crate) fn replication() -> (Own, Read) {
    let source = StateSourceCoverage::observed(MSSQL_HYPERSCALE_REPLICAS_SOURCE.into(), 0, false);
    let read = saved(DatasetFields::Replication, member(), "replication", vec![source]);
    let scope = MssqlReplicationScope { database_id: 5, replica_id: REPLICA.into() };
    (Own::MssqlReplicationScope { scope: Box::new(scope), database_writable: true }, read)
}

fn consistent(scope: &Own, read: &Read) -> bool {
    ScopeProof::<_, _, MssqlActivityPoint>::scope_partition_is_consistent(scope, read, &read.snapshot)
}

#[test]
fn a_capture_belongs_to_the_place_that_its_scope_recorded() {
    let reads = [("jobs", jobs()), ("pool settings", pool_settings()), ("replication", replication())];
    for (name, (scope, read)) in &reads {
        assert!(consistent(scope, read), "{name}");
        type Change = fn(&mut Read);
        let others: [(&str, Change); 4] = [
            ("the wait counters", |read| {
                read.snapshot.dataset = DatasetFields::Native(MssqlDataset::WaitCounters);
            }),
            ("a clock that runs backwards", |read| read.snapshot.observed_until = "2020-01-01T00:00:00Z".into()),
            ("another database", |read| {
                read.target = DatabaseIdentity::server(crate::ID, "stock", "recorded-server", 1433, None).into();
            }),
            ("a replica without a name", |read| {
                read.partition = SourcePartition::InstanceLocal { member: None, epoch: None };
            }),
        ];
        for (other, change) in others {
            // The jobs of Azure SQL Database are the same for each database: none.
            if (*name, other) == ("jobs", "another database") {
                continue;
            }
            let mut changed = read.clone();
            change(&mut changed);
            assert!(!consistent(scope, &changed), "{name}: {other}");
        }
    }
    let [(_, (jobs, own)), (_, (settings, _)), _] = &reads;
    assert!(!consistent(settings, own) && !consistent(jobs, &reads[2].1.1));
}

#[test]
fn a_read_of_everything_answers_no_question_about_one_target() {
    let (scope, read) = jobs();
    let answers = |read: &Read, selected: Selected<'_, MssqlActivityPoint, Own>| {
        scope.matches_selection_scope(read, &read.snapshot, &CollectionSubject::Database, selected)
    };
    assert!(answers(&read, Selected::Everything));
    assert!(!answers(&read, Selected::Target(&scope)));
    let mut without_history = read.clone();
    without_history.snapshot.sources.pop();
    assert!(!answers(&without_history, Selected::Everything));
}

/// A readable copy that hides when it started has settings of its own time only. So a capture can't say that it has all of
/// them and at the same time that nobody knows of which run they are.
#[test]
fn the_pool_settings_of_a_copy_that_hides_its_start_are_never_the_whole_answer() {
    let said = |epoch: Option<&str>, is_whole: bool| {
        let (Own::MssqlPoolSettingsScope { mut membership }, mut read) = pool_settings() else { unreachable!() };
        let SourcePartition::InstanceLocal { member, .. } = member() else { unreachable!() };
        let partition = SourcePartition::InstanceLocal { member, epoch: epoch.map(str::to_owned) };
        (membership.partition, membership.database_writable) = (partition.clone(), false);
        let point = MssqlPoolSettingsPoint { database_id: 5, observed_at: "2020-01-01T00:00:02Z".into() };
        membership.point = Some(point);
        read.partition = partition;
        read.snapshot.records = MSSQL_POOL_SETTING_NAMES.len() as u32;
        let source = MSSQL_POOL_SETTINGS_SOURCE.into();
        read.snapshot.sources = vec![StateSourceCoverage::observed(source, read.snapshot.records, is_whole)];
        consistent(&Own::MssqlPoolSettingsScope { membership }, &read)
    };
    assert!(said(Some("started"), true) && said(Some("started"), false));
    assert!(said(None, false));
    assert!(!said(None, true));
}
