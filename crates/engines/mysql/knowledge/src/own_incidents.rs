//! The incidents that MySQL's and MariaDB's own captures hold.

use crate::{
    auto_increment::LastNumbers,
    capture_dataset::MysqlCaptureDataset,
    diagnostic_incident::MysqlDiagnosticIncident,
    facts::MysqlFact,
    incidents::{
        MysqlIncidentFamily as Family, MysqlPurgedGtids, MysqlVerdict, channel_extent_from_sample,
        channel_failure_from_sample, channel_running_from_sample, recorded_allocator,
    },
    replication_trends::{RecordedReplicationMember, ReplicationCaptureScope},
    thread_pool::{
        MARIADB_THREAD_POOL_GROUPS, MariadbThreadGroup,
        sessions::{self, Listed},
    },
};
use culprit_check_kit::{
    incident_limit::Extent,
    own_incidents::{CaptureContext, IncidentRead, IncidentRow, OwnIncidents, Recorded, ReplicaSample},
};
use culprit_model::{
    StateSourceCoverage,
    i18n::Message,
    native_counters::NativeCounterSet,
    resources::{capacity_steps, has_capacity},
};
use culprit_protocol::{
    DatasetFields, NativeReadContext,
    diagnostic_revision::WorkRow,
    own_rows::{RowSource, RowView, SharedBody, StoredRow},
};
use std::{convert::Infallible, num::NonZeroU16};

type Read<'a, Observed, Of, Focus, Source> = IncidentRead<'a, MysqlFact<Observed, Of, Focus>, Source>;
type Rows<'a, Observed, Of, Focus, Row> = [Option<RowView<'a, MysqlFact<Observed, Of, Focus>, Row>>];

/// The member of a replication group that the capture was read on.
fn member_read<'a, Observed, Of, Focus, Source, Row>(
    read: &Read<'a, Observed, Of, Focus, Source>,
) -> Option<(ReplicationCaptureScope<'a>, NativeReadContext)>
where
    Source: RowSource<Row, NativeDataset: From<MysqlCaptureDataset> + PartialEq>,
{
    let Recorded::Scope(own) = read.recorded else { return None };
    own.replication_capture(read.source, read.source.operational_header()?)
}

/// What the row says about its member, if the row belongs to the read.
fn member<'row, Observed, Of, Focus, Source, Row>(
    read: &Read<'_, Observed, Of, Focus, Source>,
    row: &RowView<'row, MysqlFact<Observed, Of, Focus>, Row>,
) -> Option<RecordedReplicationMember<'row>>
where
    Source: RowSource<Row, NativeDataset: From<MysqlCaptureDataset> + PartialEq>,
    Row: StoredRow,
{
    let Recorded::Scope(own) = read.recorded else { return None };
    own.recorded_member(read.source, read.source.operational_header()?, row.row.sample(), row.own?)
}

/// Each row is right by itself, also in a list without the other groups.
fn recorded_group<Own, Row: StoredRow>(row: &RowView<'_, Own, Row>) -> Option<MariadbThreadGroup> {
    MariadbThreadGroup::recorded_in(group_counters(row)?)
}

fn group_counters<'a, Own, Row: StoredRow>(row: &RowView<'a, Own, Row>) -> Option<&'a NativeCounterSet> {
    row.plain_counters().filter(|_| row.row.sample().source.as_str() == MARIADB_THREAD_POOL_GROUPS)
}

/// The groups that stand still, each with those who had its threads.
fn stalled_groups<Observed, Of, Focus, Row: StoredRow>(
    run: Option<&str>,
    sources: &[StateSourceCoverage],
    rows: &Rows<'_, Observed, Of, Focus, Row>,
) -> Vec<(usize, MysqlDiagnosticIncident)> {
    let groups: Vec<_> = rows.iter().map(|row| recorded_group(row.as_ref()?)).collect();
    let asked = sessions::asked(&groups.iter().flatten().copied().collect::<Vec<_>>());
    let running = Listed::of(
        rows.iter().flatten().filter_map(|row| row.own?.thread_group_session()),
        sources.iter().find(|coverage| coverage.source == sessions::SOURCE),
    );
    let stalled = |(place, group): (usize, Option<MariadbThreadGroup>)| {
        let case = group?.stalled_group(run, running.in_group(group?.group, &asked))?;
        Some((place, MysqlDiagnosticIncident::ThreadPoolGroupStalled(case)))
    };
    groups.into_iter().enumerate().filter_map(stalled).collect()
}

impl<Observed, Of, Focus, Source, Row> OwnIncidents<Source, Row> for MysqlFact<Observed, Of, Focus>
where
    Source: RowSource<Row> + RowSource<Row, NativeDataset: From<MysqlCaptureDataset> + PartialEq>,
    Row: StoredRow,
{
    type Incident = MysqlDiagnosticIncident;

    fn families(read: &IncidentRead<'_, Self, Source>) -> &'static [Family] {
        match (&read.recorded, &read.dataset) {
            // These two say the same whether the read names its server or not.
            (Recorded::Nothing | Recorded::Acquisition, DatasetFields::Sequences) => &[Family::Allocators],
            (Recorded::Nothing | Recorded::Acquisition, DatasetFields::Operational) => &[Family::GlobalStatus],
            (Recorded::Nothing, DatasetFields::Native(MysqlCaptureDataset::ThreadPool)) => &[Family::ThreadPool],
            (Recorded::Acquisition, DatasetFields::StatementCounters) => &[Family::Digests],
            (Recorded::Acquisition, DatasetFields::Replication) => &[Family::Channels],
            (Recorded::Scope(_), _) => match member_read(read) {
                Some((ReplicationCaptureScope::Galera(..), _)) => &[Family::Galera],
                Some((ReplicationCaptureScope::Group(..), _)) => &[Family::Group],
                None => &[],
            },
            _ => &[],
        }
    }

    fn incident(
        family: Family,
        read: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'_, Self, Row>,
    ) -> Option<MysqlDiagnosticIncident> {
        match (family, row) {
            (Family::Channels, IncidentRow::Replica { source, sample: ReplicaSample::Shared(point) }) => {
                channel_failure_from_sample(source, point).map(MysqlDiagnosticIncident::ChannelStopped)
            }
            (Family::Allocators, IncidentRow::Operational(row)) => {
                let Some(SharedBody::Catalog(point)) = row.row.shared_body() else { return None };
                let (target, _) = read.source.target_partition();
                let sample = row.row.sample();
                let sequence = recorded_allocator(&target.database()?.database, sample.source, point)?;
                let steps = capacity_steps(sample.key, point, &sequence)?;
                let remaining_steps = NonZeroU16::new(steps);
                Some(MysqlDiagnosticIncident::AutoIncrementBoundary(LastNumbers {
                    column: sequence.name,
                    remaining_steps,
                }))
            }
            (Family::Galera | Family::Group, IncidentRow::Operational(row)) => member(read, row)?.failure(),
            // Status counters and statements say something only over several captures.
            (Family::GlobalStatus | Family::Digests, _) => None,
            // Who has the threads of a group is in other rows.
            (Family::ThreadPool, _) => None,
            (Family::Channels | Family::Allocators | Family::Galera | Family::Group, _) => None,
        }
    }

    fn incidents_of_all(
        family: Family,
        read: &IncidentRead<'_, Self, Source>,
        rows: &[Option<RowView<'_, Self, Row>>],
    ) -> Option<Vec<(usize, MysqlDiagnosticIncident)>> {
        let Family::ThreadPool = family else { return None };
        let sources = read.source.operational_header().map_or(&[][..], |snapshot| &snapshot.sources);
        let (_, partition) = read.source.target_partition();
        Some(stalled_groups(partition.native_epoch(), sources, rows))
    }

    fn still_says(
        incident: &MysqlDiagnosticIncident,
        _: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'_, Self, Row>,
    ) -> Option<bool> {
        let MysqlDiagnosticIncident::ThreadPoolGroupStalled(case) = incident else { return None };
        let IncidentRow::Operational(row) = row else { return Some(false) };
        Some(recorded_group(row).is_some_and(|group| group.stands_still() && group.group == case.group))
    }

    fn dated_row<'a>(_: &IncidentRead<'_, Self, Source>, _: &IncidentRow<'a, Self, Row>) -> Option<&'a Infallible> {
        None
    }

    fn work(
        _: Family,
        _: &IncidentRead<'_, Self, Source>,
        _: &IncidentRow<'_, Self, Row>,
    ) -> Option<(Vec<String>, WorkRow)> {
        None
    }

    fn is_over(family: Family, read: &IncidentRead<'_, Self, Source>, row: &IncidentRow<'_, Self, Row>) -> bool {
        match (family, row) {
            (Family::Channels, IncidentRow::Replica { source, sample: ReplicaSample::Shared(point) }) => {
                channel_running_from_sample(source, point)
            }
            // The list has only groups that don't take their work, so its missing row shows the end.
            (Family::ThreadPool, _) => false,
            (Family::Galera | Family::Group, IncidentRow::Operational(row)) => {
                member(read, row).and_then(|member| member.healthy()) == Some(family)
            }
            (Family::Allocators, IncidentRow::Operational(row)) => {
                let Some(SharedBody::Catalog(point)) = row.row.shared_body() else { return false };
                let (sample, (target, _)) = (row.row.sample(), read.source.target_partition());
                target
                    .database()
                    .and_then(|database| recorded_allocator(&database.database, sample.source, point))
                    .is_some_and(|sequence| has_capacity(sample.key, point, &sequence))
            }
            // A capture without the change doesn't say that what caused it is gone.
            (Family::GlobalStatus | Family::Digests, _) => false,
            (Family::Channels | Family::Allocators | Family::Galera | Family::Group, _) => false,
        }
    }

    fn verdict(
        incident: &MysqlDiagnosticIncident,
        _: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'_, Self, Row>,
    ) -> Option<MysqlVerdict> {
        let MysqlDiagnosticIncident::ChannelStopped(_) = incident else { return None };
        let IncidentRow::Replica { source, sample: ReplicaSample::Shared(point) } = row else { return None };
        MysqlPurgedGtids::from_replication_sample(source, point).map(|_| MysqlVerdict::SourcePurgedGtids)
    }

    fn detail(
        _: &MysqlDiagnosticIncident,
        _: &IncidentRead<'_, Self, Source>,
        _: &IncidentRow<'_, Self, Row>,
    ) -> Option<Message> {
        None
    }

    fn extent(_: &IncidentRead<'_, Self, Source>, row: &IncidentRow<'_, Self, Row>) -> Option<Extent> {
        match row {
            IncidentRow::Operational(row) => Some(recorded_group(row)?.extent()),
            IncidentRow::Replica { source, sample: ReplicaSample::Shared(point) } => {
                channel_extent_from_sample(source, point)
            }
            IncidentRow::Replica { sample: ReplicaSample::Own(_), .. } => None,
        }
    }

    fn context<'a>(
        _: &IncidentRead<'a, Self, Source>,
        _: Vec<Option<RowView<'a, Self, Row>>>,
        _: bool,
    ) -> Option<Box<dyn CaptureContext + 'a>>
    where
        Self: 'a,
    {
        None
    }
}
