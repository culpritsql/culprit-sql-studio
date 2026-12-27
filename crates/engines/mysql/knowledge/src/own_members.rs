//! The members of a group replication and the nodes of a Galera cluster, in the captures that were read on one of them.
use crate::{
    capture_dataset::MysqlCaptureDataset, diagnostic_incident::MysqlDiagnosticIncident, facts::MysqlFact,
    member_history::ReplicationMemberReading, member_loss::GroupList, own_histories::MysqlReadings,
    replication_trends::MysqlReplicationGauge,
};
use culprit_protocol::{
    DatasetFields, NativeReadContext, ObservedSample, StateSnapshotDescription,
    replication_pressure::{MemberRow, OwnMembers, ReplicationGaugeSample},
    source_observation::CollectionSource,
};

type Snapshot<D> = StateSnapshotDescription<DatasetFields<D>>;

/// A server is one member of its group. If two rows say that they are this member, none of them counts.
pub(crate) fn only<Found>(found: impl IntoIterator<Item = Found>) -> Option<Found> {
    let mut found = found.into_iter();
    let one = found.next()?;
    found.next().is_none().then_some(one)
}

/// What one capture says about its member and its group that only the next captures can judge.
#[derive(Clone, Debug)]
pub struct MemberReadings {
    /// `None` if the member doesn't take part, and if the server didn't say its counters.
    pub counters: Option<ReplicationMemberReading>,
    /// `None` for a Galera cluster, whose nodes only know how many they are.
    pub list: Option<GroupList>,
}

impl MemberReadings {
    /// `before` has the readings of the captures before this one, the oldest first.
    pub fn incidents(&self, before: &[&Self]) -> Vec<MysqlDiagnosticIncident> {
        let counters = before.last().and_then(|last| last.counters.as_ref()).zip(self.counters.as_ref());
        let changes = counters.into_iter().flat_map(|(last, now)| now.intervals_since(last));
        let changes =
            changes.map(|interval| MysqlDiagnosticIncident::ReplicationMemberChange { interval: Box::new(interval) });
        let lost = if let [had, first] = before { self.lists_lack(had, first) } else { Vec::new() };
        changes.chain(lost).collect()
    }

    fn lists_lack(&self, had: &Self, first: &Self) -> Vec<MysqlDiagnosticIncident> {
        let (Some(had), Some(first), Some(now)) = (&had.list, &first.list, &self.list) else { return Vec::new() };
        let losses = now.losses(had, first).into_iter();
        losses.map(|loss| MysqlDiagnosticIncident::GroupMemberGone { loss: Box::new(loss) }).collect()
    }
}

impl<Source, D, Row, Read, Focus> OwnMembers<Source, DatasetFields<D>> for MysqlFact<Row, Read, Focus>
where
    Source: CollectionSource,
    D: From<MysqlCaptureDataset> + PartialEq,
{
    type Gauge = MysqlReplicationGauge;
    type Readings = MysqlReadings;

    fn member_read(&self, source: &Source, snapshot: &Snapshot<D>) -> Option<NativeReadContext> {
        self.replication_capture(source, snapshot).map(|(_, context)| context)
    }

    fn member_gauges(
        &self,
        source: &Source,
        snapshot: &Snapshot<D>,
        sample: ObservedSample<'_>,
        row: &Self,
    ) -> Vec<ReplicationGaugeSample<MysqlReplicationGauge>> {
        self.recorded_member(source, snapshot, sample, row).map_or_else(Vec::new, |member| member.gauges())
    }

    fn member_readings(
        &self,
        source: &Source,
        snapshot: &Snapshot<D>,
        rows: &[MemberRow<'_, Self>],
    ) -> Option<MysqlReadings> {
        let recorded = |row: &MemberRow<'_, Self>| {
            let member = self.recorded_member(source, snapshot, row.sample, row.fact)?;
            Some((member.reading(row.reference), member.listed(row.reference)))
        };
        let (counters, listed): (Vec<_>, Vec<_>) = rows.iter().filter_map(recorded).unzip();
        let counters = only(counters.into_iter().flatten());
        let list = GroupList::of(listed.into_iter().flatten().collect());
        (counters.is_some() || list.is_some())
            .then(|| MysqlReadings::Member(Box::new(MemberReadings { counters, list })))
    }
}

#[cfg(test)]
#[test]
fn two_rows_about_the_same_member_count_as_none() {
    assert_eq!(only([7]), Some(7));
    assert_eq!(only([7, 7]), None);
    assert_eq!(only(None::<u8>), None);
}
