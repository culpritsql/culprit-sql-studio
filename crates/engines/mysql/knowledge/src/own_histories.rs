//! MySQL compares its status counters between two captures and its statements over three, and the counters of a group's
//! member between two reads of its replication. Three of these reads show who is missing from a group.
use crate::{
    diagnostic_incident::MysqlDiagnosticIncident,
    digest_history::{DigestOriginal, MysqlDigestFrame, MysqlDigestRegression, is_capture_origin},
    facts::MysqlFact,
    incidents::MysqlIncidentFamily,
    member_history::ReplicationMemberInterval,
    member_loss::GroupMemberLoss,
    operational_history::{OperationalChange, OperationalReadings},
    own_members::MemberReadings,
};
use culprit_model::Result;
use culprit_protocol::{
    CollectionTarget,
    counter_history::{CounterEvidence, CounterHistoryFamily},
    diagnostic_revision::Moment,
    own_histories::{ChangedMostRows, FollowUp, HistoryCapture, HistoryRow, OwnHistories},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MysqlSeries {
    Operational,
    Digests,
}

impl CounterHistoryFamily for MysqlSeries {
    fn depth(self) -> u32 {
        match self {
            Self::Operational => OperationalReadings::HISTORY_DEPTH,
            Self::Digests => MysqlDigestFrame::HISTORY_DEPTH,
        }
    }

    fn namespace(self) -> &'static str {
        match self {
            Self::Operational => OperationalReadings::HISTORY_NAMESPACE,
            Self::Digests => MysqlDigestFrame::HISTORY_NAMESPACE,
        }
    }
}

/// The host keeps them in a union with those of the other engines, and finds them there under this name.
pub type Readings = MysqlReadings;

#[derive(Clone, Debug)]
pub enum MysqlReadings {
    Operational(OperationalReadings),
    Digests(Box<MysqlDigestFrame>),
    /// The member of a replication group that the capture was read on, and who else is in it.
    Member(Box<MemberReadings>),
}

impl MysqlReadings {
    fn member(&self) -> Option<&MemberReadings> {
        let Self::Member(readings) = self else { return None };
        Some(readings)
    }

    fn digests(&self) -> Option<&MysqlDigestFrame> {
        let Self::Digests(frame) = self else { return None };
        Some(frame)
    }
}

#[derive(Clone, Copy)]
pub enum MysqlChange<'a> {
    Operational(OperationalChange<'a>),
    Digest(&'a MysqlDigestRegression),
    Member(&'a ReplicationMemberInterval),
    MemberGone(&'a GroupMemberLoss),
}

fn digests<'a>(row: &HistoryRow<'a>) -> impl Iterator<Item = DigestOriginal<'a>> {
    row.statements.iter().map(|point| DigestOriginal::new(point, row.reference))
}

impl OwnHistories for MysqlFact<(), (), ()> {
    type Series = MysqlSeries;
    type Readings = Readings;
    type Change<'a> = MysqlChange<'a>;
    type Incident = MysqlDiagnosticIncident;

    fn series_of(family: MysqlIncidentFamily) -> Option<MysqlSeries> {
        match family {
            MysqlIncidentFamily::GlobalStatus => Some(MysqlSeries::Operational),
            MysqlIncidentFamily::Digests => Some(MysqlSeries::Digests),
            MysqlIncidentFamily::Allocators
            | MysqlIncidentFamily::Channels
            | MysqlIncidentFamily::ThreadPool
            | MysqlIncidentFamily::Galera
            | MysqlIncidentFamily::Group => None,
        }
    }

    fn series_of_unknown_server(target: &CollectionTarget, source: &str) -> Option<MysqlSeries> {
        is_capture_origin(target, source).then_some(MysqlSeries::Digests)
    }

    fn readings<Dataset>(
        series: MysqlSeries,
        capture: &HistoryCapture<'_, Dataset>,
        rows: &[HistoryRow<'_>],
    ) -> Result<Option<MysqlReadings>> {
        match series {
            MysqlSeries::Operational => {
                let counters = rows
                    .iter()
                    .filter_map(|row| Some((row.sample.source.as_str(), row.plain_counters()?, row.reference)));
                OperationalReadings::from_capture(capture.header, counters).map(MysqlReadings::Operational).map(Some)
            }
            MysqlSeries::Digests => {
                let Some(context) = capture.acquisition else { return Ok(None) };
                let frame =
                    MysqlDigestFrame::from_capture(context, &capture.header.sources, rows.iter().flat_map(digests))?;
                Ok(Some(MysqlReadings::Digests(Box::new(frame))))
            }
        }
    }

    fn incidents(now: &MysqlReadings, before: &[&MysqlReadings]) -> Vec<MysqlDiagnosticIncident> {
        match (now, before) {
            (MysqlReadings::Operational(now), [MysqlReadings::Operational(before)]) => now.changes_since(before),
            (MysqlReadings::Digests(now), [MysqlReadings::Digests(start), MysqlReadings::Digests(middle)]) => now
                .regressions(start, middle)
                .into_iter()
                .map(|regression| MysqlDiagnosticIncident::MysqlDigestRegression { regression: Box::new(regression) })
                .collect(),
            (MysqlReadings::Member(now), before) => {
                let before: Option<Vec<_>> = before.iter().map(|readings| readings.member()).collect();
                before.map_or_else(Vec::new, |before| now.incidents(&before))
            }
            _ => Vec::new(),
        }
    }

    fn change(incident: &MysqlDiagnosticIncident) -> Option<MysqlChange<'_>> {
        match incident {
            MysqlDiagnosticIncident::ReplicationMemberChange { interval } => Some(MysqlChange::Member(interval)),
            MysqlDiagnosticIncident::GroupMemberGone { loss } => Some(MysqlChange::MemberGone(loss)),
            MysqlDiagnosticIncident::MysqlDigestRegression { regression } => Some(MysqlChange::Digest(regression)),
            other => other.operational_change().map(MysqlChange::Operational),
        }
    }

    fn series(change: MysqlChange<'_>) -> Option<MysqlSeries> {
        match change {
            MysqlChange::Operational(_) => Some(MysqlSeries::Operational),
            MysqlChange::Digest(_) => Some(MysqlSeries::Digests),
            MysqlChange::Member(_) | MysqlChange::MemberGone(_) => None,
        }
    }

    fn evidence(change: Self::Change<'_>) -> CounterEvidence<'_> {
        match change {
            MysqlChange::Operational(change) => change.evidence(),
            MysqlChange::Digest(change) => {
                CounterEvidence::regression(&change.start.reference, &change.middle.reference, &change.end.reference)
            }
            MysqlChange::Member(change) => CounterEvidence::pair(&change.before.reference, &change.after.reference),
            MysqlChange::MemberGone(loss) => loss.evidence(),
        }
    }

    fn happened(change: MysqlChange<'_>) -> Result<Option<Moment>> {
        match change {
            MysqlChange::Operational(change) => change.happened(),
            MysqlChange::Member(change) => {
                Moment::between(&change.before.observed_from, &change.after.observed_until).map(Some)
            }
            MysqlChange::Digest(_) | MysqlChange::MemberGone(_) => Ok(None),
        }
    }

    fn follow_up<'a>(
        change: MysqlChange<'_>,
        now: &'a MysqlReadings,
        before: &'a MysqlReadings,
    ) -> Option<FollowUp<'a>> {
        match (change, now, before) {
            (MysqlChange::Operational(change), MysqlReadings::Operational(now), MysqlReadings::Operational(before)) => {
                now.follow_up(before, change)
            }
            (MysqlChange::Digest(change), MysqlReadings::Digests(now), MysqlReadings::Digests(before)) => {
                now.follow_up(before, change)
            }
            _ => None,
        }
    }

    fn changed_most_rows<'a>(
        incident: &MysqlDiagnosticIncident,
        now: &'a MysqlReadings,
        before: &[&'a MysqlReadings],
    ) -> Option<ChangedMostRows<'a>> {
        let (MysqlDiagnosticIncident::InnodbWaits { interval }, Some(now)) = (incident, now.digests()) else {
            return None;
        };
        let before: Option<Vec<_>> = before.iter().map(|readings| readings.digests()).collect();
        // Behind one address there can be several servers, and a read reaches any of them.
        let during = interval.time_of_the_writes().filter(|_| now.is_read_on(&interval.member))?;
        now.changed_most_rows(&before?, during)
    }

    fn lies_between(change: MysqlChange<'_>, now: &MysqlReadings, before: &[&MysqlReadings]) -> bool {
        match (change, now, before) {
            (
                MysqlChange::Operational(change),
                MysqlReadings::Operational(now),
                [MysqlReadings::Operational(before)],
            ) => now.matches_endpoints(before, change),
            (
                MysqlChange::Digest(change),
                MysqlReadings::Digests(now),
                [MysqlReadings::Digests(start), MysqlReadings::Digests(middle)],
            ) => now.authenticates(start, middle, change),
            (MysqlChange::Member(change), MysqlReadings::Member(now), [MysqlReadings::Member(before)]) => {
                let counters = now.counters.as_ref().zip(before.counters.as_ref());
                counters.is_some_and(|(now, before)| now.matches_interval(before, change))
            }
            (
                MysqlChange::MemberGone(loss),
                MysqlReadings::Member(now),
                [MysqlReadings::Member(had), MysqlReadings::Member(first)],
            ) => {
                let lists = now.list.as_ref().zip(had.list.as_ref()).zip(first.list.as_ref());
                lists.is_some_and(|((now, had), first)| now.losses(had, first).contains(loss))
            }
            _ => false,
        }
    }

    fn ends_in(change: MysqlChange<'_>, now: &MysqlReadings) -> bool {
        match (change, now) {
            (MysqlChange::Operational(change), MysqlReadings::Operational(now)) => now.contains_after(change),
            (MysqlChange::Digest(change), MysqlReadings::Digests(now)) => now.contains_after(change),
            (MysqlChange::Member(change), MysqlReadings::Member(now)) => {
                now.counters.as_ref().is_some_and(|now| now.contains_interval(change))
            }
            (MysqlChange::MemberGone(loss), MysqlReadings::Member(now)) => {
                now.list.as_ref().is_some_and(|list| list.ends(loss))
            }
            _ => false,
        }
    }

    fn confirms<Dataset>(change: MysqlChange<'_>, capture: &HistoryCapture<'_, Dataset>, row: &HistoryRow<'_>) -> bool {
        match change {
            MysqlChange::Operational(change) => row
                .plain_counters()
                .is_some_and(|counters| change.confirms_after(capture.header, row.sample.source.as_str(), counters)),
            MysqlChange::Digest(change) => capture
                .acquisition
                .is_some_and(|context| digests(row).any(|digest| change.confirms_after(context, &digest))),
            // A member's row needs the capture of its whole replication, so the host takes the readings from it.
            MysqlChange::Member(_) | MysqlChange::MemberGone(_) => false,
        }
    }
}
