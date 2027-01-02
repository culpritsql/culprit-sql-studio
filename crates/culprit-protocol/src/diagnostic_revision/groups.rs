//! The original stream fixes the primary row, peer order and lifetime of a grouped observation.
use super::{
    DiagnosticReport, EpisodeHistory, GoodRun, Miss, Moment, MomentTime, Often, OriginalAcquisition, RevisionEpisode,
    RevisionSignal, WorkRow, history::observed_lifecycle, moments, runs::Work,
};
use crate::{
    DiagnosticCaptureRef, DiagnosticRecoveryProof,
    blocking::{CaseLink, SampledWait},
    replication_pressure::{ReplicationPressurePoint, ReplicationPressureTrigger},
};
use crate::{
    DiagnosticEvidenceRef, DiagnosticOriginalRow, DiagnosticOriginals, MAX_DIAGNOSTIC_INPUTS, NativeRecordIdentity,
    RetainedRecord, capture_digest,
    diagnostic_scope::{DiagnosticScope, DiagnosticSource},
    invalid_page,
};
use culprit_model::{Result, UtcInstant};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
};

/// A report lists so many rows of one read. The other half of what a revision can refer to is left for the questions and
/// their answers.
const MAX_LISTED: usize = MAX_DIAGNOSTIC_INPUTS / 2;

/// The rows with the largest shares, in the order in which they came. Without that order the same read could give another
/// report the next time.
fn largest<Row>(mut rows: Vec<Row>, share: impl Fn(&Row) -> u64) -> Vec<Row> {
    if rows.len() > MAX_LISTED {
        let mut places: Vec<_> = (0..rows.len()).collect();
        places.sort_by_key(|place| Reverse(share(&rows[*place])));
        let kept: BTreeSet<_> = places.into_iter().take(MAX_LISTED).collect();
        let mut place = 0..;
        rows.retain(|_| place.next().is_some_and(|place| kept.contains(&place)));
    }
    rows
}

/// A confirmed condition can continue after its opening receipt.
#[derive(Clone, Copy)]
pub enum OriginalSpan<'a> {
    Historical,
    Current,
    Confirmed { confirmation: &'a DiagnosticEvidenceRef },
}

impl OriginalSpan<'_> {
    pub fn is_point(self) -> bool {
        matches!(self, Self::Historical)
    }

    pub(super) fn accepts<S, Signal: RevisionSignal, Report, Stages>(
        self,
        history: &EpisodeHistory<S, Signal, Report, Stages>,
    ) -> bool {
        if self.is_point()
            && (history.peak.is_some()
                || history.lifecycle != observed_lifecycle(&history.signal)
                || history.recovery.is_some())
        {
            return false;
        }
        match self {
            Self::Historical | Self::Current => true,
            Self::Confirmed { confirmation } => confirmation == &history.first && history.peak.is_none(),
        }
    }
}

/// `key` is that of the signal.
fn group_key(
    scope: &DiagnosticScope<impl DiagnosticSource>,
    signal: &impl RevisionSignal,
    key: &str,
) -> Result<String> {
    let scope = if signal.is_moment() { scope.records_key()? } else { scope.key()? };
    capture_digest(&("diagnostic-original-group-v1", scope, key))
}

impl<S: DiagnosticSource, Signal: RevisionSignal, Report, Stages> EpisodeHistory<S, Signal, Report, Stages> {
    /// The same for every incident of a trouble that was over at once, as far as its signal tells one from another.
    pub fn trouble_key(&self) -> Result<Option<String>> {
        self.moments.as_ref().map(|_| self.group_key()).transpose()
    }

    pub fn original_group_key(&self) -> Result<Option<String>> {
        if !matches!(self.signal.original_span(), Some(OriginalSpan::Historical)) {
            return Ok(None);
        }
        self.group_key().map(Some)
    }

    fn group_key(&self) -> Result<String> {
        group_key(&self.scope, &self.signal, &self.signal.key()?)
    }
}

/// One original may confirm a recovery, provide a positive signal or be irrelevant to this analysis.
pub enum OriginalState<Signal> {
    Healthy,
    Signal(Signal),
    /// It was over by then, and this is when it happened.
    Happened(Signal, Moment),
    /// The row is about the work whose failures have this key.
    Work(String, WorkRow),
    Unclassified,
}

/// A row whose counters show something only together with those of the read before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comparison {
    pub observation: DiagnosticEvidenceRef,
    pub compared_with: DiagnosticEvidenceRef,
}

/// Transport order, acquisition time and recovery evidence all belong to one authenticated input.
pub struct OriginalGroups<Signal, Verdict> {
    input: DiagnosticCaptureRef,
    acquisition: OriginalAcquisition,
    groups: BTreeMap<String, Group<Signal, Verdict>>,
    /// The work of this read, by the key that its failures have.
    work: BTreeMap<String, Work>,
    /// What this read, together with the one before it, shows to be over.
    improved: BTreeMap<String, Comparison>,
    /// Whether anybody has compared its counters with those of the read before.
    is_compared: bool,
}

pub struct GroupReport<'a, Signal, Verdict, Native> {
    pub key: &'a str,
    pub signal: &'a Signal,
    pub opens_a_case: bool,
    /// The incident of the server that has this trouble. One that is open here goes on in it.
    pub at_the_server: Option<&'a CaseLink>,
    /// How many new moments it takes, and within which time. `None` if one is enough.
    pub often: Option<Often>,
    pub sampled: &'a [Option<SampledWait>],
    /// When it happened, the earliest first. Empty for everything that lasts.
    pub moments: &'a [Moment],
    /// Set when the read left out older entries of the log. It has every entry since then.
    pub read_back_to: Option<&'a MomentTime>,
    pub report: DiagnosticReport<Verdict, Native>,
}

/// What all rows of a group say together. One row alone can't say how often something happened.
pub struct GroupExtent {
    /// It reaches the limit of its trigger. Below it a group only goes on with a case that is already open.
    pub opens_a_case: bool,
    /// Each row is a moment of its own, also at the same time, and it takes so many new ones within a time. `None` if one is
    /// enough: rows of the same time then describe the same moment.
    pub often: Option<Often>,
    /// Its time belongs to its name, as with a deadlock. So none that happened before is the same trouble.
    pub is_named_by_its_time: bool,
    /// Many wait for the same thing at once, or the server still tries again by itself. That opens a case only if the
    /// complete read before showed it too.
    pub opens_if_shown_again: bool,
    /// One for each row that is a sample of a wait, `None` if no poll can have seen this wait.
    pub sampled: Vec<Option<SampledWait>>,
}

struct Group<Signal, Verdict> {
    signal: Signal,
    observation: DiagnosticEvidenceRef,
    peers: Vec<DiagnosticEvidenceRef>,
    left_out: u32,
    verdict: Option<Verdict>,
    opens_a_case: bool,
    at_the_server: Option<CaseLink>,
    often: Option<Often>,
    /// The source that shows what the next read has to confirm, if the read has all of it.
    crowd_in: Option<String>,
    sampled: Vec<Option<SampledWait>>,
    moments: Vec<Moment>,
    read_back_to: Option<MomentTime>,
    compared_with: Option<DiagnosticEvidenceRef>,
}

impl<Signal, Verdict: Copy> Group<Signal, Verdict> {
    /// One that whoever compared the reads has found, and not the rows of one read by themselves.
    fn found_elsewhere(signal: Signal, observation: DiagnosticEvidenceRef, opens_a_case: bool) -> Self {
        Self {
            signal,
            observation,
            peers: Vec::new(),
            left_out: 0,
            verdict: None,
            opens_a_case,
            at_the_server: None,
            often: None,
            crowd_in: None,
            sampled: Vec::new(),
            moments: Vec::new(),
            read_back_to: None,
            compared_with: None,
        }
    }

    fn report<Native>(&self) -> DiagnosticReport<Verdict, Native> {
        DiagnosticReport::OriginalObservation {
            verdict: self.verdict,
            observation: self.observation.clone(),
            peers: self.peers.clone(),
            left_out: self.left_out,
            definitions: Vec::new(),
            compared_with: self.compared_with.clone().map(Box::new),
        }
    }
}

type Rows<'a, 'row, Signal, Row> = Vec<(Signal, &'a DiagnosticOriginalRow<'row, Row>)>;

/// The rows of one read that show the same trouble.
struct Found<'a, 'row, Signal, Row> {
    rows: Rows<'a, 'row, Signal, Row>,
    /// One for each row, or none at all.
    moments: Vec<Moment>,
}

impl<Signal, Row> Default for Found<'_, '_, Signal, Row> {
    fn default() -> Self {
        Self { rows: Vec::new(), moments: Vec::new() }
    }
}

impl<'a, 'row, Signal, Row> Found<'a, 'row, Signal, Row> {
    /// The report of a trouble that happened several times begins with the last time. The moments have no order yet.
    fn newest_first(mut self) -> Result<(Rows<'a, 'row, Signal, Row>, Vec<Moment>)> {
        if self.moments.is_empty() {
            return Ok((self.rows, self.moments));
        }
        if self.moments.len() != self.rows.len() {
            return Err(invalid_page());
        }
        let mut dated: Vec<_> = self.moments.iter().zip(self.rows.drain(..)).collect();
        dated.sort_by(|(one, _), (other, _)| other.mark.cmp(&one.mark));
        let rows = dated.into_iter().map(|(_, row)| row).collect();
        Ok((rows, self.moments))
    }
}

impl<Signal: RevisionSignal, Verdict: Copy + PartialEq> OriginalGroups<Signal, Verdict> {
    /// Custody has already excluded duplicate stream positions. Reopening the same
    /// fragments in a different arrival order must reproduce the same revision bytes.
    pub fn classify<Row: RetainedRecord>(
        originals: &DiagnosticOriginals<'_, Row>,
        mut acquisition: OriginalAcquisition,
        mut classify: impl FnMut(&DiagnosticOriginalRow<'_, Row>) -> Result<OriginalState<Signal>>,
        verdict: impl Fn(&Signal, &Row) -> Option<Verdict>,
        extent: impl Fn(&Signal, &[&Row]) -> GroupExtent,
        // How much of the trouble one row shows. It only decides which rows a long group lists.
        share: impl Fn(&Row) -> u64,
    ) -> Result<Self> {
        let mut rows: Vec<_> = originals.rows().iter().collect();
        rows.sort_unstable_by_key(|row| (row.reference.batch_id.as_str(), row.reference.row_ordinal));
        let mut found: BTreeMap<String, Found<'_, '_, Signal, Row>> = BTreeMap::new();
        let mut work: BTreeMap<String, Work> = BTreeMap::new();
        for row in rows {
            match classify(row)? {
                OriginalState::Unclassified => acquisition.observe_undecided(row.reference),
                OriginalState::Healthy => acquisition.observe_healthy(row.reference)?,
                // A moment without its time could never be told from the next one.
                OriginalState::Signal(signal) if !signal.is_moment() => {
                    acquisition.observe_trouble(row.reference);
                    found.entry(signal.key()?).or_default().rows.push((signal, row));
                }
                OriginalState::Happened(signal, moment) if signal.is_moment() && moment.is_valid() => {
                    let group = found.entry(signal.key()?).or_default();
                    group.rows.push((signal, row));
                    group.moments.push(moment);
                }
                OriginalState::Work(key, says) if says.went_well.as_ref().is_none_or(GoodRun::is_valid) => {
                    acquisition.observe_undecided(row.reference);
                    work.entry(key).or_default().add(says);
                }
                OriginalState::Signal(_) | OriginalState::Happened(..) | OriginalState::Work(..) => {
                    return Err(invalid_page());
                }
            }
        }
        let mut groups = BTreeMap::new();
        for (key, group) in found {
            let (rows, moments) = group.newest_first()?;
            let batches: BTreeSet<_> = rows.iter().map(|(_, row)| row.reference.batch_id.as_str()).collect();
            if batches.len() != 1 {
                return Err(invalid_page());
            }
            let extent = extent(&rows[0].0, &rows.iter().map(|(_, row)| row.record).collect::<Vec<_>>());
            let all = rows.len();
            let mut listed = largest(rows, |(_, row)| share(row.record)).into_iter();
            let left_out = u32::try_from(all - listed.len()).unwrap_or(u32::MAX);
            let Some((signal, first)) = listed.next() else { continue };
            let read_back_to = match &first.reference.native_key {
                NativeRecordIdentity::Operational { source, .. } if !extent.is_named_by_its_time => {
                    acquisition.read_back_to(source).cloned()
                }
                _ => None,
            };
            let whole = || acquisition.whole_source_of(&first.reference.native_key).map(str::to_owned);
            let crowd_in = extent.opens_if_shown_again.then(whole).flatten();
            let group = Group {
                verdict: verdict(&signal, first.record),
                signal,
                observation: first.reference.clone(),
                peers: listed.map(|(_, row)| row.reference.clone()).collect(),
                left_out,
                opens_a_case: extent.opens_a_case,
                at_the_server: None,
                often: extent.often,
                crowd_in,
                sampled: extent.sampled,
                moments: moments::of_rows(moments, extent.often),
                read_back_to,
                compared_with: None,
            };
            groups.insert(key, group);
        }
        let improved = BTreeMap::new();
        Ok(Self { input: originals.input().clone(), acquisition, groups, work, improved, is_compared: false })
    }

    pub fn input(&self) -> &DiagnosticCaptureRef {
        &self.input
    }

    pub fn observed_at(&self) -> Result<&UtcInstant> {
        self.acquisition.observed_at()
    }

    /// The proof that another process serves the database since then, and that the trouble ended with the one before. What
    /// the same read shows of the new process is another trouble, even if it looks the same.
    pub fn new_process_proof<Source: DiagnosticSource, Report, Stages>(
        &self,
        scope: &DiagnosticScope<Source>,
        history: &EpisodeHistory<Source, Signal, Report, Stages>,
    ) -> Option<DiagnosticRecoveryProof> {
        let OriginalAcquisition::Snapshot(inventory) = &self.acquisition else { return None };
        let read_at = self.observed_at().ok()?;
        history.ended_by_new_process(scope, &self.input, read_at, inventory.server_started_at.as_ref())
    }

    pub fn recovery_proof<Source: DiagnosticSource, Report, Stages>(
        &self,
        scope: &DiagnosticScope<Source>,
        history: &EpisodeHistory<Source, Signal, Report, Stages>,
        recovered: impl FnOnce(&ReplicationPressureTrigger<Signal::Gauge>) -> Option<ReplicationPressurePoint>,
    ) -> Option<DiagnosticRecoveryProof> {
        let OriginalAcquisition::Snapshot(inventory) = &self.acquisition else { return None };
        let key = history.signal.key().ok()?;
        // The read shows it, even if its time was too early to go on with the incident.
        if self.groups.contains_key(&key) {
            return None;
        }
        inventory.proof(&self.input, scope, history, recovered, self.improved.get(&key))
    }

    /// What this read says about an incident that it doesn't show.
    pub fn miss<Source: DiagnosticSource, Report, Stages>(
        &self,
        scope: &DiagnosticScope<Source>,
        history: &EpisodeHistory<Source, Signal, Report, Stages>,
        recovered: impl FnOnce(&ReplicationPressureTrigger<Signal::Gauge>) -> Option<ReplicationPressurePoint>,
    ) -> Miss {
        if let Some(proof) = self.recovery_proof(scope, history, recovered) {
            return Miss::Over(proof);
        }
        let is_shown = history.signal.key().is_ok_and(|key| self.groups.contains_key(&key));
        let OriginalAcquisition::Snapshot(inventory) = &self.acquisition else { return Miss::Open };
        Miss::without_proof((!is_shown).then(|| inventory.lacks(scope, history, self.is_compared)).flatten())
    }

    /// The same for one incident and what somebody else has compared.
    pub fn improvement_proof<Source: DiagnosticSource, Report, Stages>(
        &self,
        scope: &DiagnosticScope<Source>,
        history: &EpisodeHistory<Source, Signal, Report, Stages>,
        improved: &Comparison,
    ) -> Option<DiagnosticRecoveryProof> {
        let OriginalAcquisition::Snapshot(inventory) = &self.acquisition else { return None };
        inventory.proof(&self.input, scope, history, |_| None, Some(improved))
    }

    /// A confirmed signal already names its exact row. Whoever compared the reads knows whether it reaches its limit.
    pub fn record(&mut self, signal: Signal, observation: DiagnosticEvidenceRef, opens_a_case: bool) -> Result<()> {
        self.insert(Group::found_elsewhere(signal, observation, opens_a_case))
    }

    /// A change of counters. `happened` says between which reads it was, if it doesn't last.
    pub fn record_change(
        &mut self,
        signal: Signal,
        Comparison { observation, compared_with }: Comparison,
        happened: Option<Moment>,
        opens_a_case: bool,
    ) -> Result<()> {
        if signal.is_moment() != happened.as_ref().is_some_and(Moment::is_valid) {
            return Err(invalid_page());
        }
        self.insert(Group {
            moments: happened.into_iter().collect(),
            compared_with: Some(compared_with),
            ..Group::found_elsewhere(signal, observation, opens_a_case)
        })
    }

    /// It cannot replace a group that the rows of this read or another comparison supplied.
    fn insert(&mut self, group: Group<Signal, Verdict>) -> Result<()> {
        if !group.observation.belongs_to(&self.input) {
            return Err(invalid_page());
        }
        let Entry::Vacant(slot) = self.groups.entry(group.signal.key()?) else {
            return Err(invalid_page());
        };
        slot.insert(group);
        Ok(())
    }

    /// The read before this one is at hand, so what only two reads show is there or it isn't.
    pub fn compare_with_the_read_before(&mut self) {
        self.is_compared = true;
    }

    /// The counters show that this is over.
    pub fn record_improved(&mut self, signal: &Signal, improved: Comparison) -> Result<()> {
        if !improved.observation.belongs_to(&self.input) {
            return Err(invalid_page());
        }
        self.improved.insert(signal.key()?, improved);
        Ok(())
    }

    /// The groups that the next read has to confirm: the source of each, and its key.
    pub(super) fn crowds(&self) -> impl Iterator<Item = (&str, &str)> {
        self.groups.iter().filter_map(|(key, group)| Some((group.crowd_in.as_deref()?, key.as_str())))
    }

    pub(super) fn has_all_of(&self, source: &str) -> bool {
        self.acquisition.has_all_of(source)
    }

    /// `seen_before` says whether the last complete read of the same scope showed this group too.
    pub fn confirm_crowds(&mut self, seen_before: impl Fn(&str) -> bool) {
        for (key, group) in &mut self.groups {
            group.opens_a_case |= group.crowd_in.is_some() && seen_before(key);
        }
    }

    /// `is_elsewhere` says whether another target has this trouble, and `at_the_server` finds the open incident of the
    /// server about it. One that is open here only ends with that one.
    pub fn leave_to_others(
        &mut self,
        is_elsewhere: impl Fn(&Signal) -> bool,
        at_the_server: impl Fn(&Signal) -> Option<CaseLink>,
    ) {
        for group in self.groups.values_mut() {
            group.opens_a_case &= !is_elsewhere(&group.signal);
            group.at_the_server = at_the_server(&group.signal);
        }
    }

    pub fn opens(&self, signal: &Signal, first: &DiagnosticEvidenceRef) -> Result<bool> {
        Ok(self
            .groups
            .get(&signal.key()?)
            .is_some_and(|group| group.opens_a_case && &group.signal == signal && &group.observation == first))
    }

    /// Whether this is what the read says about this trouble.
    pub fn matches<Native: PartialEq>(&self, signal: &Signal, report: &DiagnosticReport<Verdict, Native>) -> bool {
        signal.key().ok().and_then(|key| self.groups.get(&key)).is_some_and(|group| group.report() == *report)
    }

    /// Whether there is a historical group that `known` says nothing about. It stays: leaving it out would keep quiet about
    /// each further time, and only one incident can come twice this way.
    pub fn lacks_history(
        &self,
        scope: &DiagnosticScope<impl DiagnosticSource>,
        known: impl Fn(&str) -> bool,
    ) -> Result<bool> {
        Ok(self.historical_keys(scope)?.iter().any(|key| !known(key)))
    }

    /// The work that failed in this read, with its last failure and the source that lists all such work.
    pub(super) fn failed_work(&self) -> impl Iterator<Item = (&str, &'static str, &Moment)> {
        self.groups
            .iter()
            .filter_map(|(key, group)| Some((key.as_str(), group.signal.failed_run()?, group.moments.last()?)))
    }

    /// What this read says about the work whose failures have this key.
    pub(super) fn work(&self, key: &str) -> Option<&Work> {
        self.work.get(key)
    }

    pub fn historical_keys(&self, scope: &DiagnosticScope<impl DiagnosticSource>) -> Result<Vec<String>> {
        self.groups
            .iter()
            .filter(|(_, group)| matches!(group.signal.original_span(), Some(OriginalSpan::Historical)))
            .map(|(key, group)| group_key(scope, &group.signal, key))
            .collect()
    }

    pub fn check_history<E: RevisionEpisode<Signal = Signal>>(
        &self,
        historical: &[E],
        scope: &DiagnosticScope<E::Source>,
    ) -> Result<()> {
        for episode in historical {
            let history = episode.history();
            if !matches!(history.signal.original_span(), Some(OriginalSpan::Historical))
                || !history.is_known_in(scope)
                || !self.groups.contains_key(&history.signal.key()?)
                || episode.checkpoint_identity().is_some()
            {
                return Err(invalid_page());
            }
        }
        Ok(())
    }

    pub fn reports<Native>(&self) -> impl Iterator<Item = GroupReport<'_, Signal, Verdict, Native>> {
        self.groups.iter().map(|(key, group)| GroupReport {
            key,
            signal: &group.signal,
            opens_a_case: group.opens_a_case,
            at_the_server: group.at_the_server.as_ref(),
            often: group.often,
            sampled: &group.sampled,
            moments: &group.moments,
            read_back_to: group.read_back_to.as_ref(),
            report: group.report(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Comparison, MAX_LISTED, OriginalAcquisition, OriginalGroups, OriginalSpan, largest};
    use crate::{
        DiagnosticLifecycle, DiagnosticRecoveryProof,
        diagnostic_revision::{DiagnosticReport, HistoryOf, Moment},
        source_read::tests::{
            at,
            episode::{Analysis, Episode, Signal, evidence},
            incident,
        },
    };
    use std::collections::BTreeMap;

    fn nothing_read() -> OriginalGroups<Signal, ()> {
        OriginalGroups {
            input: evidence("now").capture_ref(),
            acquisition: OriginalAcquisition::Point(Some(at(6))),
            groups: BTreeMap::new(),
            work: BTreeMap::new(),
            improved: BTreeMap::new(),
            is_compared: false,
        }
    }

    /// Whoever compared the reads says when it was. A state has no such time, and a moment always has one.
    #[test]
    fn a_change_of_counters_says_when_it_happened_exactly_if_it_does_not_last() {
        let mut read = nothing_read();
        let rows = |now: &str| Comparison { observation: evidence(now), compared_with: evidence("before") };
        let happened = || Moment::between("2026-10-01T10:01:00Z", "2026-10-01T10:06:00Z").ok();
        assert!(read.record_change(Signal::LostMoment, rows("now"), None, true).is_err());
        assert!(read.record_change(Signal::Compared, rows("now"), happened(), true).is_err());
        assert!(read.record_change(Signal::Compared, rows("another read"), None, true).is_err());
        assert!(read.record_improved(&Signal::Compared, rows("another read")).is_err());
        assert!(read.groups.is_empty() && read.improved.is_empty());

        read.record_change(Signal::LostMoment, rows("now"), happened(), true).unwrap();
        assert!(read.record_change(Signal::Compared, rows("now"), None, true).is_err(), "one trouble has one group");
        let shown = read.groups.values().next().unwrap();
        assert_eq!((&shown.moments, &shown.compared_with), (&vec![happened().unwrap()], &Some(evidence("before"))));
    }

    /// Many sessions wait for the same thing for a moment again and again. That alone is no incident.
    #[test]
    fn a_crowd_opens_a_case_once_the_read_before_showed_it_too() {
        for (source, seen_before, opens) in
            [(Some("waits"), true, true), (Some("waits"), false, false), (None, true, false)]
        {
            let mut read = nothing_read();
            read.record(Signal::Waits, evidence("now"), false).unwrap();
            read.groups.values_mut().for_each(|group| group.crowd_in = source.map(str::to_owned));
            read.confirm_crowds(|_| seen_before);
            assert_eq!(read.opens(&Signal::Waits, &evidence("now")).unwrap(), opens, "{source:?} {seen_before}");
        }
    }

    /// An incident and its report are checked against the read that they name.
    #[test]
    fn a_read_stands_for_its_own_signal_row_and_report_only() {
        let mut read = nothing_read();
        read.record(Signal::Waits, evidence("now"), true).unwrap();
        let opens = |signal, first: &str| read.opens(&signal, &evidence(first)).unwrap();
        assert!(opens(Signal::Waits, "now"));
        assert!(!opens(Signal::Waits, "before") && !opens(Signal::Listed, "now"));
        let mut report: DiagnosticReport<(), Analysis> = read.reports().next().unwrap().report;
        assert!(read.matches(&Signal::Waits, &report));
        let DiagnosticReport::OriginalObservation { left_out, .. } = &mut report else { unreachable!() };
        *left_out = 1;
        assert!(!read.matches(&Signal::Waits, &report));
        assert!(!nothing_read().matches(&Signal::Waits, &report), "the read shows nothing");
    }

    /// An old entry of a log comes again with every read. If its incident weren't known, each of them would open one more.
    #[test]
    fn a_known_case_answers_for_an_old_entry_only_if_it_is_about_that_entry() {
        let mut read = nothing_read();
        read.record(Signal::Moment, evidence("now"), true).unwrap();
        let known = || Episode(incident(Signal::Moment));
        let scope = known().0.scope;
        assert!(read.check_history(&[known()], &scope).is_ok());
        assert!(nothing_read().check_history(&[known()], &scope).is_err(), "the read doesn't show it");
        assert!(read.check_history(&[Episode(incident(Signal::LostMoment))], &scope).is_err());
        let mut elsewhere = known();
        elsewhere.0.scope.source = "jobs".into();
        assert!(read.check_history(&[elsewhere], &scope).is_err());
        let mut still_open = known();
        still_open.0.lifecycle = DiagnosticLifecycle::Active;
        assert!(read.check_history(&[still_open], &scope).is_err(), "the checkpoint has it");
    }

    #[test]
    fn what_was_over_at_once_has_no_peak_and_no_end() {
        let accepts = |change: fn(&mut HistoryOf<Episode>)| {
            let mut history = incident(Signal::Moment);
            change(&mut history);
            OriginalSpan::Historical.accepts(&history)
        };
        assert!(accepts(|_| {}));
        assert!(!accepts(|history| history.peak = Some(evidence("peak"))));
        assert!(!accepts(|history| history.lifecycle = DiagnosticLifecycle::Active));
        assert!(!accepts(|history| {
            let capture = evidence("later").capture_ref();
            history.recovery = Some(DiagnosticRecoveryProof::CompleteScope { capture });
        }));
        let waits = incident(Signal::Waits);
        let confirmed = |row: &str| OriginalSpan::Confirmed { confirmation: &evidence(row) }.accepts(&waits);
        assert!(confirmed("first") && !confirmed("second"));
        let with_peak = HistoryOf::<Episode> { peak: Some(evidence("peak")), ..waits.clone() };
        assert!(!OriginalSpan::Confirmed { confirmation: &evidence("first") }.accepts(&with_peak));
    }

    #[test]
    fn a_long_group_lists_its_largest_rows_in_the_order_of_the_read() {
        let all = u64::try_from(MAX_LISTED).unwrap() + 40;
        // The last rows are the largest ones. Of the others, which are all the same, the first ones stay.
        let rows: Vec<_> = (0..all).map(|place| (place, if place < 50 { 1 } else { place })).collect();
        let listed = largest(rows.clone(), |(_, share)| *share);
        let expected: Vec<_> = rows.iter().copied().filter(|(place, _)| *place < 10 || *place >= 50).collect();
        assert_eq!(listed, expected);
        assert_eq!(largest(rows[..MAX_LISTED].to_vec(), |_| 0), rows[..MAX_LISTED], "a short one stays as it is");
    }
}
