//! Exact native accounting for a SQL Server read on one qualified source session.
mod explanation;
pub mod observation;
use culprit_model::{Counter, NativeActivityIdentity, SharedResourceIdentity, time::ObservationBounds, valid_digest};
pub mod qualification;

use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const MAX_NATIVE_SESSION_WORK_BYTES: usize = 16 * 1024;

pub struct SessionReadSource<'a> {
    pub target: &'a CollectionTarget,
    pub partition: &'a SourcePartition,
}

pub use culprit_protocol::read_metrics::NativeReadSettlement;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum NativeReadWorkIssue {
    MissingSession,
    MissingCounters,
    NativeScopeUnqualified,
    InvalidObservation,
    SourceChanged,
    SessionChanged,
    ConnectionChanged,
    CounterDecreased,
    ClockChanged,
    MissingFinalObservation,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum NativeReadWorkState {
    Observing,
    Settled,
    Unavailable,
}

impl NativeReadWorkState {
    fn from_evidence(
        settlement: NativeReadSettlement,
        issue: Option<NativeReadWorkIssue>,
        binding: NativeReadOwnerBinding,
    ) -> Self {
        if issue.is_some()
            || settlement == NativeReadSettlement::Unconfirmed
            || binding == NativeReadOwnerBinding::Contradictory
        {
            Self::Unavailable
        } else if settlement == NativeReadSettlement::Quiescent {
            Self::Settled
        } else {
            Self::Observing
        }
    }
}

/// Dataset ownership and the independently observed source-session owner are separate facts.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum NativeReadOwnerBinding {
    Matched,
    Unverified,
    Contradictory,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct MssqlSessionReadPoint {
    /// Reader-local original query count at this boundary, independent of native completion.
    /// Only an interval's initial point may be zero, before its first capture query.
    pub query_ordinal: u32,
    pub cpu_ms: Option<Counter>,
    pub reads: Option<Counter>,
    pub logical_reads: Option<Counter>,
    /// Native sys.dm_exec_sessions.writes: buffer-pool dirty marks, not storage writes.
    pub dirty_marks: Option<Counter>,
    /// Native memory_usage gauge, in 8 KiB pages. It is neither a grant nor a peak.
    pub memory_pages: Option<Counter>,
}
impl MssqlSessionReadPoint {
    pub fn is_valid(&self) -> bool {
        bounded_count(self.cpu_ms, i32::MAX as u64)
            && bounded_count(self.memory_pages, i32::MAX as u64)
            && [self.reads, self.logical_reads, self.dirty_marks]
                .into_iter()
                .all(|value| bounded_count(value, i64::MAX as u64))
    }
    pub fn has_counters(&self) -> bool {
        [self.cpu_ms, self.reads, self.logical_reads, self.dirty_marks, self.memory_pages]
            .into_iter()
            .any(|value| value.is_some())
    }
    /// Fixed source-schema order: CPU, native reads, logical reads, dirty marks. The memory gauge is excluded.
    pub fn cumulative_counts(&self) -> [Option<Counter>; 4] {
        [self.cpu_ms, self.reads, self.logical_reads, self.dirty_marks]
    }
    pub fn is_monotonic_after(&self, before: &Self) -> bool {
        before
            .cumulative_counts()
            .into_iter()
            .zip(self.cumulative_counts())
            .all(|(before, after)| before.zip(after).is_none_or(|(before, after)| after >= before))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlSessionReadInterval {
    pub context: NativeReadContext,
    pub session: NativeActivityIdentity,
    /// Reader-local socket acquisition generation, not a native process epoch.
    pub reader_generation: String,
    pub initial: MssqlSessionReadPoint,
    pub latest: Option<MssqlSessionReadPoint>,
}
impl MssqlSessionReadInterval {
    fn is_valid(&self) -> bool {
        self.context.is_valid()
            && self.context.target.database().is_some()
            && self.context.target.engine() == crate::ID
            && self.session.is_valid()
            && self
                .session
                .id
                .parse::<u16>()
                .is_ok_and(|id| (1..=i16::MAX as u16).contains(&id) && id.to_string() == self.session.id)
            && culprit_model::time::valid_local_time(&self.session.generation)
            && crate::activity::session_context::MssqlSessionContext::login_is_established(
                &self.session.generation,
                culprit_model::identity::SessionLifecycle::Unknown,
            )
            && positive_generation(&self.reader_generation)
            && self.initial.is_valid()
            && self
                .latest
                .as_ref()
                .is_none_or(|latest| latest.is_valid() && latest.query_ordinal > self.initial.query_ordinal)
            && (self.latest.is_some() || self.context.observed_from == self.context.observed_until)
    }
    pub fn has_comparable_counters(&self) -> bool {
        self.latest.as_ref().is_some_and(|latest| {
            self.initial
                .cumulative_counts()
                .into_iter()
                .zip(latest.cumulative_counts())
                .any(|(before, after)| before.is_some() && after.is_some())
                || self.initial.memory_pages.is_some() && latest.memory_pages.is_some()
        })
    }
    pub fn binding(
        &self,
        source: Option<SessionReadSource<'_>>,
        role: impl FnOnce() -> Option<bool>,
    ) -> NativeReadOwnerBinding {
        let Some(source) = source else { return NativeReadOwnerBinding::Unverified };
        if source.target.engine() != crate::ID {
            return NativeReadOwnerBinding::Contradictory;
        }
        let owner = member(&self.context.partition);
        let original = member(source.partition);
        if owner.zip(original).is_some_and(|(owner, original)| owner != original) {
            return NativeReadOwnerBinding::Contradictory;
        }
        if &self.context.target == source.target && original.is_some() && source.partition.native_epoch().is_some() {
            if &self.context.partition != source.partition
                || role().is_some_and(|role| Some(role) != self.context.database_writable)
            {
                return NativeReadOwnerBinding::Contradictory;
            }
            return NativeReadOwnerBinding::Matched;
        }
        // A shared resource can be read from a member database without proving historical membership or continuity.
        NativeReadOwnerBinding::Unverified
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlSessionReadWork<Qualification> {
    /// Paid auxiliary work for this explicit qualification run; never a cost approval.
    pub qualification_work: Option<Box<Qualification>>,
    pub settlement: NativeReadSettlement,
    /// First failure retained independently from later shutdown or a return to the original owner/counters.
    pub issue: Option<NativeReadWorkIssue>,
    pub interval: Option<Box<MssqlSessionReadInterval>>,
}
/// A held source session observes its own counters. Only a separate qualification read may attach auxiliary work.
pub type SourceSessionWork = MssqlSessionReadWork<std::convert::Infallible>;

impl SourceSessionWork {
    pub fn into_unqualified<Q>(self) -> MssqlSessionReadWork<Q> {
        self.map_qualification(|never| match never {})
    }
}

impl<Qualification> MssqlSessionReadWork<Qualification> {
    pub fn map_qualification<Q>(self, bind: impl FnOnce(Qualification) -> Q) -> MssqlSessionReadWork<Q> {
        MssqlSessionReadWork {
            qualification_work: self.qualification_work.map(|work| Box::new(bind(*work))),
            settlement: self.settlement,
            issue: self.issue,
            interval: self.interval,
        }
    }

    pub fn is_valid(&self, validate_qualification: impl FnOnce(&Qualification) -> bool) -> bool {
        self.qualification_work.as_deref().is_none_or(validate_qualification)
            && self.interval.as_ref().is_none_or(|interval| interval.is_valid())
            && match (&self.interval, self.issue, self.settlement) {
                (None, None, _) => false,
                (Some(interval), None, _)
                    if !interval.context.has_qualified_local_owner()
                        || interval.context.database_writable.is_none() =>
                {
                    false
                }
                (Some(interval), None, NativeReadSettlement::Quiescent) => {
                    interval.latest.as_ref().is_some_and(|latest| {
                        latest.is_monotonic_after(&interval.initial) && interval.has_comparable_counters()
                    })
                }
                _ => true,
            }
    }
    pub fn has_unconfirmed_work(&self) -> bool {
        self.settlement == NativeReadSettlement::Unconfirmed
    }
    /// A closed session with neither a measurement nor qualification evidence.
    /// The caller must independently verify which statements ran, if any.
    pub fn has_no_observation(&self) -> bool {
        self.settlement == NativeReadSettlement::Quiescent
            && self.issue == Some(NativeReadWorkIssue::NativeScopeUnqualified)
            && self.interval.is_none()
            && self.qualification_work.is_none()
    }

    pub fn owner_binding(
        &self,
        source: Option<SessionReadSource<'_>>,
        database_writable: impl FnOnce() -> Option<bool>,
    ) -> NativeReadOwnerBinding {
        self.interval
            .as_ref()
            .map_or(NativeReadOwnerBinding::Unverified, |interval| interval.binding(source, database_writable))
    }

    pub fn state(&self, binding: NativeReadOwnerBinding) -> NativeReadWorkState {
        NativeReadWorkState::from_evidence(self.settlement, self.issue, binding)
    }

    /// Only a settled interval on this capture's actual member may extend a pool's rest.
    /// Qualification accounting and user-facing evidence have their own proof rules.
    pub fn charge(&self, owner: &NativeReadContext, cost: &mut culprit_protocol::read_metrics::ReadCost) {
        let source = SessionReadSource { target: &owner.target, partition: &owner.partition };
        let binding = self.owner_binding(Some(source), || owner.database_writable);
        if !owner.has_qualified_local_owner()
            || !self.is_valid(|_| false)
            || self.state(binding) != NativeReadWorkState::Settled
        {
            return;
        }
        if let Some(interval) = self.interval_summary(NativeReadWorkState::Settled) {
            cost.cpu_ms = interval.cpu_ms.map(Counter::get);
            cost.logical_reads = interval.logical_reads.map(Counter::get);
        }
    }
    pub fn summary(&self, reference: String, binding: NativeReadOwnerBinding) -> NativeSessionReadSummary {
        let state = self.state(binding);
        NativeSessionReadSummary {
            reference,
            settlement: self.settlement,
            issue: self.issue,
            binding,
            state,
            interval: self.interval_summary(state).map(Box::new),
        }
    }
}

impl<Qualification> MssqlSessionReadWork<Qualification> {
    pub fn interval_summary(&self, state: NativeReadWorkState) -> Option<NativeSessionIntervalSummary> {
        self.interval.as_ref().map(|interval| {
            let measured = state == NativeReadWorkState::Settled;
            let latest = interval.latest.as_ref().filter(|_| measured);
            NativeSessionIntervalSummary {
                observed_from: interval.context.observed_from.clone(),
                observed_until: interval.latest.as_ref().map(|_| interval.context.observed_until.clone()),
                first_query_ordinal: interval.initial.query_ordinal,
                last_query_ordinal: interval.latest.as_ref().map(|point| point.query_ordinal),
                cpu_ms: difference(interval.initial.cpu_ms, latest.and_then(|point| point.cpu_ms)),
                reads: difference(interval.initial.reads, latest.and_then(|point| point.reads)),
                logical_reads: difference(interval.initial.logical_reads, latest.and_then(|point| point.logical_reads)),
                dirty_marks: difference(interval.initial.dirty_marks, latest.and_then(|point| point.dirty_marks)),
                memory_pages_initial: interval.initial.memory_pages.filter(|_| measured),
                memory_pages_latest: latest.and_then(|point| point.memory_pages),
            }
        })
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct NativeSessionReadSummary {
    pub reference: String,
    pub settlement: NativeReadSettlement,
    #[serde(deserialize_with = "required_summary_field")]
    pub issue: Option<NativeReadWorkIssue>,
    pub binding: NativeReadOwnerBinding,
    pub state: NativeReadWorkState,
    #[serde(deserialize_with = "required_summary_field")]
    pub interval: Option<Box<NativeSessionIntervalSummary>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct NativeSessionIntervalSummary {
    pub observed_from: String,
    #[serde(deserialize_with = "required_summary_field")]
    pub observed_until: Option<String>,
    pub first_query_ordinal: u32,
    #[serde(deserialize_with = "required_summary_field")]
    pub last_query_ordinal: Option<u32>,
    #[serde(deserialize_with = "required_summary_field")]
    pub cpu_ms: Option<Counter>,
    #[serde(deserialize_with = "required_summary_field")]
    pub reads: Option<Counter>,
    #[serde(deserialize_with = "required_summary_field")]
    pub logical_reads: Option<Counter>,
    #[serde(deserialize_with = "required_summary_field")]
    pub dirty_marks: Option<Counter>,
    #[serde(deserialize_with = "required_summary_field")]
    pub memory_pages_initial: Option<Counter>,
    #[serde(deserialize_with = "required_summary_field")]
    pub memory_pages_latest: Option<Counter>,
}

fn member(partition: &SourcePartition) -> Option<&SharedResourceIdentity> {
    match partition {
        SourcePartition::InstanceLocal { member, .. } => member.as_ref(),
        SourcePartition::Target => None,
    }
}
fn bounded_count(value: Option<Counter>, maximum: u64) -> bool {
    value.is_none_or(|value| value.get() <= maximum)
}
fn positive_generation(value: &str) -> bool {
    Counter::parse(value).is_ok_and(|number| number.get() > 0)
}
fn difference(before: Option<Counter>, after: Option<Counter>) -> Option<Counter> {
    after?.get().checked_sub(before?.get()).map(Counter::new)
}

impl culprit_protocol::read_metrics::NativeSummary for NativeSessionReadSummary {
    /// Structural replay validation only. An opaque reference never restores native identity or grants.
    fn is_valid(&self) -> bool {
        let Self { reference, settlement, issue, binding, state, interval } = self;
        let expected = NativeReadWorkState::from_evidence(*settlement, *issue, *binding);
        valid_digest(reference)
            && *state == expected
            && match interval {
                None => issue.is_some() && *binding == NativeReadOwnerBinding::Unverified,
                Some(interval) => interval.is_valid(*state),
            }
    }
}
impl NativeSessionIntervalSummary {
    fn is_valid(&self, state: NativeReadWorkState) -> bool {
        let until = self.observed_until.as_deref().unwrap_or(&self.observed_from);
        let clocks = self.observed_from.len() <= 64
            && until.len() <= 64
            && ObservationBounds::new(&self.observed_from, until).is_some();
        let endpoints = match (&self.observed_until, self.last_query_ordinal) {
            (Some(_), Some(last)) => last > self.first_query_ordinal,
            (None, None) => true,
            _ => false,
        };
        let values = [
            self.cpu_ms,
            self.reads,
            self.logical_reads,
            self.dirty_marks,
            self.memory_pages_initial,
            self.memory_pages_latest,
        ];
        clocks
            && endpoints
            && [self.cpu_ms, self.memory_pages_initial, self.memory_pages_latest]
                .into_iter()
                .all(|value| bounded_count(value, i32::MAX as u64))
            && [self.reads, self.logical_reads, self.dirty_marks]
                .into_iter()
                .all(|value| bounded_count(value, i64::MAX as u64))
            && if state == NativeReadWorkState::Settled {
                self.last_query_ordinal.is_some() && values.into_iter().any(|value| value.is_some())
            } else {
                values.into_iter().all(|value| value.is_none())
            }
    }
}

fn required_summary_field<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    reader: D,
) -> std::result::Result<Option<T>, D::Error> {
    Option::<T>::deserialize(reader)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A closed session on a server whose own counters can't be told apart from those of others.
    fn unobserved() -> MssqlSessionReadWork<()> {
        MssqlSessionReadWork {
            qualification_work: None,
            settlement: NativeReadSettlement::Quiescent,
            issue: Some(NativeReadWorkIssue::NativeScopeUnqualified),
            interval: None,
        }
    }

    #[test]
    fn a_session_left_nothing_behind_only_when_it_closed_and_measured_nothing() {
        let accepted = |change: fn(&mut MssqlSessionReadWork<()>)| {
            let mut work = unobserved();
            change(&mut work);
            work.has_no_observation()
        };
        assert!(accepted(|_| ()));
        assert!(!accepted(|work| work.settlement = NativeReadSettlement::Unconfirmed));
        assert!(!accepted(|work| work.issue = Some(NativeReadWorkIssue::MissingSession)));
        assert!(!accepted(|work| work.issue = None));
        assert!(!accepted(|work| work.qualification_work = Some(Box::new(()))));
        assert!(!accepted(|work| {
            let initial = MssqlSessionReadPoint {
                query_ordinal: 0,
                cpu_ms: Some(Counter::new(1)),
                reads: None,
                logical_reads: None,
                dirty_marks: None,
                memory_pages: None,
            };
            work.interval = Some(Box::new(MssqlSessionReadInterval {
                context: crate::test_support::request_memory::context(),
                session: NativeActivityIdentity { id: "51".into(), generation: "2020-01-01T07:00:00.1533333".into() },
                reader_generation: "1".into(),
                initial,
                latest: None,
            }));
        }));
    }
}
