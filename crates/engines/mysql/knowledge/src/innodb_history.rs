//! An original InnoDB metric proves its member, native clock and counter semantics in one read.
//! The caller authenticates each record key and its source before lending the counter set.
use crate::{
    innodb_purge::{InnodbPurgeBacklog, InnodbPurgeReading},
    innodb_transactions::read_views::{self, HolderRows},
    innodb_waits::{InnodbWaitEpoch, InnodbWaitInterval, InnodbWaitReading, InnodbWaitReadings},
    operations::{INNODB_HISTORY_LENGTH, INNODB_METRICS, INNODB_PURGE_LIMIT, complete_counter_source},
};
use culprit_model::{
    Counter, MeasurementScope, ObservationBounds, ResetMarker, Result,
    native_counters::{CounterNature, CounterUnit, MeasurementValue, NativeCounterSample, NativeCounterSet},
};
use culprit_protocol::{DiagnosticEvidenceRef, StateSnapshotDescription};

struct InnodbMetric<'a> {
    set: &'a NativeCounterSet,
    observed_at: &'a str,
}

impl<'a> InnodbMetric<'a> {
    fn from_capture<D>(header: &StateSnapshotDescription<D>, set: &'a NativeCounterSet) -> Option<Self> {
        let observed_at = set.properties.get("counter_observed_at")?;
        (set.scope == MeasurementScope::Server
            && set.identity.qualifiers.is_empty()
            && set.properties.get("enabled")? == "1"
            && complete_counter_source(&header.sources, INNODB_METRICS)
            && ObservationBounds::new(&header.observed_from, &header.observed_until)?.contains(observed_at))
        .then_some(Self { set, observed_at })
    }

    fn count(&self, object: &str, name: &str, nature: CounterNature) -> Option<&NativeCounterSample> {
        self.set
            .sample(name, object, name, CounterUnit::Count, nature)
            .filter(|sample| sample.native_instance.is_none() && sample.native_type.is_none())
    }

    fn gauge(&self, object: &str, name: &str) -> Option<Counter> {
        let sample = self.count(object, name, CounterNature::Gauge)?;
        let MeasurementValue::Integer(value) = &sample.value else { return None };
        (sample.reset == ResetMarker::Unknown).then_some(*value)
    }

    fn wait(&self, reference: &DiagnosticEvidenceRef) -> Option<(InnodbWaitEpoch, InnodbWaitReading)> {
        let sample = self.count(INNODB_METRICS, "count_reset", CounterNature::Cumulative)?;
        let ResetMarker::At(reset) = &sample.reset else { return None };
        let MeasurementValue::Integer(value) = &sample.value else { return None };
        let epoch = InnodbWaitEpoch::from_metric(&self.set.identity.id, &self.set.properties, reset)?;
        Some((
            epoch,
            InnodbWaitReading { observed_at: self.observed_at.into(), value: *value, reference: reference.clone() },
        ))
    }

    fn purge(&self, reference: &DiagnosticEvidenceRef) -> Option<InnodbPurgeReading> {
        if self.set.identity.id != INNODB_HISTORY_LENGTH || self.set.properties.get("native_type")? != "value" {
            return None;
        }
        let reading = InnodbPurgeReading {
            member: self.set.properties.get("counter_member")?.clone(),
            enabled_at: self.set.properties.get("time_enabled")?.clone(),
            observed_at: self.observed_at.into(),
            limit: self.gauge(crate::operations::PURGE_LIMIT_OBJECT, INNODB_PURGE_LIMIT)?,
            history_length: self.gauge(INNODB_METRICS, INNODB_HISTORY_LENGTH)?,
            reference: reference.clone(),
        };
        reading.is_valid().then_some(reading)
    }
}

impl InnodbWaitInterval {
    pub fn confirms_after<D>(&self, snapshot: &StateSnapshotDescription<D>, set: &NativeCounterSet) -> bool {
        InnodbMetric::from_capture(snapshot, set)
            .and_then(|metric| metric.wait(&self.after.reference))
            .is_some_and(|(epoch, point)| self.matches_reading(&epoch, &point))
    }
}

impl InnodbPurgeBacklog {
    pub fn confirms_after<D>(&self, snapshot: &StateSnapshotDescription<D>, set: &NativeCounterSet) -> bool {
        self.exceeded_limit()
            && InnodbMetric::from_capture(snapshot, set).and_then(|metric| metric.purge(&self.after.reference)).as_ref()
                == Some(&self.after)
    }
}

#[derive(Clone, Debug, Default)]
pub struct InnodbHistory {
    waits: InnodbWaitReadings,
    purge: Option<Box<InnodbPurgeReading>>,
    views: HolderRows,
}

impl InnodbHistory {
    pub(crate) fn of<D>(snapshot: &StateSnapshotDescription<D>) -> Self {
        let listed = snapshot.sources.iter().find(|coverage| coverage.source == read_views::SOURCE);
        Self { views: HolderRows::of(listed), ..Self::default() }
    }

    pub(crate) fn record_view(&mut self, at: &str, set: &NativeCounterSet) -> Result<()> {
        self.views.record(at, set)
    }

    pub(crate) fn record<D>(
        &mut self,
        snapshot: &StateSnapshotDescription<D>,
        set: &NativeCounterSet,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<()> {
        let Some(metric) = InnodbMetric::from_capture(snapshot, set) else { return Ok(()) };
        if let Some((epoch, reading)) = metric.wait(reference) {
            self.waits.record(epoch, reading)?;
        } else if let Some(purge) = metric.purge(reference)
            && self.purge.replace(Box::new(purge)).is_some()
        {
            return Err(culprit_model::locate_error!(crate::invalid()));
        }
        Ok(())
    }

    pub fn waits(&self) -> &InnodbWaitReadings {
        &self.waits
    }

    pub fn purge_change(&self, before: &Self) -> Option<InnodbPurgeBacklog> {
        InnodbPurgeBacklog::between(before.purge.as_deref()?, self.purge.as_deref()?, &self.views)
    }

    pub fn purge(&self) -> Option<&InnodbPurgeReading> {
        self.purge.as_deref()
    }

    pub fn contains_purge(&self, change: &InnodbPurgeBacklog) -> bool {
        self.purge.as_deref() == Some(&change.after)
            && change.exceeded_limit()
            && change.holder == self.views.between(&change.before.observed_at, &change.after.observed_at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        connection_clients::tests::reference_in,
        innodb_purge::PurgeHolder,
        innodb_transactions::read_views::{
            Answer, answer,
            tests::{LIST, transaction},
        },
    };
    use culprit_model::{ErrorCode, NativeIdentity, StateSourceCoverage};

    #[test]
    fn only_a_complete_bracketed_read_can_bind_an_uninstanced_history_gauge() {
        let mut header = StateSnapshotDescription {
            dataset: (),
            observed_from: "2020-01-02T03:04:05Z".into(),
            observed_until: "2020-01-02T03:04:06Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(INNODB_METRICS.into(), 1)],
        };
        let scope = MeasurementScope::Server;
        let mut set = NativeCounterSet {
            identity: NativeIdentity::new(INNODB_HISTORY_LENGTH),
            scope,
            counters: vec![NativeCounterSample::gauge(
                INNODB_HISTORY_LENGTH,
                u64::MAX,
                CounterUnit::Count,
                scope,
                INNODB_METRICS,
                INNODB_HISTORY_LENGTH,
            )],
            ratios: vec![],
            ratio_gaps: vec![],
            properties: [
                ("enabled".into(), "1".into()),
                ("counter_member".into(), "a".repeat(64)),
                ("time_enabled".into(), "2020-01-02T02:00:00Z".into()),
                ("counter_observed_at".into(), header.observed_until.clone()),
            ]
            .into(),
        };
        let gauge = |header: &StateSnapshotDescription<()>, set: &NativeCounterSet| {
            InnodbMetric::from_capture(header, set)?.gauge(INNODB_METRICS, INNODB_HISTORY_LENGTH)
        };
        assert_eq!(gauge(&header, &set), Some(culprit_model::Counter::new(u64::MAX)));
        set.counters[0].native_instance = Some("other".into());
        assert!(gauge(&header, &set).is_none());
        set.counters[0].native_instance = None;
        header.sources[0] = StateSourceCoverage::observed(INNODB_METRICS.into(), 1, false);
        assert!(gauge(&header, &set).is_none());
        header.sources[0] = StateSourceCoverage::collected(INNODB_METRICS.into(), 1);
        header.observed_until.clone_from(&header.observed_from);
        assert!(gauge(&header, &set).is_none());
    }
    /// The length in this minute, on a server that allows 1,000. `list` is how its list of the transactions came.
    fn history(read: &str, minute: u32, length: u64, list: StateSourceCoverage) -> InnodbHistory {
        let set = NativeCounterSet {
            identity: NativeIdentity::new(INNODB_HISTORY_LENGTH),
            scope: MeasurementScope::Server,
            counters: vec![],
            ratios: vec![],
            ratio_gaps: vec![],
            properties: Default::default(),
        };
        let at = format!("2026-12-30T14:{minute:02}:00.000Z");
        let snapshot = StateSnapshotDescription {
            dataset: (),
            observed_from: at.clone(),
            observed_until: at.clone(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(INNODB_METRICS.into(), 1), list],
        };
        let reading = InnodbPurgeReading {
            member: "a".repeat(64),
            enabled_at: "2026-12-01T00:00:00.000Z".into(),
            observed_at: at,
            limit: Counter::new(1_000),
            history_length: Counter::new(length),
            reference: reference_in(read, INNODB_METRICS, &set),
        };
        InnodbHistory { purge: Some(Box::new(reading)), ..InnodbHistory::of(&snapshot) }
    }

    fn whole_list() -> StateSourceCoverage {
        StateSourceCoverage::collected(read_views::SOURCE.into(), 0)
    }

    /// The counters of InnoDB came in both cases. Only the source of the list says whether nobody was there.
    #[test]
    fn nobody_held_up_the_purge_only_if_the_list_of_the_transactions_came() {
        let denied = StateSourceCoverage::unavailable(read_views::SOURCE.into(), ErrorCode::PermissionDenied, None);
        let before = history("earlier", 0, 900, whole_list());
        let holder = |list| history("later", 5, 1_100, list).purge_change(&before).unwrap().holder;
        assert_eq!(holder(whole_list()), PurgeHolder::Nobody);
        assert_eq!(holder(denied.clone()), PurgeHolder::Unseen { gap: Some(Box::new(denied)) });
    }

    /// A saved incident can come from outside. It is only that of this read if all of it is.
    #[test]
    fn a_read_shows_only_the_backlog_that_it_has_itself() {
        type Change = fn(&mut InnodbPurgeBacklog);
        let mut later = history("later", 5, 1_100, whole_list());
        let Ok(Answer::Holder(view)) = answer(&transaction("42", 1, 200u64), LIST) else { panic!("a transaction") };
        later.record_view("2026-12-30T14:05:00.000Z", &view).unwrap();
        let shown = later.purge_change(&history("earlier", 0, 900, whole_list())).unwrap();
        assert!(matches!(shown.holder, PurgeHolder::Holds { .. }));
        assert!(later.contains_purge(&shown));
        let changes: [(&str, Change); 3] = [
            ("another length", |shown| shown.after.history_length = Counter::new(1_200)),
            ("somebody else", |shown| shown.holder = PurgeHolder::Nobody),
            ("no backlog", |shown| shown.before.history_length = Counter::new(1_050)),
        ];
        for (what, change) in changes {
            let mut other = shown.clone();
            change(&mut other);
            assert_eq!(other.exceeded_limit(), what != "no backlog", "{what}");
            assert!(!later.contains_purge(&other), "{what}");
        }
    }
}
