//! Since when the counters of a scan count. They are gone when the server stops, so none is older than its start. Some can
//! be younger, because somebody can empty the status or performance_schema.
use culprit_model::{
    CountedFrom, CounterStart, CounterStartOverride, ServerInfo, SignalScope, SnapshotBaseFields, UtcInstant,
    resources::Pressure,
};

pub(crate) fn since_start(at: UtcInstant) -> CountedFrom {
    CountedFrom { at, proof: CounterStart::ServerStart }
}

pub(crate) fn date_signals(pressure: &mut Pressure, from: &CountedFrom) {
    for signal in pressure.signals.iter_mut().filter(|signal| signal.scope != SignalScope::Now) {
        signal.counted_from = Some(from.clone());
    }
}

/// Somebody can turn MariaDB's userstat on at any time. Only the scans that saw its counters say how long they surely run.
fn seen_only_by_scans(server: &ServerInfo) -> bool {
    let profile = &culprit_mysql_portable::PROFILE;
    let policy = profile.server_policy(server).ok();
    let from = policy.and_then(|policy| profile.counter_start_override(policy));
    matches!(from, Some(CounterStartOverride::ObservedOnly(_)))
}

/// Dates everything that a live scan counted. Without the server's start, nobody knows since when.
pub(crate) fn date_counters(base: &mut SnapshotBaseFields) {
    let started = base.server.started_at.as_deref().and_then(|at| UtcInstant::parse(at).ok());
    let Some(from) = started.map(since_start) else { return };
    if let Some(pressure) = &mut base.pressure {
        date_signals(pressure, &from);
    }
    for table in &mut base.tables {
        table.counted_from = Some(from.clone());
    }
    if seen_only_by_scans(&base.server) {
        return;
    }
    for index in base.indexes.iter_mut().filter(|index| index.reads.is_some()) {
        index.counters_since = Some(from.at.as_str().to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::test_support::ScanFixture;
    use culprit_model::{
        Capability,
        resources::{Signal, SignalUnit},
    };

    #[test]
    fn whatever_a_scan_counted_counts_from_the_start_of_the_server() {
        let dated = |started: Option<&str>, product: &str| {
            let total = |key: &str, scope| Signal::new(key, "", 1.0, SignalUnit::Count, scope);
            let scan = ScanFixture::shipped(&culprit_mysql_portable::PROFILE)
                .table("orders", |_| {})
                .index("orders", "ix_read", &["day"], |index| index.reads = Some(0.0))
                .index("orders", "ix_not_counted", &["note"], |index| index.reads = None)
                .pressure(|pressure| {
                    pressure.signals =
                        vec![total("waits", SignalScope::SinceStartup), total("running", SignalScope::Now)];
                })
                .with(|fields| {
                    fields.server.started_at = started.map(Into::into);
                    fields.server.product = product.into();
                    fields.server.capabilities.retain(|one| *one != Capability::PerformanceSchema);
                    fields.server.capabilities.push(Capability::IndexUsage);
                })
                .with(date_counters)
                .admit();
            let fields = scan.base().fields();
            let signals = &fields.pressure.as_ref().unwrap().signals;
            let of_table = fields.tables[0].counted_from.clone();
            assert_eq!(signals.iter().map(|one| &one.counted_from).collect::<Vec<_>>(), [&of_table, &None]);
            let of_indexes = fields.indexes.iter().map(|index| index.counters_since.clone()).collect::<Vec<_>>();
            (of_table, of_indexes)
        };
        let start = ScanFixture::WINDOW_START;
        let from = since_start(UtcInstant::parse(start).unwrap());
        assert_eq!(dated(Some(start), "MySQL 8.4.11"), (Some(from.clone()), vec![Some(start.to_owned()), None]));
        assert_eq!(dated(Some(start), "MariaDB 10.11"), (Some(from), vec![None, None]), "userstat");
        assert_eq!(dated(None, "MySQL 8.4.11"), (None, vec![None, None]));
    }
}
