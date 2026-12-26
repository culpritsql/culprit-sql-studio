//! For tests: dates the counters of a scan as the reader of its engine does.
use crate::SnapshotDraft as Snapshot;
use culprit_model::{
    CountedFrom, CounterStart, SignalScope, UtcInstant,
    format::{epoch_seconds, iso_from_epoch},
};
use culprit_portable_roster::engine_ids;

/// All usage counters of the scan have run for these hours. Some readers date the whole server, the others each counter.
pub fn counted_for(s: &mut Snapshot, hours: f64) {
    let start = iso_from_epoch(epoch_seconds(&s.taken_at).expect("taken_at") - hours * 3600.0);
    let engine = &s.server.engine;
    let proof = if [engine_ids::MYSQL, engine_ids::YUGABYTE].contains(engine) {
        None
    } else if *engine == engine_ids::POSTGRES {
        Some(CounterStart::StatisticsReset)
    } else {
        Some(CounterStart::ServerStart)
    };
    let from = proof.map(|proof| CountedFrom { at: UtcInstant::parse(&start).expect("the start"), proof });
    let dates_signals = *engine == engine_ids::MSSQL;
    let pressure = s.pressure.get_or_insert_with(Default::default);
    pressure.uptime_hours = from.is_none().then_some(hours);
    if dates_signals {
        let counted = pressure.signals.iter_mut().filter(|signal| signal.scope != SignalScope::Now);
        counted.for_each(|signal| signal.counted_from.clone_from(&from));
    }
    s.tables.iter_mut().for_each(|table| table.counted_from.clone_from(&from));
    for index in s.indexes.iter_mut().filter(|index| index.reads.is_some()) {
        index.counters_since = from.as_ref().map(|_| start.clone());
    }
}

/// This scan, with counters that have run since its server started.
pub fn counted_since_the_start(s: &Snapshot) -> Snapshot {
    let started = s.server.started_at.as_deref().and_then(epoch_seconds).expect("the server's start");
    let hours = (epoch_seconds(&s.taken_at).expect("taken_at") - started) / 3600.0;
    let mut dated = s.clone();
    counted_for(&mut dated, hours);
    dated
}

/// Nobody knows since when the counters of the scan count.
pub fn undated(s: &mut Snapshot) {
    if let Some(pressure) = &mut s.pressure {
        pressure.uptime_hours = None;
        pressure.signals.iter_mut().for_each(|signal| signal.counted_from = None);
    }
    s.tables.iter_mut().for_each(|table| table.counted_from = None);
    s.indexes.iter_mut().for_each(|index| index.counters_since = None);
}
