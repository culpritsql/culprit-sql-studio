//! For tests: dates the counters of a scan as the reader of its engine does.
use crate::SnapshotDraft as Snapshot;
use culprit_model::{
    CountedFrom, CounterStart, SignalScope, UtcInstant,
    format::{epoch_seconds, iso_from_epoch},
};
use culprit_portable_roster::engine_ids;

/// All usage counters of the scan have run for these hours.
pub fn counted_for(s: &mut Snapshot, hours: f64) {
    let start = iso_from_epoch(epoch_seconds(&s.taken_at).expect("taken_at") - hours * 3600.0);
    let engine = &s.server.engine;
    let outlive_a_restart = [engine_ids::POSTGRES, engine_ids::YUGABYTE].contains(engine);
    let proof = if outlive_a_restart { CounterStart::StatisticsReset } else { CounterStart::ServerStart };
    let from = Some(CountedFrom { at: UtcInstant::parse(&start).expect("the start"), proof });
    // The totals of a database bring their start only on SQL Server.
    let database_totals = *engine == engine_ids::MSSQL;
    let totals = s.pressure.iter_mut().flat_map(|pressure| &mut pressure.signals).filter(|signal| match signal.scope {
        SignalScope::SinceStartup => true,
        SignalScope::Now => false,
        _ => database_totals,
    });
    totals.for_each(|signal| signal.counted_from.clone_from(&from));
    s.tables.iter_mut().for_each(|table| table.counted_from.clone_from(&from));
    for index in s.indexes.iter_mut().filter(|index| index.reads.is_some()) {
        index.counters_since = Some(start.clone());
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
        pressure.signals.iter_mut().for_each(|signal| signal.counted_from = None);
    }
    s.tables.iter_mut().for_each(|table| table.counted_from = None);
    s.indexes.iter_mut().for_each(|index| index.counters_since = None);
}
