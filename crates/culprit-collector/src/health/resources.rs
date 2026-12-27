//! A fixed number of numeric measurements. Never retain paths, range keys or payloads.
use super::{CollectorHealth, DeliveryProblem, Result, locate_error};
use serde::Serialize;
use std::io::{self, Write};

#[derive(Clone, Copy, Default, Serialize)]
pub struct JournalBytes {
    pub database: Option<u64>,
    pub wal: Option<u64>,
}

#[derive(Clone, Copy, Default, Serialize)]
pub struct LocalResources {
    pub resident_bytes: Option<u64>,
    pub anonymous_bytes: Option<u64>,
    pub peak_resident_bytes: Option<u64>,
    pub written_bytes: Option<u64>,
    pub cancelled_write_bytes: Option<u64>,
    pub outbox: JournalBytes,
    pub archive: JournalBytes,
    pub delivery: JournalBytes,
    pub fleet: JournalBytes,
    pub scratch_bytes: Option<u64>,
}

#[derive(Serialize)]
pub struct ServiceStatus {
    uptime_seconds: u64,
    resources: LocalResources,
    queues: Option<Queues>,
}

#[derive(Serialize)]
struct Queues {
    charged_bytes: u64,
    pending_captures: u32,
    archive_pending: u32,
    archive_quarantined: u32,
    undelivered: u64,
    delivery_pending: u32,
    delivery_quarantined: u32,
    oldest_pending_age_seconds: Option<i64>,
}

impl CollectorHealth {
    /// A failed refresh must not turn a previous queue sample into a current observation.
    pub fn status(&self, resources: LocalResources, refreshed: bool) -> Result<ServiceStatus> {
        let mut state = self.state.lock().map_err(|_| locate_error!(DeliveryProblem::Storage.error()))?;
        state.resources = resources;
        let queues = match (&state.outbox, &state.archive_backlog, &state.undelivered) {
            (Some(outbox), Some(archive), Some(delivery)) if refreshed => Some(Queues {
                charged_bytes: outbox.sample.charged_bytes,
                pending_captures: outbox.sample.unarchived,
                archive_pending: archive.pending,
                archive_quarantined: archive.quarantined,
                undelivered: delivery.count,
                delivery_pending: delivery.backlog.pending,
                delivery_quarantined: delivery.backlog.quarantined,
                oldest_pending_age_seconds: delivery.backlog.oldest_pending_collection_ms.map(|collected| {
                    let now = crate::clock::now().timestamp_millis();
                    now.saturating_sub(collected).max(0) / 1_000
                }),
            }),
            _ => None,
        };
        Ok(ServiceStatus { uptime_seconds: state.started.elapsed().as_secs(), resources, queues })
    }
}

impl LocalResources {
    pub(super) fn write_metrics(&self, out: &mut impl Write) -> io::Result<()> {
        for (name, value) in [
            ("resident_bytes", self.resident_bytes),
            ("anonymous_bytes", self.anonymous_bytes),
            ("peak_resident_bytes", self.peak_resident_bytes),
            ("written_bytes_total", self.written_bytes),
            ("cancelled_write_bytes_total", self.cancelled_write_bytes),
        ] {
            if let Some(value) = value {
                writeln!(out, "culprit_collector_process_{name} {value}")?;
            }
        }
        for (owner, journal) in
            [("outbox", self.outbox), ("archive", self.archive), ("delivery", self.delivery), ("fleet", self.fleet)]
        {
            for (file, bytes) in [("database", journal.database), ("wal", journal.wal)] {
                if let Some(bytes) = bytes {
                    writeln!(out, "culprit_collector_journal_bytes{{owner=\"{owner}\",file=\"{file}\"}} {bytes}")?;
                }
            }
        }
        if let Some(bytes) = self.scratch_bytes {
            writeln!(out, "culprit_collector_scratch_bytes {bytes}")?;
        }
        Ok(())
    }
}

#[test]
fn a_status_joins_the_same_queue_observations_and_omits_unavailable_metrics() {
    use super::tests;
    use culprit_protocol::DeliveryBacklog;
    let health = tests::health();
    let mut sample = tests::status(0);
    sample.charged_bytes = 41;
    sample.unarchived = 5;
    health.outbox(&sample).unwrap();
    health.archive_backlog(DeliveryBacklog { pending: 3, ..Default::default() }).unwrap();
    health.backlog("example", DeliveryBacklog { pending: 2, quarantined: 1, ..Default::default() }, 7).unwrap();
    let measured = LocalResources {
        resident_bytes: Some(3010),
        written_bytes: Some(501),
        scratch_bytes: Some(0),
        fleet: JournalBytes { database: Some(651), wal: Some(163) },
        ..Default::default()
    };
    let status = health.status(measured, true).unwrap();
    let queues = status.queues.unwrap();
    assert_eq!((queues.charged_bytes, queues.pending_captures), (41, 5));
    assert_eq!(
        (queues.archive_pending, queues.undelivered, queues.delivery_pending, queues.delivery_quarantined),
        (3, 7, 2, 1)
    );
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    for expected in [
        "culprit_collector_process_resident_bytes 3010",
        "culprit_collector_process_written_bytes_total 501",
        "culprit_collector_scratch_bytes 0",
        "culprit_collector_journal_bytes{owner=\"fleet\",file=\"database\"} 651",
        "culprit_collector_journal_bytes{owner=\"fleet\",file=\"wal\"} 163",
    ] {
        assert!(metrics.lines().any(|line| line == expected), "{expected}");
    }
    assert!(!metrics.contains("process_anonymous_bytes"));
    assert!(health.status(LocalResources::default(), false).unwrap().queues.is_none());
    let partial = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert!(!partial.contains("culprit_collector_journal_bytes"));
}
