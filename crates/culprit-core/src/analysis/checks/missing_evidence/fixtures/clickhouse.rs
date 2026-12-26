use culprit_clickhouse_knowledge::{
    evidence::{ClickHouseDiskSpace, ClickHouseObservation, ClickhouseFact, SCAN_OBSERVATION_SOURCE},
    reads::{DeclaredRead, Effort, Identity, Parameters, PartLimits, Reach, Session, Window},
};
use culprit_model::Result;
use culprit_protocol::SourceShutdown;

use super::{draft, fixture};
use crate::{Observation, ObservationBody, SnapshotDraft};

const DATABASE: &str = "sales";

/// What ClickHouse 26.8.36.3 answered to this read. The table got `parts_to_delay_insert=60` and
/// `parts_to_throw_insert=200`, then no merges and 80 inserts. With the second limit at 70, the next insert failed.
const PART_LIMITS: &str = include_str!("clickhouse/part_limits.json");

/// A node whose only local disk is 95% full.
pub(super) fn on_a_full_disk() -> SnapshotDraft {
    scan_of(vec![ClickHouseObservation::DiskSpace(ClickHouseDiskSpace {
        node: "node-a".into(),
        database: DATABASE.into(),
        observed_us: 1_577_880_000_500_000,
        disk: "default".into(),
        available_bytes: 5 << 30,
        total_bytes: 100 << 30,
    })])
}

/// A table with so many parts that each insert waits.
pub(super) fn with_a_crowded_partition() -> SnapshotDraft {
    let owner = Identity {
        node: "ed71ed9743c3".into(),
        database: DATABASE.into(),
        database_uuid: "00000000-0000-0000-0000-000000000000".into(),
        server_uuid: "00000000-0000-0000-0000-000000000001".into(),
        uptime_s: 864_000,
        version: "26.8.36.3".into(),
        observed_at: "2026-12-26 20:44:51.659438".into(),
        timezone: "UTC".into(),
    };
    let window = Window::ending(owner.clock().unwrap(), 60).unwrap();
    let read = PartLimits::READ;
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let answers = Answers(PART_LIMITS);
    let mut effort = Effort::of(1);
    let capture = runtime.block_on(read.capture_health(&answers, &owner, &window, read.row_limit, &mut effort));
    let capture = capture.unwrap();
    assert!(capture.complete);
    scan_of(capture.rows)
}

fn scan_of(rows: Vec<ClickHouseObservation>) -> SnapshotDraft {
    let node = fixture(&culprit_clickhouse_portable::PROFILE)
        .with(|fields| (fields.server.started_at, fields.pressure) = (None, None));
    let mut scan = draft(node, &[rows[0].source_name()]);
    scan.observations.extend(rows.into_iter().map(|row| {
        let body = ObservationBody::Engine(ClickhouseFact::Observation(Box::new(row)).into());
        Observation::server(SCAN_OBSERVATION_SOURCE, body)
    }));
    scan
}

/// A server that gives the same answer to each question.
struct Answers(&'static str);

impl Session for Answers {
    fn endpoint_labels(&self) -> &str {
        ""
    }

    fn profiled(&self) -> bool {
        false
    }

    fn remember_version(&self, _: &str) {}

    fn shutdown(&self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }

    async fn query(&self, _: &'static str, _: Parameters, _: Reach) -> Result<Vec<u8>> {
        Ok(self.0.as_bytes().to_vec())
    }
}
