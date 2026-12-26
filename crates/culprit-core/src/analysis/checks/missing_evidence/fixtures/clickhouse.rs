use culprit_clickhouse_knowledge::{
    evidence::{ClickHouseDiskSpace, ClickHouseObservation, ClickhouseFact, SCAN_OBSERVATION_SOURCE},
    reads::{DeclaredRead, Identity, Parameters, PartLimits, Session, Window},
};
use culprit_model::Result;
use culprit_protocol::SourceShutdown;
use serde_json::json;

use super::{draft, fixture};
use crate::{Observation, ObservationBody, SnapshotDraft};

const NODE: &str = "node-a";
const DATABASE: &str = "sales";
const OBSERVED_US: i64 = 1_577_880_000_500_000;

/// A node whose only local disk is 95% full.
pub(super) fn on_a_full_disk() -> SnapshotDraft {
    scan_of(vec![ClickHouseObservation::DiskSpace(ClickHouseDiskSpace {
        node: NODE.into(),
        database: DATABASE.into(),
        observed_us: OBSERVED_US,
        disk: "default".into(),
        available_bytes: 5 << 30,
        total_bytes: 100 << 30,
    })])
}

/// A table with 1,200 parts in one partition. Each insert waits from 1,000 on and fails from 3,000 on.
pub(super) fn with_a_crowded_partition() -> SnapshotDraft {
    let answer = json!({ "data": [{
        "node": NODE,
        "database": DATABASE,
        "observed_us": OBSERVED_US,
        "table": "orders",
        "partition_id": "all",
        "active_parts": 1_200,
        "bytes_on_disk": 1_200_000,
        "slows_from": 1_000,
        "refuses_from": 3_000,
        "largest_average_bytes": 1_u64 << 30,
    }] });
    let server = Answers(answer.to_string());
    let owner = Identity {
        node: NODE.into(),
        database: DATABASE.into(),
        database_uuid: "00000000-0000-0000-0000-000000000000".into(),
        server_uuid: "00000000-0000-0000-0000-000000000001".into(),
        uptime_s: 864_000,
        version: "26.8.36.3".into(),
        observed_at: "2020-01-01 12:00:00.500000".into(),
        timezone: "UTC".into(),
    };
    let window = Window::ending(owner.clock().unwrap(), 60).unwrap();
    let read = PartLimits::READ;
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let capture = runtime.block_on(read.capture_health(&server, &owner, &window, read.row_limit)).unwrap();
    assert!(capture.complete);
    scan_of(capture.rows)
}

fn scan_of(rows: Vec<ClickHouseObservation>) -> SnapshotDraft {
    let mut scan = draft(fixture(&culprit_clickhouse_portable::PROFILE), &[rows[0].source_name()]);
    scan.observations.extend(rows.into_iter().map(|row| {
        let body = ObservationBody::Engine(ClickhouseFact::Observation(Box::new(row)).into());
        Observation::server(SCAN_OBSERVATION_SOURCE, body)
    }));
    scan
}

/// A server that gives the same answer to each question.
struct Answers(String);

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

    async fn query(&self, _: &'static str, _: Parameters) -> Result<Vec<u8>> {
        Ok(self.0.clone().into_bytes())
    }
}
