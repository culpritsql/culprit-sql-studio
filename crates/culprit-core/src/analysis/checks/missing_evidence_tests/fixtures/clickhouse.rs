use culprit_check_kit::test_support::ScanFixture;
use culprit_clickhouse_knowledge::{
    evidence::{
        ClickHouseDiskSpace, ClickHouseObservation, ClickHousePopulation, ClickHouseQueryFamily,
        ClickHouseQueryResources, ClickhouseFact, SCAN_OBSERVATION_SOURCE,
    },
    reads::{Asked, DeclaredCapture, Effort, Identity, Parameters, Reach, Session, Window, part_limits::PartLimits},
};
use culprit_model::{
    Result,
    plan::{DefinitionPayload, PayloadUnavailable},
};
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
        server_run: None,
        uptime_s: 864_000,
        version: "26.8.36.3".into(),
        observed_at: "2026-12-26 20:44:51.659438".into(),
        timezone: "UTC".into(),
    };
    let window = Window::ending(owner.clock().unwrap(), 60).unwrap();
    let read = PartLimits::SAVED;
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let answers = Answers(PART_LIMITS);
    let mut effort = Effort::of(1);
    let asked = Asked::about(&owner, &window, "");
    let capture = runtime.block_on(read.capture(&answers, &asked, &window, read.read.row_limit, &mut effort));
    let capture = capture.unwrap();
    assert!(capture.part.is_none());
    scan_of(capture.rows)
}

/// A client that takes the rows of an export so slowly that the statement mostly waits for it.
pub(super) fn with_a_slow_client() -> SnapshotDraft {
    let (executions, elapsed_ms, max_ms) = (4, 40_000, 10_500);
    let resources = ClickHouseQueryResources {
        latency_samples: executions,
        p95_ms: Some(10_500.0),
        stddev_ms: 500.0,
        network_send_us: Some(30_000_000),
        ..Default::default()
    };
    let family = ClickHouseQueryFamily {
        resources: Some(Box::new(resources)),
        node: "node-a".into(),
        database: DATABASE.into(),
        family: "4211".into(),
        from: ScanFixture::WINDOW_START.into(),
        until: ScanFixture::TAKEN_AT.into(),
        population: ClickHousePopulation { executions, elapsed_ms, families: 1, parts: vec![] },
        parts: vec![],
        first_seen: ScanFixture::WINDOW_START.into(),
        last_seen: ScanFixture::TAKEN_AT.into(),
        sample: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        executions,
        failures: 0,
        elapsed_ms,
        max_ms,
        rows_read: 1_000_000,
        bytes_read: 0,
        rows_returned: 1_000_000,
    };
    let statement = family.statement("SELECT id, body FROM documents".into());
    // The query log has a statement's waits in the same row as its times, so no read of its own speaks for them.
    let node = fixture(&culprit_clickhouse_portable::PROFILE)
        .unread(culprit_model::coverage::sources::QUERY_WAITS)
        .with(|fields| (fields.server.started_at, fields.pressure) = (None, None))
        .query(&statement.id.clone(), &statement.text.clone(), |query| *query = statement);
    draft(node, &[])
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
