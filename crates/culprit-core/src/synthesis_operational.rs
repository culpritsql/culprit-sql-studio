//! The union installs the concrete operational interpretations used by retained readers.
use culprit_protocol::{OperationalDomain, OperationalMeaning};
mod clickhouse;

use crate::{DerivedQuery, Finding, SnapshotDraft as Snapshot, WindowTelemetry, telemetry::*};

pub struct OperationalFacts;

impl OperationalDomain for OperationalFacts {
    type Read = CapturedOperationalRead;
    type Snapshot = Snapshot;
    type Row = TelemetryRecord;
    type Finding = Finding;
    type Query = DerivedQuery;
    type Window = WindowTelemetry;
    type Description = CollectionDescription;
}

pub type OperationalProjector = dyn OperationalMeaning<OperationalFacts>;
