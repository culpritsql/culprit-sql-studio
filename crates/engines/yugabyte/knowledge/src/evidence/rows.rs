//! YugabyteDB's facts with the types of the host that keeps them.

use super::{YsqlTerminationObservation, YugabyteFact};
use culprit_protocol::maintenance_progress::MaintenanceProgressSnapshot;
use culprit_protocol::{
    own_rows::{HostRow, LendsMut, RequestIn},
    request_work::FocusedRequestResult,
};

/// YugabyteDB's facts with the types of the host that keeps them in this row.
pub type FactIn<Row> = YugabyteFact<MaintenanceProgressSnapshot<FocusedRequestResult<RequestIn<Row>>, Row>>;

/// The host's row, as YugabyteDB sees it.
pub trait OwnRow: HostRow + LendsMut<FactIn<Self>> {}

impl<Row> OwnRow for Row where Row: HostRow + LendsMut<FactIn<Row>> {}

/// The query whose end this row records. `None` is a row of another read.
pub fn ended_query<Row: OwnRow>(row: &Row) -> Option<&YsqlTerminationObservation> {
    if let YugabyteFact::Termination(ended) = row.lend()? { Some(ended) } else { None }
}
