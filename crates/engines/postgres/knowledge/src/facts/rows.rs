//! PostgreSQL's facts with the types of the host that keeps them.

use super::PostgresFact;
use culprit_model::{native_counters::NativeCounterSet, replication::NativeReplicationSample};
use culprit_protocol::{
    activity::ActivityRequestFocus,
    own_rows::{HostRow, LendsMut, RequestIn},
    request_work::FocusedRequestResult,
};

/// PostgreSQL's facts with the types of the host that keeps them in this row.
pub type FactIn<Row> = PostgresFact<
    Row,
    FocusedRequestResult<RequestIn<Row>>,
    RequestIn<Row>,
    ActivityRequestFocus<RequestIn<Row>>,
    NativeCounterSet,
    NativeReplicationSample,
>;

/// The host's row, as PostgreSQL sees it.
pub trait OwnRow: HostRow + LendsMut<FactIn<Self>> {}

impl<Row> OwnRow for Row where Row: HostRow + LendsMut<FactIn<Row>> {}
