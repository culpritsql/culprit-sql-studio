//! MySQL's facts with the types of the host that keeps them.

use super::MysqlFact;
use crate::jobs::MysqlScheduledEvent;
use culprit_protocol::{
    activity::{ActivityBlockingFocusResult, RequestPoint},
    captured_snapshot::CapturedSnapshotRead,
    own_rows::{HostRow, LendsMut},
};

type RequestIn<Row> = RequestPoint<<Row as HostRow>::Session, <Row as HostRow>::Lock>;

/// MySQL's facts with the types of the host that keeps them in this row.
pub type FactIn<Row> =
    MysqlFact<Row, CapturedSnapshotRead<<Row as HostRow>::Source, Row>, ActivityBlockingFocusResult<RequestIn<Row>>>;

/// The host's row, as MySQL sees it.
pub trait OwnRow: HostRow + LendsMut<FactIn<Self>> {}

impl<Row> OwnRow for Row where Row: HostRow + LendsMut<FactIn<Row>> {}

/// The event that this row records, with the source and the key it was saved under. `None` is a row of another read, or
/// one whose key or source isn't its own.
pub fn scheduled_event<Row: OwnRow>(row: &Row) -> Option<(&str, &str, &MysqlScheduledEvent)> {
    let MysqlFact::MysqlScheduledEvent(event) = row.lend()? else { return None };
    let sample = row.sample();
    row.is_valid().then_some((sample.source.as_str(), sample.key, event))
}
