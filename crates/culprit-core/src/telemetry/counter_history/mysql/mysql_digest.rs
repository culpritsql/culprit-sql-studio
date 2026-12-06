//! Compare work per execution within one native digest lifetime across two adjacent windows.
use super::*;
mod frame;
pub use frame::MysqlDigestFrame;

use culprit_mysql_knowledge::digest_history::digest_birth;
pub use culprit_mysql_knowledge::digest_history::{MYSQL_DIGEST_SOURCE, MysqlDigestReading, MysqlDigestRegression};

pub(in crate::telemetry::counter_history) fn matches_after(
    regression: &MysqlDigestRegression,
    source: &CollectionDescription,
    record: &TelemetryRecord,
) -> bool {
    frame::read(source, &DiagnosticOriginalRow { reference: &regression.end.reference, record })
        .is_some_and(|(digest, point)| digest == &regression.digest && point == regression.end)
}
