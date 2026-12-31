//! The failures in the error log of MySQL and MariaDB.

use crate::{facts::MysqlFact, native_failures::error_log::MysqlErrorLogObservation};
use culprit_model::native_failures::NativeFailureBatch;
use culprit_protocol::own_failures::OwnFailures;

impl<Observed, Read, Focus> OwnFailures for MysqlFact<Observed, Read, Focus> {
    type Event = MysqlErrorLogObservation;

    fn event(&self) -> Option<&MysqlErrorLogObservation> {
        let Self::MysqlErrorLog(row) = self else { return None };
        Some(row)
    }

    fn of_batch(failures: NativeFailureBatch<MysqlErrorLogObservation>) -> Self {
        Self::ErrorLog(Box::new(failures))
    }
}
