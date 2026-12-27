//! The report on the progress of maintenance, with the command and the wait of every engine that reports one.

use crate::{NativeMaintenanceCommand, NativeMaintenanceWait};
use culprit_protocol::reports::maintenance_progress_report as protocol;

pub type MaintenanceProgressEntry = protocol::MaintenanceProgressEntry<NativeMaintenanceCommand, NativeMaintenanceWait>;
pub type MaintenanceProgressReport =
    protocol::MaintenanceProgressReport<NativeMaintenanceCommand, NativeMaintenanceWait>;
