//! Run the installed SQL Server binding under the shared sealed capture fixture.
use super::MssqlBinding;
use culprit_collector_host::{
    analytical::test_support::{fixture_capture_route, native_capture},
    capture::{CaptureAdmission, SourceFactory},
    outbox::{CompletedCaptureBudget, CompletedCaptureLookup, CompletedSnapshot},
};
use culprit_core::{Result, TelemetryProvider, telemetry::*};
use culprit_mssql_provider::{MssqlProvider, native_test_support::shutdown_state};
use culprit_read::cancellation::CollectionCancellation;
use std::sync::Arc;

mod backup_history;
mod blocking;
mod catalog;
mod cdc;
mod census;
mod change_feed;
mod current_work;
mod history;
mod jobs;
mod native_failures;
mod page_wait;
mod pool_operational;
mod readable_member;
mod replica_workload;
mod rowgroups;
