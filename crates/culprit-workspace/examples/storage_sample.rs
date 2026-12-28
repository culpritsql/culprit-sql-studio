//! Controlled native-shaped corpus through the actual pure view, not a live measurement or source approval.

#[path = "../../../tests/support/capture_fixtures/mod.rs"]
pub mod capture_fixtures;
#[path = "support/recordings.rs"]
mod recordings;

use crate::capture_fixtures::mssql_test_ext::StorageRead;
use crate::capture_fixtures::storage::StorageCase;
use crate::capture_fixtures::storage::storage_evidence;
use culprit_core::telemetry::*;
use culprit_model::error_detail::DeliveryProblem;
use std::collections::BTreeMap;
fn main() -> Result<(), Box<dyn std::error::Error>> {
    culprit_model::i18n::scope("en", generate)
}
fn generate() -> Result<(), Box<dyn std::error::Error>> {
    let mut reports = BTreeMap::new();
    for (name, case) in [
        ("exact", StorageCase::Exact),
        ("readonly_offline", StorageCase::ReadOnlyOffline),
        ("unknown", StorageCase::Unknown),
        ("partial", StorageCase::Partial),
        ("unavailable", StorageCase::Denied),
        ("file_census", StorageCase::FileCensus),
        ("file_census_unknown_usage", StorageCase::FileCensusUnknownUsage),
        ("file_census_unknown_basis", StorageCase::FileCensusUnknownBasis),
        ("file_census_partial", StorageCase::FileCensusPartial),
        ("file_census_denied", StorageCase::FileCensusDenied),
        ("file_census_log_denied", StorageCase::FileCensusLogDenied),
        ("file_census_large", StorageCase::FileCensusLarge),
    ] {
        let (source, rows) = storage_evidence(case);
        let rows = rows
            .into_iter()
            .map(|row| {
                let TelemetryRecord::Operational(row) = row else { return Err(DeliveryProblem::Integrity.error()) };
                Ok(row)
            })
            .collect::<culprit_model::error::Result<Vec<_>>>()?;
        reports.insert(
            name,
            culprit_mssql::resources::space::report::explain(&StorageRead::from_source(&source, &rows, true)?)?,
        );
    }
    let path = recordings::folder().join("storage.sample.json");
    std::fs::write(path, serde_json::to_string_pretty(&reports)? + "\n")?;
    Ok(())
}
