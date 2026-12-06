//! Preserve the admitted MARS root and idle population through the original Workspace archive.
use super::{Captured, OwnedCaptures};
use culprit_core::{NativeActivityIdentity, RecentClientPopulationCoverage, Result, telemetry::CollectionSelection};
use culprit_mssql::row::invalid_data;
use culprit_mssql_provider::{
    MssqlProvider,
    native_test_support::{CensusArchive, receipt_directory, run_mars_case, save_cost_receipt},
};
use culprit_read::cancellation::CollectionCancellation;
use serde_json::json;

#[derive(Default)]
struct WorkspaceArchive(Option<OwnedCaptures>);

#[async_trait::async_trait(?Send)]
impl CensusArchive for WorkspaceArchive {
    type Original = Captured;

    async fn capture(
        &mut self,
        provider: MssqlProvider,
        mars: &NativeActivityIdentity,
        root: &str,
        idle_sessions: usize,
        cancellation: &CollectionCancellation,
    ) -> Result<Captured> {
        let captures = self.0.insert(OwnedCaptures::new(provider)?);
        let captured = Box::pin(captures.capture(CollectionSelection::plain_activity(), cancellation)).await?;
        if !(7..=8).contains(&captured.manifest.source_queries) {
            return Err(invalid_data());
        }
        captured.with_activity_frame(|frame| {
            let report = culprit_core::analysis::session_census::explain_frame(frame)?;
            let entry = report.entries.iter().find(|entry| &entry.activity.session == mars).ok_or_else(invalid_data)?;
            let id = entry
                .fields
                .iter()
                .find(|field| field.key == "idle_connection_id")
                .and_then(|field| field.value.as_deref());
            if id != Some(root) || !entry.idle || entry.activity.request.is_some() || entry.reference.is_none() {
                return Err(invalid_data());
            }
            let recent = &report.recent_clients;
            if recent.coverage != RecentClientPopulationCoverage::CompleteOriginalCensus
                || recent.groups.grouped_sessions < idle_sessions as u32
                || recent.window_ms != 3_600_000
                || recent.groups.entries.iter().any(|group| {
                    group
                        .fields
                        .iter()
                        .any(|field| field.key == "request_connection_tokens" && field.value.as_deref() != Some("0"))
                })
            {
                return Err(invalid_data());
            }
            Ok(())
        })?;
        save_cost_receipt(
            &receipt_directory(),
            "idle-connection-factory-original",
            &json!({"manifest":captured.manifest,"records":captured.records,"source_cost_qualified":false,
                    "source_queries_are_separate_from_five_measured_rounds":true}),
        )?;
        Ok(captured)
    }

    async fn verify(&mut self, original: &Captured) -> Result<()> {
        self.0.as_mut().ok_or_else(invalid_data)?.verify_retained(original).await
    }
}

#[tokio::test]
#[ignore = "requires the explicit owned SQL Server and SqlClient MARS fixture"]
async fn owned_census_idle_connections_measure_small_medium_and_require_real_mars_and_foreign_request_witnesses()
-> Result<()> {
    run_mars_case(&mut WorkspaceArchive::default()).await
}

#[test]
fn actual_census_cost_case_future_stays_below_four_kibibytes_without_opening_a_database() {
    let mut archive = WorkspaceArchive::default();
    let work = run_mars_case(&mut archive);
    assert!(std::mem::size_of_val(&work) <= 4096, "native case future embeds excessive owned work");
}
