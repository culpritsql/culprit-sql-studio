//! Preserve the admitted MARS root and idle population through the original Workspace archive.
use super::{Captured, OwnedCaptures};
use culprit_core::{
    RecentClientPopulationCoverage, Result,
    telemetry::{CollectionSelection, NativeActivityIdentity},
};
use culprit_mssql::{activity::MssqlActivityPoint, row::invalid_data};
use culprit_mssql_provider::{
    MssqlProvider, SourceReadMetrics,
    native_test_support::{CensusArchive, MeasurementReceipt, receipt_directory, run_mars_case, save_cost_receipt},
};
use culprit_protocol::activity::ActivityFrame;
use culprit_read::cancellation::CollectionCancellation;
use serde_json::json;

#[derive(Default)]
struct WorkspaceArchive(Option<OwnedCaptures>);

#[async_trait::async_trait(?Send)]
impl CensusArchive for WorkspaceArchive {
    type Original = Captured;

    fn measurement_receipt(work: SourceReadMetrics) -> MeasurementReceipt {
        let bound = culprit_core::facts::mssql::bind_reader_work(work);
        MeasurementReceipt { valid: bound.is_valid(), metrics: serde_json::json!(bound) }
    }

    fn validate_measurement(work: &SourceReadMetrics) -> bool {
        let work = culprit_core::facts::mssql::bind_reader_work(SourceReadMetrics {
            client: work.client.clone(),
            session: work.session.clone(),
        });
        work.is_valid()
            && !work.has_unconfirmed_work()
            && work.active_tasks == 0
            && work.untracked_tasks == 0
            && work.native_session_work.is_some()
            && work.templates.iter().all(|template| {
                template.failures == 0
                    && template.timeouts == 0
                    && template.cancellations == 0
                    && template.unconfirmed_cancellations == 0
            })
    }

    fn validate_frame(frame: &ActivityFrame<MssqlActivityPoint>) -> Result<()> {
        use culprit_core::facts::mssql::{bind_activity_point, bind_census_description};
        let _ = culprit_core::telemetry::ActivityCensusRead::new(
            bind_census_description(&frame.context, frame.snapshot.clone()),
            frame.rows.iter().cloned().map(bind_activity_point).collect(),
            true,
        )?;
        Ok(())
    }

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
