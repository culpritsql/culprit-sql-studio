//! Preserve the admitted MARS root and idle population through the original Workspace archive.
use super::{Captured, OwnedCaptures};
use culprit_core::telemetry::CollectionSelection;
use culprit_model::{NativeActivityIdentity, error::Result};
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql::{activity::MssqlActivityPoint, row::invalid_data};
use culprit_mssql_provider::{
    MssqlProvider,
    native_test_support::{
        CensusArchive, MarsActorChild, MeasurementReceipt, receipt_directory, run_mars_case, save_cost_receipt,
    },
};
use culprit_protocol::activity::ActivityFrame;
use culprit_protocol::reports::session_census_report::RecentClientPopulationCoverage;
use culprit_read::cancellation::CollectionCancellation;
use serde_json::json;
use std::{ffi::OsString, path::Path, process::Stdio};

struct OwnedMarsActor(culprit_process::OwnedChild);

#[async_trait::async_trait(?Send)]
impl MarsActorChild for OwnedMarsActor {
    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        let status = self.0.child.try_wait()?;
        if status.is_some() {
            self.0.finished = true;
        }
        Ok(status)
    }

    async fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        let status = self.0.child.wait().await?;
        self.0.finished = true;
        Ok(status)
    }
}

#[derive(Default)]
struct WorkspaceArchive(Option<OwnedCaptures>);

#[async_trait::async_trait(?Send)]
impl CensusArchive for WorkspaceArchive {
    type Original = Captured;

    fn measurement_receipt(work: SourceReadMetrics) -> MeasurementReceipt {
        let bound = culprit_core::telemetry::ReadWorkMetrics::from(work);
        MeasurementReceipt { valid: bound.is_valid(), metrics: serde_json::json!(bound) }
    }

    fn validate_measurement(work: &SourceReadMetrics) -> bool {
        let work = culprit_core::telemetry::ReadWorkMetrics::from(SourceReadMetrics {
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

    fn spawn_actor(&self, dll: &Path, envs: &[(&str, OsString)]) -> std::io::Result<Box<dyn MarsActorChild>> {
        let mut command = culprit_process::command_with_env_sets(
            "dotnet",
            &[
                culprit_process::BASE_ENV,
                &["PATH", "DOTNET_ROOT", "DOTNET_CLI_HOME", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"],
            ],
        );
        command
            .arg(dll)
            .envs(envs.iter().map(|(key, value)| (*key, value.as_os_str())))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Ok(Box::new(OwnedMarsActor(culprit_process::OwnedChild::spawn(command)?)))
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
