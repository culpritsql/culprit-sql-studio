//! Project the original sealed capture into the SQL Server qualification policy.

use crate::telemetry::NativeDataset;
use crate::{RecipeQualificationAssessment, telemetry::*};
use culprit_model::error::Result;
use culprit_mssql::resources::session_read::NativeSessionIntervalSummary;
use culprit_mssql::resources::session_read::qualification::accounting::SessionBinding;
use culprit_mssql::resources::session_read::qualification::{measurement_interval, qualification_gaps};

pub fn assess_recipe_qualification(
    manifest: &CollectionManifest,
    source: &CollectionDescription,
) -> Result<RecipeQualificationAssessment> {
    let dataset = source.observation.snapshot().and_then(|snapshot| match snapshot.dataset {
        SnapshotDataset::Native(NativeDataset::Mssql(dataset)) => Some(dataset),
        _ => None,
    });
    let measured = captured_measurement(manifest, source);
    let paid_window = manifest.read_metrics.as_ref().is_some_and(|metrics| {
        metrics
            .native_session_work
            .as_deref()
            .and_then(NativeSessionReadWork::as_mssql)
            .and_then(|work| work.qualification_work.as_ref())
            .is_some_and(|paid| {
                paid.aggregate_budget == manifest.request.budget && paid.covers_source(metrics, manifest.source_queries)
            })
    });
    Ok(RecipeQualificationAssessment::Refuse(qualification_gaps(
        dataset,
        measured.as_deref(),
        paid_window,
        manifest.source_queries,
    )))
}

fn captured_measurement(
    manifest: &CollectionManifest,
    source: &CollectionDescription,
) -> Option<Box<NativeSessionIntervalSummary>> {
    if manifest.description.as_ref() != Some(source) {
        return None;
    }
    let metrics = manifest.read_metrics.as_ref()?;
    if metrics.has_unconfirmed_work() {
        return None;
    }
    let work = metrics.native_session_work.as_deref()?.as_mssql()?;
    let measured = work.interval.as_ref()?.context.target.database()?;
    let captured = source.observation.snapshot()?;
    let summary = metrics.summary(Some(source)).ok()?.native_session_work?;
    measurement_interval(
        *summary,
        measured,
        source.target.database()?,
        &captured.observed_from,
        &captured.observed_until,
    )
}
