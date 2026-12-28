//! Project the original sealed capture into the SQL Server qualification policy.

use crate::mssql::telemetry::*;
use culprit_core::RecipeQualificationAssessment;
use culprit_core::telemetry::NativeDataset;
use culprit_model::error::Result;
use culprit_mssql::resources::session_read::qualification::assess_captured_qualification;
use culprit_protocol::read_metrics::session_work::HoldsSessionWork;

pub(crate) fn assess_recipe_qualification(
    manifest: &CollectionManifest,
    source: &CollectionDescription,
) -> Result<RecipeQualificationAssessment> {
    let dataset = source.observation.snapshot().and_then(|snapshot| match snapshot.dataset {
        SnapshotDataset::Native(NativeDataset::Mssql(dataset)) => Some(dataset),
        _ => None,
    });
    let metrics = manifest.read_metrics.as_ref();
    let work = metrics.and_then(|m| m.native_session_work.as_deref()).and_then(HoldsSessionWork::session_work);
    let summary_work = metrics.and_then(|m| m.summary(Some(source)).ok()?.native_session_work).map(|b| *b);
    let bounds = source.observation.snapshot().map(|s| (s.observed_from.as_str(), s.observed_until.as_str()));
    let gaps = assess_captured_qualification(
        dataset,
        manifest.description.as_ref() == Some(source),
        metrics.is_none_or(ReadWorkMetrics::has_unconfirmed_work),
        work,
        summary_work,
        source.target.database(),
        bounds,
        &manifest.request.budget,
        manifest.source_queries,
        |paid| metrics.is_some_and(|m| paid.covers_source(m, manifest.source_queries)),
    );
    Ok(RecipeQualificationAssessment::Refuse(gaps))
}
