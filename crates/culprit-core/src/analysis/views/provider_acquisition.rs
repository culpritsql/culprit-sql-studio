//! Pure current-provider acquisition interpretation. It never attaches a historical source or native identity.
use super::source_overhead::work;
use crate::{ProviderAcquisitionReport, ProviderAcquisitionSummary, RecordedProviderAcquisition};
use culprit_checks::views::source_overhead::provider;
use culprit_model::{format, t};
use culprit_protocol::SourceAdmissionRoute;
use culprit_protocol::provider_observation::ProviderReadKind;

pub fn explain_snapshot(snapshot: &crate::SnapshotDraft) -> Option<Box<ProviderAcquisitionReport>> {
    let report = match snapshot.provider_acquisition()? {
        RecordedProviderAcquisition::Available { summary } => {
            let route_matches = matches!(summary.route.as_ref(), Some(SourceAdmissionRoute::SavedConnection { name }) if name == &snapshot.connection);
            if summary.kind != ProviderReadKind::Scan
                || summary.engine.as_ref() != Some(&snapshot.server.engine)
                || !route_matches
            {
                invalid()
            } else {
                explain(summary)
            }
        }
        RecordedProviderAcquisition::Unavailable { reason } => {
            ProviderAcquisitionReport::Unavailable { reason: reason.render() }
        }
    };
    Some(Box::new(report))
}
fn invalid() -> ProviderAcquisitionReport {
    ProviderAcquisitionReport::Unavailable { reason: t!("view.provider_acquisition.invalid") }
}

pub fn explain(summary: &ProviderAcquisitionSummary) -> ProviderAcquisitionReport {
    if !summary.is_valid() {
        return invalid();
    }
    let readers = summary.readers.iter().map(|reader| {
        Ok(provider::Reader {
            reader_id: reader.reader_id,
            queries: reader.queries,
            work: reader.work.as_deref().map(work).transpose()?,
            setup_accounting: reader.setup_accounting,
            setup_queries: reader.setup_queries,
            setup_work: reader.setup_work.as_deref().map(work).transpose()?,
        })
    });
    let Ok(accounting) = provider::explain(summary.native_disposition, &summary.coverage, readers) else {
        return invalid();
    };
    ProviderAcquisitionReport::Available {
        evidence: Box::new(summary.clone()),
        title: t!("view.provider_acquisition.title"),
        summary: t!(
            "view.provider_acquisition.summary",
            elapsed = format::duration(summary.client_elapsed_ms),
            readers = format::count(summary.readers.len() as f64)
        ),
        settlement: accounting.settlement,
        coverage: accounting.coverage,
        total_admissions: accounting.total_admissions,
        readers: accounting.readers,
        limitations: vec![
            t!("view.provider_acquisition.limit.client"),
            t!("view.provider_acquisition.limit.counts"),
            t!("view.provider_acquisition.limit.route"),
            t!("view.source_overhead.limit.preview"),
        ],
    }
}
#[cfg(test)]
mod tests;
