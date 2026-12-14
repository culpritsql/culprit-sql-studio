//! Normal provider operations never borrow authority from historical captures.
use super::{WorkScope, explain_work};
use culprit_check_kit::acquisition::ExplainNativeWork;
use culprit_model::{EngineId, Result, format, reports::provider_acquisition::ProviderReaderExplanation, t};
use culprit_protocol::{
    SourceAdmissionRoute,
    provider_observation::{
        ProviderAcquisitionReport, ProviderAcquisitionSummary, ProviderReadCoverage, ProviderReadDisposition,
        ProviderReadKind, ProviderReaderSummary, ProviderSetupAccounting, RecordedProviderAcquisition,
    },
    read_metrics::NativeSummary,
};
use serde::Serialize;

pub fn explain_scan<Summary>(
    recorded: &RecordedProviderAcquisition<Summary>,
    engine: &EngineId,
    connection: &str,
) -> ProviderAcquisitionReport<Summary>
where
    Summary: NativeSummary + ExplainNativeWork + Serialize + Clone,
{
    match recorded {
        RecordedProviderAcquisition::Available { summary } => {
            let route_matches = matches!(summary.route.as_ref(), Some(SourceAdmissionRoute::SavedConnection { name }) if name == connection);
            if summary.kind != ProviderReadKind::Scan || summary.engine.as_ref() != Some(engine) || !route_matches {
                invalid()
            } else {
                explain(summary)
            }
        }
        RecordedProviderAcquisition::Unavailable { reason } => {
            ProviderAcquisitionReport::Unavailable { reason: reason.render() }
        }
    }
}

fn invalid<Summary>() -> ProviderAcquisitionReport<Summary> {
    ProviderAcquisitionReport::Unavailable { reason: t!("view.provider_acquisition.invalid") }
}

pub fn explain<Summary>(summary: &ProviderAcquisitionSummary<Summary>) -> ProviderAcquisitionReport<Summary>
where
    Summary: NativeSummary + ExplainNativeWork + Serialize + Clone,
{
    if !summary.is_valid() {
        return invalid();
    }
    let Ok((total_admissions, readers)) = explain_readers(&summary.coverage, &summary.readers) else {
        return invalid();
    };
    let settlement = match summary.native_disposition {
        ProviderReadDisposition::NotStarted => t!("view.provider_acquisition.native.not_started"),
        ProviderReadDisposition::Quiescent => t!("view.provider_acquisition.native.quiescent"),
        ProviderReadDisposition::Unconfirmed => t!("view.provider_acquisition.native.unconfirmed"),
    };
    let coverage = match &summary.coverage {
        ProviderReadCoverage::Complete => t!("view.provider_acquisition.coverage.complete"),
        ProviderReadCoverage::Partial { .. } => t!("view.provider_acquisition.coverage.partial"),
        ProviderReadCoverage::Unavailable { .. } => t!("view.provider_acquisition.coverage.unavailable"),
    };

    ProviderAcquisitionReport::Available {
        evidence: Box::new(summary.clone()),
        title: t!("view.provider_acquisition.title"),
        summary: t!(
            "view.provider_acquisition.summary",
            elapsed = format::duration(summary.client_elapsed_ms),
            readers = format::count(summary.readers.len() as f64)
        ),
        settlement,
        coverage,
        total_admissions,
        readers,
        limitations: vec![
            t!("view.provider_acquisition.limit.client"),
            t!("view.provider_acquisition.limit.counts"),
            t!("view.provider_acquisition.limit.route"),
            t!("view.source_overhead.limit.preview"),
        ],
    }
}

fn admissions<Summary>(reader: &ProviderReaderSummary<Summary>) -> Option<u64> {
    let own = u64::from(reader.queries?);
    match reader.setup_accounting {
        ProviderSetupAccounting::IncludedInReaderWork | ProviderSetupAccounting::NotApplicable => Some(own),
        ProviderSetupAccounting::Separate => Some(own + u64::from(reader.setup_queries?)),
        ProviderSetupAccounting::Unknown => None,
    }
}

fn explain_readers<Summary: ExplainNativeWork>(
    coverage: &ProviderReadCoverage,
    observations: &[ProviderReaderSummary<Summary>],
) -> Result<(Option<String>, Vec<ProviderReaderExplanation>)> {
    let mut total = (*coverage == ProviderReadCoverage::Complete).then_some(0_u64);
    let mut readers = Vec::with_capacity(observations.len());
    for reader in observations {
        total = total.and_then(|total| total.checked_add(admissions(reader)?));
        readers.push(ProviderReaderExplanation {
            reader_id: reader.reader_id,
            work: explain_work(reader.work.as_deref(), WorkScope::Provider)?,
            setup_work: (reader.setup_accounting == ProviderSetupAccounting::Separate)
                .then(|| explain_work(reader.setup_work.as_deref(), WorkScope::Provider))
                .transpose()?,
        });
    }
    Ok((total.map(|total| total.to_string()), readers))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{error_detail::DeliveryProblem, reports::source_overhead::SourceNativeIntervalExplanation};
    use culprit_protocol::{provider_observation::ProviderReaderDisposition, read_metrics::ReadWorkSummary};

    struct RejectedInterval;

    impl ExplainNativeWork for RejectedInterval {
        fn explain_native_interval(&self) -> Result<SourceNativeIntervalExplanation> {
            Err(DeliveryProblem::Integrity.error())
        }
    }

    fn reader(reader_id: u32, setup_accounting: ProviderSetupAccounting) -> ProviderReaderSummary<RejectedInterval> {
        ProviderReaderSummary {
            reader_id,
            engine: EngineId::from_static("fixture-first"),
            disposition: ProviderReaderDisposition::Quiescent,
            setup_accounting,
            queries: Some(u32::MAX),
            setup_queries: (setup_accounting == ProviderSetupAccounting::Separate).then_some(1),
            work: None,
            setup_work: None,
        }
    }

    #[test]
    fn totals_count_each_admission_once_across_different_setup_owners() {
        let (total, readers) = explain_readers(
            &ProviderReadCoverage::Complete,
            &[
                reader(1, ProviderSetupAccounting::Separate),
                reader(2, ProviderSetupAccounting::IncludedInReaderWork),
                reader(3, ProviderSetupAccounting::NotApplicable),
            ],
        )
        .unwrap();
        assert_eq!(total, Some((3 * u64::from(u32::MAX) + 1).to_string()));
        assert!(readers[0].setup_work.is_some());
        assert!(readers[1..].iter().all(|reader| reader.setup_work.is_none()));
    }

    #[test]
    fn unknown_setup_withholds_the_total_and_late_errors_refuse_all_reader_output() {
        let unknown = reader(1, ProviderSetupAccounting::Unknown);
        let (total, _) = explain_readers(&ProviderReadCoverage::Complete, &[unknown]).unwrap();
        assert_eq!(total, None);
        let mut late = reader(2, ProviderSetupAccounting::Separate);
        late.setup_work = Some(Box::new(ReadWorkSummary {
            connection_work: None,
            active_tasks: 0,
            untracked_tasks: 0,
            templates: Vec::new(),
            native_session_work: Some(Box::new(RejectedInterval)),
        }));
        let result =
            explain_readers(&ProviderReadCoverage::Complete, &[reader(1, ProviderSetupAccounting::Separate), late]);
        assert!(result.is_err());
    }
}
