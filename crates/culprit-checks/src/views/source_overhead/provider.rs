//! Admission totals require complete reader coverage and known treatment of setup work.
use super::{Work, WorkScope, explain_work};
use culprit_model::{Result, reports::provider_acquisition::ProviderReaderExplanation, t};
use culprit_protocol::provider_observation::{ProviderReadCoverage, ProviderReadDisposition, ProviderSetupAccounting};

pub struct Reader<'a> {
    pub reader_id: u32,
    pub queries: Option<u32>,
    pub work: Option<Work<'a>>,
    pub setup_accounting: ProviderSetupAccounting,
    pub setup_queries: Option<u32>,
    pub setup_work: Option<Work<'a>>,
}

impl Reader<'_> {
    fn admissions(&self) -> Option<u64> {
        let own = u64::from(self.queries?);
        match self.setup_accounting {
            ProviderSetupAccounting::IncludedInReaderWork | ProviderSetupAccounting::NotApplicable => Some(own),
            ProviderSetupAccounting::Separate => Some(own + u64::from(self.setup_queries?)),
            ProviderSetupAccounting::Unknown => None,
        }
    }

    fn explain(self) -> ProviderReaderExplanation {
        ProviderReaderExplanation {
            reader_id: self.reader_id,
            work: explain_work(self.work, WorkScope::Provider),
            setup_work: (self.setup_accounting == ProviderSetupAccounting::Separate)
                .then(|| explain_work(self.setup_work, WorkScope::Provider)),
        }
    }
}

pub struct Accounting {
    pub settlement: String,
    pub coverage: String,
    pub total_admissions: Option<String>,
    pub readers: Vec<ProviderReaderExplanation>,
}

pub fn explain<'a>(
    disposition: ProviderReadDisposition,
    coverage: &ProviderReadCoverage,
    observations: impl IntoIterator<Item = Result<Reader<'a>>>,
) -> Result<Accounting> {
    let mut total = (*coverage == ProviderReadCoverage::Complete).then_some(0_u64);
    let mut readers = Vec::new();
    for observation in observations {
        let reader = observation?;
        total = total.and_then(|total| total.checked_add(reader.admissions()?));
        readers.push(reader.explain());
    }
    let settlement = match disposition {
        ProviderReadDisposition::NotStarted => t!("view.provider_acquisition.native.not_started"),
        ProviderReadDisposition::Quiescent => t!("view.provider_acquisition.native.quiescent"),
        ProviderReadDisposition::Unconfirmed => t!("view.provider_acquisition.native.unconfirmed"),
    };
    let coverage = match coverage {
        ProviderReadCoverage::Complete => t!("view.provider_acquisition.coverage.complete"),
        ProviderReadCoverage::Partial { .. } => t!("view.provider_acquisition.coverage.partial"),
        ProviderReadCoverage::Unavailable { .. } => t!("view.provider_acquisition.coverage.unavailable"),
    };

    Ok(Accounting { settlement, coverage, total_admissions: total.map(|total| total.to_string()), readers })
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::error_detail::DeliveryProblem;

    fn reader(reader_id: u32, setup_accounting: ProviderSetupAccounting) -> Reader<'static> {
        Reader {
            reader_id,
            setup_accounting,
            queries: Some(u32::MAX),
            setup_queries: (setup_accounting == ProviderSetupAccounting::Separate).then_some(1),
            work: None,
            setup_work: None,
        }
    }

    #[test]
    fn totals_count_each_admission_once_across_different_setup_owners() {
        let report = explain(
            ProviderReadDisposition::Quiescent,
            &ProviderReadCoverage::Complete,
            [
                Ok(reader(1, ProviderSetupAccounting::Separate)),
                Ok(reader(2, ProviderSetupAccounting::IncludedInReaderWork)),
                Ok(reader(3, ProviderSetupAccounting::NotApplicable)),
            ],
        )
        .unwrap();
        assert_eq!(report.total_admissions, Some((3 * u64::from(u32::MAX) + 1).to_string()));
        assert!(report.readers[0].setup_work.is_some());
        assert!(report.readers[1..].iter().all(|reader| reader.setup_work.is_none()));
    }

    #[test]
    fn unknown_setup_withholds_the_total_and_late_errors_refuse_all_reader_output() {
        let unknown = reader(1, ProviderSetupAccounting::Unknown);
        let report =
            explain(ProviderReadDisposition::Quiescent, &ProviderReadCoverage::Complete, [Ok(unknown)]).unwrap();
        assert_eq!(report.total_admissions, None);
        let result = explain(
            ProviderReadDisposition::Quiescent,
            &ProviderReadCoverage::Complete,
            [Ok(reader(1, ProviderSetupAccounting::Separate)), Err(DeliveryProblem::Integrity.error())],
        );
        assert!(result.is_err());
    }
}
