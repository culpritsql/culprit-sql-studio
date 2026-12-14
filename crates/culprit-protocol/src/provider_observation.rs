//! Coverage, settlement and setup accounting recorded by an observed provider operation.
use crate::{
    SourceAdmissionRoute,
    read_metrics::{NativeSummary, ReadWorkSummary, has_unconfirmed_client_work},
    required_nullable,
};
use culprit_model::{EngineId, time::ObservationBounds};
use culprit_model::{Error, ErrorCode, error_detail::CollectionStop};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod report;
pub use report::{ObservedProbeAttempt, ObservedScanAttempt, ProviderAcquisitionReport, RecordedProviderAcquisition};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ProviderReadDisposition {
    NotStarted,
    Quiescent,
    Unconfirmed,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ProviderReadGap {
    NotInstrumented,
    PartialReaderCoverage,
    UnhookedEnrichment,
    UnhookedCancellation,
    OmittedReaders,
    ReaderAbandoned,
    MissingReaderSnapshot,
    MissingSetupSnapshot,
    UntrackedTasks,
    InvalidObservation,
    Oversized,
    ClientClockChanged,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ProviderReadCoverage {
    Complete,
    Partial { gaps: Vec<ProviderReadGap> },
    Unavailable { reason: ProviderReadGap },
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ProviderSetupAccounting {
    Unknown,
    IncludedInReaderWork,
    Separate,
    NotApplicable,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ProviderReadKind {
    Probe,
    Scan,
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ProviderReaderDisposition {
    Pending,
    Quiescent,
    Unconfirmed,
    Abandoned,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ProviderReadFailure {
    pub code: ErrorCode,
    #[serde(deserialize_with = "required_nullable")]
    pub stop: Option<CollectionStop>,
}
impl ProviderReadFailure {
    pub fn from_error(error: &Error) -> Self {
        let stop = match error.detail {
            Some(culprit_model::error::ErrorDetail::CollectionStopped(reason)) => Some(reason),
            _ => None,
        };
        Self { code: error.code, stop }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ProviderFactoryOutcome {
    Pending,
    Constructed,
    Rejected { code: ErrorCode },
    Abandoned,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ProviderFactorySpan {
    pub client_started_at: String,
    #[serde(deserialize_with = "required_nullable")]
    pub client_finished_at: Option<String>,
    #[serde(deserialize_with = "required_nullable")]
    pub client_elapsed_ms: Option<f64>,
    pub outcome: ProviderFactoryOutcome,
}

pub const MAX_PROVIDER_READERS: usize = 32;
pub const MAX_PROVIDER_ACQUISITION_BYTES: usize = 128 * 1024;
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
#[serde(bound(deserialize = "Summary: Deserialize<'de>"))]
pub struct ProviderReaderSummary<Summary> {
    pub reader_id: u32,
    pub engine: EngineId,
    pub setup_accounting: ProviderSetupAccounting,
    #[serde(deserialize_with = "required_nullable")]
    pub queries: Option<u32>,
    #[serde(deserialize_with = "required_nullable")]
    pub setup_queries: Option<u32>,
    #[serde(deserialize_with = "required_nullable")]
    pub work: Option<Box<ReadWorkSummary<Summary>>>,
    #[serde(deserialize_with = "required_nullable")]
    pub setup_work: Option<Box<ReadWorkSummary<Summary>>>,
    pub disposition: ProviderReaderDisposition,
}
impl<Summary> ProviderReaderSummary<Summary> {
    fn valid_setup(&self) -> bool {
        match self.setup_accounting {
            ProviderSetupAccounting::Unknown
            | ProviderSetupAccounting::IncludedInReaderWork
            | ProviderSetupAccounting::NotApplicable => self.setup_queries.is_none() && self.setup_work.is_none(),
            ProviderSetupAccounting::Separate => true,
        }
    }
    fn complete_setup(&self) -> bool {
        match self.setup_accounting {
            ProviderSetupAccounting::Unknown => false,
            ProviderSetupAccounting::IncludedInReaderWork | ProviderSetupAccounting::NotApplicable => {
                self.valid_setup()
            }
            ProviderSetupAccounting::Separate => {
                self.setup_queries.is_some() && self.setup_work.as_deref().is_some_and(settled_work)
            }
        }
    }
    /// Missing measurements are unknown work. A frozen client record uses these same
    /// requirements when accepting a claim of complete coverage.
    pub fn coverage_gaps(&self) -> impl Iterator<Item = ProviderReadGap> {
        let missing_reader = self.queries.is_none() || self.work.is_none();
        let unsettled = self.disposition != ProviderReaderDisposition::Quiescent
            || self.work.as_deref().is_some_and(|work| !settled_work(work))
            || self.setup_work.as_deref().is_some_and(|work| !settled_work(work));
        let untracked = [self.work.as_deref(), self.setup_work.as_deref()]
            .into_iter()
            .flatten()
            .any(|work| work.untracked_tasks > 0);
        [
            missing_reader.then_some(ProviderReadGap::MissingReaderSnapshot),
            (!self.complete_setup()).then_some(ProviderReadGap::MissingSetupSnapshot),
            unsettled.then_some(ProviderReadGap::ReaderAbandoned),
            untracked.then_some(ProviderReadGap::UntrackedTasks),
        ]
        .into_iter()
        .flatten()
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ProviderAcquisitionSummary<Summary> {
    pub observation_id: String,
    pub kind: ProviderReadKind,
    #[serde(deserialize_with = "required_nullable")]
    pub route: Option<SourceAdmissionRoute>,
    #[serde(deserialize_with = "required_nullable")]
    pub engine: Option<EngineId>,
    pub client_started_at: String,
    pub client_finished_at: String,
    pub client_elapsed_ms: f64,
    pub native_disposition: ProviderReadDisposition,
    pub coverage: ProviderReadCoverage,
    #[serde(deserialize_with = "required_nullable")]
    pub factory: Option<Box<ProviderFactorySpan>>,
    #[serde(deserialize_with = "required_nullable")]
    pub original_failure: Option<ProviderReadFailure>,
    #[serde(deserialize_with = "required_nullable")]
    pub finalization_failure: Option<ProviderReadFailure>,
    pub readers: Vec<ProviderReaderSummary<Summary>>,
    pub omitted_readers: u32,
}
impl<Summary> ProviderAcquisitionSummary<Summary> {
    pub fn is_valid(&self) -> bool
    where
        Summary: NativeSummary + Serialize,
    {
        valid_observation_id(&self.observation_id)
            && self.route.as_ref().is_none_or(|route| route.matches_observation(&self.observation_id))
            && valid_client_time(&self.client_started_at)
            && valid_client_time(&self.client_finished_at)
            && valid_elapsed(self.client_elapsed_ms)
            && self.readers.len() <= MAX_PROVIDER_READERS
            && self.readers.iter().enumerate().all(|(index, reader)| {
                reader.reader_id > 0
                    && !self.readers[..index].iter().any(|before| before.reader_id == reader.reader_id)
                    && reader.valid_setup()
                    && reader.work.as_ref().is_none_or(|work| work.is_valid())
                    && reader.setup_work.as_ref().is_none_or(|work| work.is_valid())
            })
            && match &self.coverage {
                ProviderReadCoverage::Complete => {
                    self.has_ordered_client_clocks()
                        && self.omitted_readers == 0
                        && self.readers.iter().all(|reader| reader.coverage_gaps().next().is_none())
                }
                ProviderReadCoverage::Partial { gaps } => {
                    !gaps.is_empty()
                        && (self.has_ordered_client_clocks() || gaps.contains(&ProviderReadGap::ClientClockChanged))
                        && gaps.iter().enumerate().all(|(index, gap)| !gaps[..index].contains(gap))
                }
                ProviderReadCoverage::Unavailable { .. } => true,
            }
            && self.factory.as_ref().is_none_or(|factory| {
                valid_client_time(&factory.client_started_at)
                    && match factory.outcome {
                        ProviderFactoryOutcome::Pending => {
                            factory.client_finished_at.is_none() && factory.client_elapsed_ms.is_none()
                        }
                        _ => {
                            factory.client_finished_at.as_deref().is_some_and(valid_client_time)
                                && factory.client_elapsed_ms.is_some_and(valid_elapsed)
                        }
                    }
            })
            && culprit_model::serialization::json_size(self, MAX_PROVIDER_ACQUISITION_BYTES).is_ok()
    }
    pub fn has_ordered_client_clocks(&self) -> bool {
        ObservationBounds::new(&self.client_started_at, &self.client_finished_at).is_some()
    }
}
fn settled_work<Summary>(work: &ReadWorkSummary<Summary>) -> bool {
    !has_unconfirmed_client_work(work.connection_work.as_deref(), work.active_tasks, &work.templates)
        && work.untracked_tasks == 0
        && work.connection_work.as_ref().is_none_or(|connection| connection.has_complete_observation_roster())
}
pub fn valid_observation_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn valid_client_time(value: &str) -> bool {
    ObservationBounds::new(value, value).is_some()
}
fn valid_elapsed(value: f64) -> bool {
    value.is_finite() && value >= 0.0
}

#[cfg(test)]
mod tests {
    use super::{ProviderReadGap, ProviderReaderDisposition, ProviderReaderSummary, ProviderSetupAccounting};
    use crate::read_metrics::ReadWorkSummary;
    use culprit_model::EngineId;

    #[test]
    fn complete_coverage_requires_distinct_reader_and_setup_evidence_before_and_after_replay() {
        let work = ReadWorkSummary::<()> {
            connection_work: None,
            templates: Vec::new(),
            native_session_work: None,
            active_tasks: 0,
            untracked_tasks: 0,
        };
        let mut reader = ProviderReaderSummary {
            reader_id: 1,
            engine: EngineId::from_static("fixture-first"),
            setup_accounting: ProviderSetupAccounting::Separate,
            queries: Some(0),
            setup_queries: Some(0),
            work: Some(Box::new(work.clone())),
            setup_work: Some(Box::new(work)),
            disposition: ProviderReaderDisposition::Quiescent,
        };
        let assert_gaps = |reader: &ProviderReaderSummary<()>, expected: &[ProviderReadGap]| {
            assert_eq!(reader.coverage_gaps().collect::<Vec<_>>(), expected);
            let wire = serde_json::to_value(reader).unwrap();
            let saved = serde_json::from_value::<ProviderReaderSummary<()>>(wire).unwrap();
            assert_eq!(saved.coverage_gaps().collect::<Vec<_>>(), expected);
        };
        assert_gaps(&reader, &[]);
        reader.setup_queries = None;
        assert_gaps(&reader, &[ProviderReadGap::MissingSetupSnapshot]);
        reader.setup_queries = Some(0);
        reader.work.as_mut().unwrap().untracked_tasks = 1;
        assert_gaps(&reader, &[ProviderReadGap::ReaderAbandoned, ProviderReadGap::UntrackedTasks]);
        reader.work = None;
        assert_gaps(&reader, &[ProviderReadGap::MissingReaderSnapshot]);
        let mut wire = serde_json::to_value(reader).unwrap();
        wire.as_object_mut().unwrap().remove("work");
        assert!(serde_json::from_value::<ProviderReaderSummary<()>>(wire).is_err());
    }
}
