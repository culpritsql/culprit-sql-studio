//! Private source-session proof and a public numerical projection. Neither is a native-cost approval.
#[cfg(test)]
export_bindings!(NativeSessionReadWork,);

use crate::telemetry::CollectionDescription;
use culprit_model::error::Result;
use culprit_model::{error_detail::DeliveryProblem, plan::digest};
use culprit_protocol::read_metrics::NativeWork;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod qualification;
pub use qualification::{MssqlQualificationReadWork, ReadPhaseAccounting};

use culprit_mssql::resources::session_read::{MAX_NATIVE_SESSION_WORK_BYTES, SessionReadSource};
use culprit_mssql::resources::session_read::{
    NativeReadOwnerBinding, NativeReadSettlement, NativeReadWorkIssue, NativeReadWorkState, NativeSessionReadSummary,
};

/// Concrete accounting is recursive through the host's read-metrics and observation union.
pub type MssqlSessionReadWork =
    culprit_mssql::resources::session_read::MssqlSessionReadWork<MssqlQualificationReadWork>;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(tag = "profile", content = "observation", rename_all = "kebab-case")]
pub enum NativeSessionReadWork {
    Engine(crate::facts::EngineFact),
}
impl NativeSessionReadWork {
    pub fn mssql(work: MssqlSessionReadWork) -> Self {
        Self::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlSessionReadWork(Box::new(work))))
    }

    pub fn as_mssql(&self) -> Option<&MssqlSessionReadWork> {
        match self {
            Self::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlSessionReadWork(work))) => {
                Some(work)
            }
            Self::Engine(_) => None,
        }
    }

    pub fn as_mssql_mut(&mut self) -> Option<&mut MssqlSessionReadWork> {
        match self {
            Self::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlSessionReadWork(work))) => {
                Some(work)
            }
            Self::Engine(_) => None,
        }
    }

    pub fn settlement(&self) -> NativeReadSettlement {
        self.as_mssql().map_or(NativeReadSettlement::Unconfirmed, |work| work.settlement)
    }

    /// Engine-neutral check that this work holds a settled, source-bound native server-side cost measurement
    /// overlapping `source.observation`'s window with settled qualification phases.
    pub fn has_settled_measurement_for(&self, source: &CollectionDescription) -> bool {
        let Ok(summary) = self.summary(Some(source)) else {
            return false;
        };
        if summary.state != NativeReadWorkState::Settled
            || summary.issue.is_some()
            || summary.binding == NativeReadOwnerBinding::Contradictory
            || summary.interval.is_none()
        {
            return false;
        }
        self.as_mssql().is_some_and(|mssql| {
            mssql.issue.is_none()
                && mssql.settlement == NativeReadSettlement::Quiescent
                && mssql.qualification_work.as_deref().is_none_or(MssqlQualificationReadWork::phases_settled)
                && mssql.interval.as_deref().is_some_and(|interval| {
                    interval.context.target == source.target
                        && interval.latest.is_some()
                        && interval.has_comparable_counters()
                        && interval_overlaps_source_window(
                            &interval.context.observed_from,
                            &interval.context.observed_until,
                            source.observation_window(),
                        )
                })
        })
    }
}

impl NativeWork for NativeSessionReadWork {
    type Source = CollectionDescription;
    type Summary = NativeSessionReadSummary;

    // A failed fresh acquisition may retain an explicit unavailable-accounting record without ever
    // observing a native session. Other unavailable states can follow native work and are not empty.
    fn is_unobserved_after_failed_acquisition(&self) -> bool {
        self.is_valid()
            && self.as_mssql().is_some_and(|work| {
                work.settlement == NativeReadSettlement::Quiescent
                    && work.issue == Some(NativeReadWorkIssue::NativeScopeUnqualified)
                    && work.interval.is_none()
                    && work.qualification_work.is_none()
            })
    }
    fn is_valid(&self) -> bool {
        self.as_mssql().is_some_and(|work| work.is_valid(MssqlQualificationReadWork::is_valid))
            && serde_json::to_vec(self).is_ok_and(|bytes| bytes.len() <= MAX_NATIVE_SESSION_WORK_BYTES)
    }
    /// Native ownership settlement is independent of interval availability and cost qualification.
    fn is_settled(&self) -> bool {
        self.is_valid() && self.settlement() == NativeReadSettlement::Quiescent
    }

    fn has_unconfirmed_work(&self) -> bool {
        self.as_mssql().is_none_or(MssqlSessionReadWork::has_unconfirmed_work)
    }
    fn summary(&self, source: Option<&CollectionDescription>) -> Result<NativeSessionReadSummary> {
        if !self.is_valid() {
            return Err(DeliveryProblem::Integrity.error());
        }
        let reference = digest(&serde_json::to_vec(self).map_err(|_| DeliveryProblem::Integrity.error())?);
        let work = self.as_mssql().ok_or_else(|| DeliveryProblem::Integrity.error())?;
        let binding = work.interval.as_ref().map_or(NativeReadOwnerBinding::Unverified, |interval| {
            interval.binding(
                source.map(|source| SessionReadSource { target: &source.target, partition: &source.partition }),
                || {
                    source.and_then(|source| {
                        source
                            .activity_read_context()
                            .or_else(|_| source.snapshot_read_context())
                            .ok()
                            .and_then(|context| context.database_writable)
                    })
                },
            )
        });
        Ok(work.summary(reference, binding))
    }
}

fn interval_overlaps_source_window(
    interval_from: &str,
    interval_until: &str,
    source_window: Option<(&str, &str)>,
) -> bool {
    let Some((src_from, src_until)) = source_window else {
        return true;
    };
    let parse = |raw: &str| chrono::DateTime::parse_from_rfc3339(raw).ok();
    match (parse(interval_from), parse(interval_until), parse(src_from), parse(src_until)) {
        (Some(int_from), Some(int_until), Some(src_from), Some(src_until)) => {
            int_from <= int_until && src_from <= src_until && int_from <= src_until && src_from <= int_until
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests;
