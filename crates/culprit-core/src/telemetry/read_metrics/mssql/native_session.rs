//! Private source-session proof and a public numerical projection. Neither is a native-cost approval.
#[cfg(test)]
export_bindings!(NativeSessionReadWork,);

use crate::telemetry::CollectionDescription;
use culprit_model::error::Result;
use culprit_model::{error_detail::DeliveryProblem, plan::digest};
use culprit_protocol::read_metrics::NativeWork;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use culprit_mssql::resources::session_read::qualification::accounting::{self, SessionBinding};

pub type MssqlQualificationReadWork = accounting::MssqlQualificationReadWork<NativeSessionReadWork>;
pub type ReadPhaseAccounting = accounting::ReadPhaseAccounting<NativeSessionReadWork>;

#[cfg(test)]
mod qualification {
    mod tests;
}

use culprit_mssql::resources::session_read::{
    MAX_NATIVE_SESSION_WORK_BYTES, NativeSessionReadSummary, SessionReadSource,
};
use culprit_protocol::read_metrics::NativeReadSettlement;

/// Concrete accounting is recursive through the host's read-metrics and observation union.
pub type MssqlSessionReadWork =
    culprit_mssql::resources::session_read::MssqlSessionReadWork<MssqlQualificationReadWork>;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(tag = "profile", content = "observation", rename_all = "kebab-case")]
pub enum NativeSessionReadWork {
    Engine(crate::facts::EngineFact),
}
impl From<MssqlSessionReadWork> for NativeSessionReadWork {
    fn from(work: MssqlSessionReadWork) -> Self {
        Self::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlSessionReadWork(Box::new(work))))
    }
}
impl SessionBinding for NativeSessionReadWork {
    fn as_mssql(&self) -> Option<&MssqlSessionReadWork> {
        match self {
            Self::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlSessionReadWork(work))) => {
                Some(work)
            }
            Self::Engine(_) => None,
        }
    }
}
impl NativeSessionReadWork {
    /// Scheduling uses the acquisition owner, which can be a physical member
    /// behind a logical database history. Never grant a qualification from it.
    pub fn record_cost(&self, source: &CollectionDescription, cost: &mut culprit_protocol::read_metrics::ReadCost) {
        let Some(work) = self.as_mssql() else { return };
        if let Some(owner) = source.query_history().and_then(|history| history.acquisition_owner.as_deref()) {
            if owner.target == source.target {
                work.charge(owner, cost);
            }
        } else if let Ok(owner) = source.activity_read_context().or_else(|_| source.snapshot_read_context()) {
            work.charge(&owner, cost);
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
        self.is_valid()
            && self.as_mssql().is_some_and(|work| {
                work.measures_source(session_owner(source), source.observation_window(), || database_writable(source))
            })
    }
}

impl NativeWork for NativeSessionReadWork {
    type Source = CollectionDescription;
    type Summary = NativeSessionReadSummary;

    // A failed fresh acquisition may retain an explicit unavailable-accounting record without ever
    // observing a native session. Other unavailable states can follow native work and are not empty.
    fn is_unobserved_after_failed_acquisition(&self) -> bool {
        self.is_valid() && self.as_mssql().is_some_and(MssqlSessionReadWork::is_unobserved_after_failed_acquisition)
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
        let binding = work.owner_binding(source.map(session_owner), || source.and_then(database_writable));
        Ok(work.summary(reference, binding))
    }
}

fn session_owner(source: &CollectionDescription) -> SessionReadSource<'_> {
    SessionReadSource { target: &source.target, partition: &source.partition }
}

fn database_writable(source: &CollectionDescription) -> Option<bool> {
    source
        .activity_read_context()
        .or_else(|_| source.snapshot_read_context())
        .ok()
        .and_then(|context| context.database_writable)
}

#[cfg(test)]
mod tests;
