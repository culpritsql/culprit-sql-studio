//! Optimizer admission is shared context. Gateway counts do not identify a request's pool or a memory holder.
use super::{CollectionDescription, NativeReadContext, Result};
use crate::telemetry::valid_key;
use crate::telemetry::{ActivityObservation, ActivityWaitClass, CompilationAdmissionMembership, SourceObservation};
use crate::{Error, Observation};
use culprit_model::NativeIdentity;
use culprit_model::ObservationBounds;
use culprit_protocol::CollectionStop;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

#[cfg(test)]
use culprit_mssql::request_work::compiler::GATEWAY_OBJECT;
pub use culprit_mssql::request_work::compiler::{
    CompilerGatewayFacts, MAX_COMPILER_GATEWAYS, MAX_FOCUSED_COMPILER_GATEWAYS,
};

pub type CompilerWaiterObservation =
    culprit_mssql::request_work::compiler::CompilerWaiterObservation<ActivityObservation>;

impl culprit_mssql::request_work::compiler::CompilationWaitRequest for ActivityObservation {
    fn waiting_for_compilation(&self) -> bool {
        self.wait.as_ref().is_some_and(|wait| wait.class == Some(ActivityWaitClass::CompilationAdmission))
    }
}

pub fn compiler_gateway_facts(row: &crate::Observation) -> Result<CompilerGatewayFacts<'_>> {
    let crate::ObservationBody::CounterSet(counters) = &row.body else {
        return Err(crate::locate_error!(invalid()));
    };
    if row.source != crate::source_id::COMPILATION_GATEWAYS || counters.key()? != row.key {
        return Err(crate::locate_error!(invalid()));
    }
    CompilerGatewayFacts::from_counters(counters)
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct CompilerAdmissionSnapshot {
    pub source: String,
    /// None when the existing reader acquired neither native clocks nor member authority. Host clocks and a
    /// separately pooled probe cannot fill this field or qualify a relationship to another read.
    pub context: Option<NativeReadContext>,
    pub observations: Vec<crate::Observation>,
}

impl CompilerAdmissionSnapshot {
    pub fn is_valid(&self) -> bool {
        let mut keys = BTreeSet::new();
        valid_key(&self.source)
            && self.context.as_ref().is_none_or(NativeReadContext::is_valid)
            && self.observations.len() <= MAX_COMPILER_GATEWAYS + 1
            && self.observations.iter().all(|row| {
                row.source == self.source
                    && row.is_valid()
                    && keys.insert(&row.key)
                    && match &row.body {
                        crate::ObservationBody::CounterSet(_) => crate::telemetry::compiler_gateway_facts(row).is_ok(),
                        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                            crate::facts::MssqlFact::CompilerWaiter(waiter),
                        )) => self.context.as_ref().is_some_and(|context| {
                            ObservationBounds::new(&context.observed_from, &context.observed_until)
                                .is_some_and(|bounds| bounds.contains(&waiter.observed_at))
                                && context.target.database().is_none_or(|database| {
                                    waiter.request.database_context_is_consistent(&database.database)
                                })
                        }),
                        _ => false,
                    }
            })
            && self
                .observations
                .iter()
                .filter(|row| {
                    matches!(
                        row.body,
                        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                            crate::facts::MssqlFact::CompilerWaiter(_)
                        ))
                    )
                })
                .count()
                <= 1
    }
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
pub(in crate::telemetry) mod tests;

#[derive(Default)]
pub struct CompilerAdmissionReferences {
    gateways: BTreeSet<NativeIdentity>,
    waiters: usize,
    duplicate: bool,
}
impl CompilerAdmissionReferences {
    pub fn record(&mut self, row: &crate::Observation) {
        if row.source != crate::source_id::COMPILATION_GATEWAYS {
            return;
        }
        match &row.body {
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::CompilerWaiter(_),
            )) => self.waiters += 1,
            crate::ObservationBody::CounterSet(counters) => {
                self.duplicate |= !self.gateways.insert(counters.identity.clone())
            }
            _ => (),
        }
    }
    pub fn complete(&self, source: Option<&CollectionDescription>) -> bool {
        let Some(SourceObservation::Snapshot {
            header: None,
            scope:
                Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedCompilationAdmissionScope {
                    result,
                    ..
                })),
            ..
        }) = source.map(|source| &source.observation)
        else {
            return true;
        };
        !self.duplicate
            && result.is_valid()
            && self.waiters == usize::from(result.membership == CompilationAdmissionMembership::Observed)
            && self.gateways.len() == result.gateways.len()
            && result.gateways.iter().all(|identity| self.gateways.contains(identity))
    }
}
