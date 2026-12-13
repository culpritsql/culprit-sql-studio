//! Optimizer admission is shared context. Gateway counts do not identify a request's pool or a memory holder.
#[cfg(test)]
export_bindings!(CompilerAdmissionSnapshot,);

use super::{CollectionDescription, NativeReadContext, Result};
use crate::telemetry::valid_key;
use crate::telemetry::{ActivityObservation, CompilationAdmissionMembership, SourceObservation};
use culprit_model::ObservationBounds;
use culprit_model::error::Error;
use culprit_mssql::request_work::compiler::CompilerParticipants;
use culprit_protocol::ActivityWaitClass;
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
        return Err(culprit_model::locate_error!(invalid()));
    };
    if row.source != crate::source_id::COMPILATION_GATEWAYS || counters.key()? != row.key {
        return Err(culprit_model::locate_error!(invalid()));
    }
    CompilerGatewayFacts::from_counters(counters)
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
pub struct CompilerAdmissionSnapshot {
    pub source: String,
    /// None when the existing reader acquired neither native clocks nor member authority. Host clocks and a
    /// separately pooled probe cannot fill this field or qualify a relationship to another read.
    pub context: Option<NativeReadContext>,
    pub observations: Vec<crate::Observation>,
}

impl CompilerAdmissionSnapshot {
    pub(crate) fn fits_database(&self, database: &str) -> bool {
        self.observations.iter().all(|row| match &row.body {
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::CompilerWaiter(waiter),
            )) => waiter.request.database_context_is_consistent(database),
            _ => true,
        })
    }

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
pub struct CompilerAdmissionReferences(CompilerParticipants);
impl CompilerAdmissionReferences {
    pub fn record(&mut self, row: &crate::Observation) {
        if row.source != crate::source_id::COMPILATION_GATEWAYS {
            return;
        }
        match &row.body {
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::CompilerWaiter(_),
            )) => self.0.record_waiter(),
            crate::ObservationBody::CounterSet(counters) => self.0.record_gateway(&counters.identity),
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
        self.matches_result(result)
    }

    pub(in crate::telemetry) fn matches_result(
        &self,
        result: &crate::telemetry::ActivityCompilationAdmissionFocusResult,
    ) -> bool {
        result.is_valid()
            && self.0.matches(result.membership == CompilationAdmissionMembership::Observed, &result.gateways)
    }
}
