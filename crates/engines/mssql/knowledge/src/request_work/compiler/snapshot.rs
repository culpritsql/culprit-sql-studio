//! The gateway population may contain at most one affected waiter. Its acquisition context is independent of
//! scan time, and an unavailable native clock cannot authenticate a waiter.
use super::{MAX_COMPILER_GATEWAYS, focus::CompilerEvidence};
use crate::{
    facts::snapshot::original_rows, operations::compiler_receipts::CompilerInput,
    request_work::participant::RequestObservation,
};
use culprit_model::ObservationBounds;
use culprit_protocol::NativeReadContext;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api=culprit_model)]
pub struct CompilerAdmissionSnapshot<Row> {
    pub source: String,
    /// None when the existing reader acquired neither native clocks nor member authority. Host clocks and a
    /// separately pooled probe cannot fill this field or qualify a relationship to another read.
    pub context: Option<NativeReadContext>,
    pub observations: Vec<Row>,
}

impl<Row: CompilerEvidence> CompilerAdmissionSnapshot<Row> {
    pub fn fits_database(&self, database: &str) -> bool {
        self.observations.iter().all(|row| match row.compiler_sample() {
            Some(CompilerInput::Waiter(waiter)) => waiter.request.fits_database(database),
            _ => true,
        })
    }

    pub fn is_valid(&self) -> bool {
        let mut waiter_present = false;
        self.context.as_ref().is_none_or(NativeReadContext::is_valid)
            && self.observations.len() <= MAX_COMPILER_GATEWAYS + 1
            && original_rows(&self.source, &self.observations, |row| match row.compiler_sample() {
                Some(CompilerInput::Gateway(_)) => row.compiler_gateway_facts().is_ok(),
                Some(CompilerInput::Waiter(waiter)) if !waiter_present => {
                    waiter_present = true;
                    self.context.as_ref().is_some_and(|context| {
                        ObservationBounds::new(&context.observed_from, &context.observed_until)
                            .is_some_and(|bounds| bounds.contains(&waiter.observed_at))
                            && context
                                .target
                                .database()
                                .is_none_or(|database| waiter.request.fits_database(&database.database))
                    })
                }
                _ => false,
            })
    }
}
