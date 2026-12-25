//! The verified request can name one affected waiter. Gateways are separate, complete
//! observations and do not establish which pool, if any, contained the request.
use crate::read_sources::query_store::COMPILATION_GATEWAYS;
use crate::request_work::compiler::{
    CompilationWaitRequest, CompilerGatewayFacts, CompilerParticipants, CompilerWaiterObservation,
    MAX_FOCUSED_COMPILER_GATEWAYS,
};
use culprit_model::{NativeIdentity, ObservationBounds, Result, native_counters::NativeCounterSet};
use culprit_protocol::{CollectionStop, DiagnosticEvidenceRef, NativeRecordIdentity, request_work::RequestOrigin};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

/// Closed original compiler context. It contains bounded receipts only, never SQL or Activity frames.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CompilationAdmissionReport {
    pub observation: DiagnosticEvidenceRef,
    pub gateways: Vec<DiagnosticEvidenceRef>,
}

/// A row of an answer about the compile gateways: the waiting request, or one of the gateways.
pub fn is_compiler_receipt(reference: &DiagnosticEvidenceRef) -> bool {
    reference.is_valid()
        && reference.row_ordinal as usize <= MAX_FOCUSED_COMPILER_GATEWAYS
        && matches!(&reference.native_key, NativeRecordIdentity::Operational { source, .. }
            if source == COMPILATION_GATEWAYS.id)
}

impl CompilationAdmissionReport {
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.observation).chain(&self.gateways)
    }

    pub fn is_valid(&self) -> bool {
        let mut keys = BTreeSet::new();
        self.gateways.len() <= MAX_FOCUSED_COMPILER_GATEWAYS
            && DiagnosticEvidenceRef::are_distinct(self.references())
            && self.references().all(|reference| {
                reference.capture == self.observation.capture
                    && reference.row_ordinal as usize <= self.gateways.len()
                    && matches!(&reference.native_key, NativeRecordIdentity::Operational { source, key }
                        if source == COMPILATION_GATEWAYS.id && keys.insert(key))
            })
    }

    /// Replay may visit gateway records in a different order. Every original receipt
    /// must still be present, in the same role, with the original capture position.
    pub fn same_inputs(&self, saved: &Self) -> bool {
        self.observation == saved.observation
            && self.gateways.len() == saved.gateways.len()
            && self.gateways.iter().all(|gateway| saved.gateways.contains(gateway))
    }
}

pub enum CompilerInput<'a, Request> {
    Waiter(&'a CompilerWaiterObservation<Request>),
    Gateway(&'a NativeCounterSet),
}

impl<Request> CompilerInput<'_, Request> {
    pub fn record(&self, participants: &mut CompilerParticipants) {
        match self {
            Self::Waiter(_) => participants.record_waiter(),
            Self::Gateway(counters) => participants.record_gateway(&counters.identity),
        }
    }
}

/// A changed source cannot provide a clock or a waiter for the original request.
/// Membership can remain unknown independently of whether a read finished.
pub struct CompilerPoint<'a> {
    waiter: Option<RequestOrigin<'a>>,
    bounds: ObservationBounds,
    gateways: &'a [NativeIdentity],
}

impl<'a> CompilerPoint<'a> {
    pub fn new(
        matched: Option<RequestOrigin<'a>>,
        from: &str,
        until: &str,
        expects_waiter: bool,
        gateways: &'a [NativeIdentity],
    ) -> Option<Self> {
        let mut identities = BTreeSet::new();
        if matched.is_some_and(|origin| {
            origin.target.engine() != crate::ID || ObservationBounds::new(origin.observed_at, from).is_none()
        }) || expects_waiter && matched.is_none()
            || !expects_waiter && !gateways.is_empty()
            || gateways.len() > MAX_FOCUSED_COMPILER_GATEWAYS
            || !gateways.iter().all(|identity| identity.is_valid() && identities.insert(identity))
        {
            return None;
        }
        let bounds = ObservationBounds::new(from, until)?;
        Some(Self { waiter: matched.filter(|_| expects_waiter), bounds, gateways })
    }

    pub fn accepts<Request: CompilationWaitRequest>(&self, input: &CompilerInput<'_, Request>) -> bool {
        let Some(original) = self.waiter else { return false };
        match input {
            CompilerInput::Waiter(waiter) => {
                waiter.is_valid()
                    && waiter.request.key() == original.actor
                    && original.work().goes_on_as(waiter.request.work())
                    && original
                        .target
                        .database()
                        .is_some_and(|database| waiter.request.fits_database(&database.database))
                    && self.bounds.contains(&waiter.observed_at)
            }
            CompilerInput::Gateway(counters) => {
                self.gateways.contains(&counters.identity) && CompilerGatewayFacts::from_counters(counters).is_ok()
            }
        }
    }

    pub fn complete(&self, participants: &CompilerParticipants) -> bool {
        participants.matches(self.waiter.is_some(), self.gateways)
    }

    /// Validate every receipt against its actual native row before assigning any role.
    pub fn report<'r, Request: CompilationWaitRequest + 'r>(
        &self,
        rows: impl IntoIterator<Item = Result<(&'r DiagnosticEvidenceRef, CompilerInput<'r, Request>)>>,
    ) -> Result<Option<CompilationAdmissionReport>> {
        let invalid = || culprit_model::locate_error!(CollectionStop::InvalidPage.error());
        let mut participants = CompilerParticipants::default();
        let mut waiter = None;
        let mut gateways = Vec::new();
        for (index, row) in rows.into_iter().enumerate() {
            let (reference, input) = row?;
            if index > self.gateways.len() || !self.accepts(&input) {
                return Err(invalid());
            }
            input.record(&mut participants);
            let NativeRecordIdentity::Operational { key, .. } = &reference.native_key else { return Err(invalid()) };
            match input {
                CompilerInput::Waiter(row) if *key == row.key()? => waiter = Some(reference),
                CompilerInput::Gateway(row) if *key == row.key()? => gateways.push(reference.clone()),
                _ => return Err(invalid()),
            }
        }
        if !self.complete(&participants) {
            return Err(invalid());
        }
        let Some(observation) = waiter else { return Ok(None) };
        let report = CompilationAdmissionReport { observation: observation.clone(), gateways };
        report.is_valid().then_some(Some(report)).ok_or_else(invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::page_waits::writer;

    const AT: &str = "2099-01-01T00:00:00Z";

    #[test]
    fn a_point_names_each_gateway_once_and_no_more_than_were_read() {
        let focus = writer().0.waiter.participant;
        let origin = focus.request_origin();
        let accepted = |matched: bool, expects_waiter, gateways: &[NativeIdentity]| {
            CompilerPoint::new(matched.then_some(origin), AT, AT, expects_waiter, gateways).is_some()
        };
        let mut gateways: Vec<_> =
            (0..MAX_FOCUSED_COMPILER_GATEWAYS).map(|gateway| NativeIdentity::new(gateway.to_string())).collect();
        assert!(accepted(true, true, &gateways));
        assert!(!accepted(true, false, &gateways), "gateways are read only beside the request that waits for them");
        assert!(accepted(true, false, &[]) && accepted(false, false, &[]));
        assert!(!accepted(false, true, &[]), "nobody can wait in a read of another server");

        gateways[1] = gateways[0].clone();
        assert!(!accepted(true, true, &gateways));
        gateways[1] = NativeIdentity::new("");
        assert!(!accepted(true, true, &gateways));
        gateways[1] = NativeIdentity::new("1");
        gateways.push(NativeIdentity::new("one more"));
        assert!(!accepted(true, true, &gateways));
        assert!(CompilerPoint::new(Some(origin), "2000-01-01T00:00:00Z", AT, true, &[]).is_none(), "read before it");
    }
}
