//! The verified request can name one affected waiter. Gateways are separate, complete
//! observations and do not establish which pool, if any, contained the request.
use crate::read_sources::query_store::COMPILATION_GATEWAYS;
use crate::request_work::compiler::{
    CompilationWaitRequest, CompilerGatewayFacts, CompilerParticipants, CompilerWaiterObservation,
    MAX_FOCUSED_COMPILER_GATEWAYS,
};
use crate::request_work::participant::Place;
use culprit_model::{ObservationBounds, Result, native_counters::NativeCounterSet};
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
    gateways: u32,
}

impl<'a> CompilerPoint<'a> {
    pub fn new(
        matched: Option<RequestOrigin<'a>>,
        from: &str,
        until: &str,
        expects_waiter: bool,
        gateways: u32,
    ) -> Option<Self> {
        if matched.is_some_and(|origin| {
            origin.target.engine() != crate::ID || ObservationBounds::new(origin.observed_at, from).is_none()
        }) || expects_waiter && matched.is_none()
            || !expects_waiter && gateways > 0
            || gateways as usize > MAX_FOCUSED_COMPILER_GATEWAYS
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
                    && Place::of(original.target).is_some_and(|place| place.holds(&waiter.request))
                    && self.bounds.contains(&waiter.observed_at)
            }
            CompilerInput::Gateway(counters) => {
                self.gateways > 0 && CompilerGatewayFacts::from_counters(counters).is_ok()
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
            if index > self.gateways as usize || !self.accepts(&input) {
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
    use crate::{activity::MssqlActivityPoint, test_support::page_waits::writer};
    use culprit_model::ActivityScopeBasis;
    use culprit_protocol::ActivityWaitClass;

    const AT: &str = "2099-01-01T00:00:00Z";

    #[test]
    fn a_point_has_gateways_only_beside_the_request_that_waits_for_them() {
        let focus = writer().0.waiter.participant;
        let origin = focus.request_origin();
        let accepted = |matched: bool, expects_waiter, gateways| {
            CompilerPoint::new(matched.then_some(origin), AT, AT, expects_waiter, gateways).is_some()
        };
        let most = MAX_FOCUSED_COMPILER_GATEWAYS as u32;
        assert!(accepted(true, true, most) && !accepted(true, true, most + 1));
        assert!(!accepted(true, false, 1), "gateways are read only beside the request that waits for them");
        assert!(accepted(true, false, 0) && accepted(false, false, 0));
        assert!(!accepted(false, true, 0), "nobody can wait in a read of another server");
        assert!(CompilerPoint::new(Some(origin), "2000-01-01T00:00:00Z", AT, true, 0).is_none(), "read before it");
    }

    /// The session of a request can come from a database that the request itself has left.
    #[test]
    fn only_the_request_that_was_seen_waiting_in_this_database_waits_for_the_compilers() {
        let mut focus = writer().0.waiter.participant;
        focus.original.wait.as_mut().unwrap().class = Some(ActivityWaitClass::CompilationAdmission);
        let origin = focus.request_origin();
        let point = CompilerPoint::new(Some(origin), AT, AT, true, 0).unwrap();
        let waits = |change: fn(&mut MssqlActivityPoint)| {
            let mut waiter = CompilerWaiterObservation { observed_at: AT.into(), request: focus.original.clone() };
            change(&mut waiter.request);
            (waiter.is_valid(), point.accepts(&CompilerInput::Waiter(&waiter)))
        };
        assert_eq!(waits(|_| ()), (true, true));
        assert_eq!(waits(|request| request.database = Some("another".into())), (true, false));
        assert_eq!(waits(|request| request.scope = ActivityScopeBasis::SessionDatabase), (false, false));
    }
}
