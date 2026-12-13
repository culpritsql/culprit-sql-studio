//! A desktop response is a local, granted view. Persistence continues to carry typed SQL.
use culprit_core::Report;
use culprit_model::{AdviceDisclosure, EngineId, EngineOwners, PresentedJson};
use culprit_model::{Roster, error::Result};
use serde::Serialize;

pub(super) fn granted<T: Serialize + EngineOwners<EngineId> + ?Sized>(
    roster: &Roster,
    value: &T,
) -> Result<PresentedJson> {
    culprit_model::present_json_for_owners(value, roster, AdviceDisclosure::Granted).map(PresentedJson)
}

/// A snapshot owns its findings even when an embedded plan was produced by another admitted engine.
pub(super) fn for_report<T: Serialize + ?Sized>(roster: &Roster, report: &Report, value: &T) -> Result<PresentedJson> {
    let owner = culprit_workspace::resolve_report(report, roster)?.snapshot().engine();
    culprit_model::present_json_for_engine(value, owner, roster, AdviceDisclosure::Granted).map(PresentedJson)
}
