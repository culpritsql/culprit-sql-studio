use crate::{ConnectionSpec, EngineId, ResolvedConnection, ResolvedEngine, Roster};

pub(crate) fn engine(roster: &Roster, id: &EngineId) -> ResolvedEngine {
    roster.require(id).expect("fixture owner must be admitted by its roster")
}

pub(crate) fn connection<'a>(roster: &Roster, route: &'a ConnectionSpec) -> ResolvedConnection<'a> {
    let owner = engine(roster, route.engine.as_ref().expect("fixture route must have an owner"));
    ResolvedConnection::open(route, owner).expect("fixture route must match its admitted owner")
}

#[cfg(feature = "telemetry")]
pub(crate) fn snapshot<'a>(roster: &'a Roster, wire: &'a crate::SnapshotDraft) -> crate::ResolvedSnapshot<'a> {
    crate::ResolvedSnapshot::resolve(wire, roster).expect("fixture snapshot engines must be admitted by its roster")
}

pub(crate) fn plan<'a>(roster: &Roster, wire: &'a crate::Plan) -> crate::engines::PlanView<'a> {
    crate::engines::PlanView::resolve(wire, roster).expect("fixture plan owner must be admitted by its roster")
}
