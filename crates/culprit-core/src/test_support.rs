use crate::ResolvedConnection;
use culprit_model::{EngineId, ResolvedEngine, Roster};
use culprit_protocol::connection::ConnectionSpec;

pub(crate) mod captures;

pub(crate) fn engine(roster: &Roster, id: &EngineId) -> ResolvedEngine {
    roster.require(id).expect("fixture owner must be admitted by its roster")
}

pub(crate) fn connection<'a>(roster: &Roster, route: &'a ConnectionSpec) -> ResolvedConnection<'a> {
    let owner = engine(roster, route.engine.as_ref().expect("fixture route must have an owner"));
    ResolvedConnection::open(route, owner).expect("fixture route must match its admitted owner")
}

pub(crate) fn snapshot<'a>(roster: &'a Roster, wire: &'a crate::SnapshotDraft) -> crate::ResolvedSnapshot<'a> {
    crate::ResolvedSnapshot::resolve(wire, roster).expect("fixture snapshot engines must be admitted by its roster")
}

pub(crate) fn plan<'a>(
    roster: &Roster,
    wire: &'a culprit_portable_roster::BuiltinPlan,
) -> crate::engines::PlanView<'a> {
    crate::engines::PlanView::resolve(wire, roster).expect("fixture plan owner must be admitted by its roster")
}

pub(crate) fn granted_advice(
    profile: &culprit_model::Profile,
    sql: Option<&culprit_model::AdviceSql>,
) -> Option<String> {
    sql.map(|advice| {
        culprit_model::present_advice(
            advice,
            culprit_model::AdviceDisclosure::Granted,
            profile.dialect(),
            profile.grammar(),
        )
        .expect("fixture advice must render under its admitted profile")
    })
}

pub(crate) fn granted_suggested(
    profile: &culprit_model::Profile,
    sql: Option<&culprit_model::SuggestedSql>,
) -> Option<String> {
    sql.map(|value| {
        culprit_model::present_suggested(
            value,
            culprit_model::AdviceDisclosure::Granted,
            profile.dialect(),
            profile.grammar(),
        )
        .expect("fixture SQL must render under its admitted profile")
    })
}

pub(crate) fn granted_fix(snapshot: &crate::SnapshotDraft, fix: &culprit_model::Fix) -> Option<String> {
    let owner = engine(&culprit_portable_roster::builtin_roster(), &snapshot.server.engine);
    granted_suggested(owner.spec(), fix.sql.as_ref())
}
