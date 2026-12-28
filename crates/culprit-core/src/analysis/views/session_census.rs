//! Match each census participant to its native session metadata and original activity receipt.
use crate::telemetry::{ActivityCensusRead, ActivityFrameEvidence, SessionNativeContext};
use culprit_check_kit::own_session::OwnSession;
use culprit_checks::views::session_census;
use culprit_model::{EngineId, Result};
use culprit_protocol::{own_rows::Lends, reports::session_census_report::SessionCensusReport};
use std::convert::Infallible;

pub fn explain(read: &ActivityCensusRead) -> Result<SessionCensusReport> {
    explain_frame(&read.frame()?)
}

/// The frame is about one server, so one engine speaks for all its sessions.
pub fn explain_frame(frame: &ActivityFrameEvidence<'_>) -> Result<SessionCensusReport> {
    type Census = fn(&ActivityFrameEvidence<'_>) -> Result<SessionCensusReport>;

    fn recorded_by<Own: OwnSession>(frame: &ActivityFrameEvidence<'_>) -> Result<SessionCensusReport>
    where
        SessionNativeContext: Lends<Own>,
    {
        session_census::explain::<Own, _, _, _>(frame)
    }

    #[cfg(engine_owns = "session")]
    fn census_of<Own: OwnSession>(engine: EngineId) -> (EngineId, Census)
    where
        SessionNativeContext: Lends<Own>,
    {
        (engine, recorded_by::<Own>)
    }

    let own: [(EngineId, Census); _] = culprit_knowledge_roster::each_engine!(session, census_of);
    let engine = frame.context().target.engine();
    let census = own.into_iter().find(|(id, _)| *id == engine).map(|(_, census)| census);
    census.unwrap_or(recorded_by::<Infallible>)(frame)
}

#[cfg(test)]
mod tests;
