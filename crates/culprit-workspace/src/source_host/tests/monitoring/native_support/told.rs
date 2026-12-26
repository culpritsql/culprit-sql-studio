//! What a person reads of the incident. The live tests of every engine end here, and not at what the archive has.

use super::product_read::{only_incident, printed, role, sql};
use super::*;
use crate::checks_synthesis::case_reading::{Ran, TakingPart};
use culprit_core::WarehouseWindowReport;
use culprit_model::{
    NativeActivityIdentity,
    derived_diagnosis::{AnsweredStatementKind, DerivedAttributionStatus, DerivedParticipantRole as Role},
    plan::DefinitionPayload,
};
use culprit_protocol::derived_diagnosis::participants::DerivedParticipantStatement;

/// The server says which session has the lock, and nobody saw which of its statements took it. So the list, the opened case
/// and the words name that session, and the statement that they show first is the one that waited. `last` is what the
/// session ran last.
pub(in crate::source_host::tests::monitoring) fn names_the_session_and_no_statement(
    pages: &[WarehouseWindowReport],
    stored: &DerivedIncident,
    owner: &NativeActivityIdentity,
    victim: &ActivityObservation,
    last: &str,
) {
    let (answer, case) = only_incident(pages);
    assert_eq!((&case.revision_reference, &case.case), (&stored.revision_reference, &stored.case));

    let headline = answer.headline.as_deref().unwrap();
    assert!(headline.starts_with(&format!("Session {} kept 1 request waiting. ", owner.id)), "{headline}");
    assert_eq!(answer.status, DerivedAttributionStatus::ActorOnly, "{answer:#?}");
    assert_eq!(role(answer), Some(AnsweredStatementKind::Suffered), "{answer:#?}");
    let waited = case.session(&victim.key.session.id).sql().and_then(DefinitionPayload::shown_text).unwrap();
    let shown = sql(answer).unwrap();
    assert!(waited.starts_with(shown.trim_end_matches('…')), "{shown} isn't the beginning of {waited}");

    let printed = printed(pages);
    let who = "Who is responsible is known. Which of its statements it was isn't.";
    for said in [headline, who, "This statement waited, failed or was slow.", shown, last] {
        assert!(printed.contains(said), "it doesn't say {said:?}:\n{printed}");
    }
    for known in &case.only(Role::HeadBlocker).statements {
        assert!(matches!(known, DerivedParticipantStatement::Previous { .. }), "{known:#?}");
    }
}
