//! What a person reads of the incident. The live tests of every engine end here, and not at what the archive has.

use super::idle_holder::IdleHolder;
use super::product_read::{only_incident, printed, role, sql};
use super::*;
use crate::checks_synthesis::case_reading::TakingPart;
use culprit_core::WarehouseWindowReport;
use culprit_model::plan::DefinitionPayload;

/// The server says which session has the lock. The list, the opened case and the words name that session, and they say of
/// its statements what is known and no more.
pub(in crate::source_host::tests::monitoring) fn names_who_has_the_lock(
    pages: &[WarehouseWindowReport],
    stored: &DerivedIncident,
    holder: &IdleHolder<'_>,
    victim: &ActivityObservation,
) {
    let (answer, case) = only_incident(pages);
    assert_eq!((&case.revision_reference, &case.case), (&stored.revision_reference, &stored.case));

    let headline = answer.headline.as_deref().unwrap();
    let who = format!("Session {} kept 1 request waiting.", holder.session.id);
    // Two polls can prove a recurring wait without proving how long it lasted.
    if victim.wait.as_ref().and_then(|wait| wait.elapsed_ms).is_some() {
        assert!(headline.starts_with(&format!("{who} The longest had waited ")), "{headline}");
    } else {
        assert_eq!(headline, who);
    }
    let (whose, kind) = holder.first_statement(&victim.key.session.id);
    assert_eq!((answer.status, role(answer)), (holder.status(), Some(kind)), "{answer:#?}");
    let first = case.session(whose).statements.first().map(|known| &known.statement().sql);
    let text = first.and_then(DefinitionPayload::shown_text).unwrap();
    let shown = sql(answer).unwrap();
    assert!(text.starts_with(shown.trim_end_matches('…')), "{shown} isn't the beginning of {text}");

    let printed = printed(pages);
    for said in [headline, shown, holder.last].iter().chain(holder.words()) {
        assert!(printed.contains(said), "it doesn't say {said:?}:\n{printed}");
    }
}
