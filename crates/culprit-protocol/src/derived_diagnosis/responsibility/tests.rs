use super::*;
use crate::{
    derived_diagnosis::participants::{DerivedParticipant, DerivedParticipantStatement},
    source_read::tests::episode::evidence,
};
use culprit_model::{ActivityKey, NativeActivityIdentity, message};

fn session(ran: WhenItRan) -> NamedSession {
    let session = NativeActivityIdentity { id: "42".into(), generation: "2026-10-01T09:00:00Z".into() };
    let session = SeenSession {
        actor: DerivedActor::Activity(ActivityKey { session, request: None, transaction: Some("7".into()) }),
        client: None,
        state: None,
        native_state: None,
        database: Some("orders".into()),
        transaction_age_ms: None,
        statement: Some(SeenStatement { identity: NativeIdentity::new("update orders"), ran, row: None }),
    };
    NamedSession { role: Role::Holder, session }
}

/// Otherwise an incident blames the statement that somebody saw last for what an earlier one in the same transaction did,
/// or it doesn't name the only one that can have done it.
#[test]
fn a_statement_is_responsible_only_if_its_transaction_began_with_it() {
    for (ran, is_responsible) in
        [(WhenItRan::Before, false), (WhenItRan::Then, false), (WhenItRan::WholeTransaction, true)]
    {
        let named = Named::Session(Box::new(session(ran)));
        let by_statement = Suspect::Statement(StatementEvidence::StatementTransaction);
        assert_eq!(named.suspects().contains(&by_statement), is_responsible, "{ran:?}");
        let shown =
            DerivedParticipant::of_a_row(session(ran), "2026-10-01T10:00:00Z", evidence("first"), None).unwrap();
        let [statement] = shown.statements.as_slice() else { panic!("one statement") };
        let blamed = matches!(statement, DerivedParticipantStatement::Responsible { .. });
        assert_eq!(blamed, is_responsible, "{ran:?}");
    }
}

/// It's measured how much each of them needed, and that's no proof that one of them is the reason.
#[test]
fn nobody_who_only_contributed_can_be_confirmed() {
    let rule = Responsibility::Contributors { open: || message!("view.case.who.storage") };
    assert!(!rule.expects(Suspect::Statement(StatementEvidence::MeasuredWork)));
    assert!(!rule.expects(Suspect::Session(Role::Contributor)));
    assert_eq!(rule.suspects(), []);
}
