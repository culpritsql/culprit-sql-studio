use super::{super::tests::Tally, *};
use culprit_model::{
    NativeValue,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use std::collections::BTreeMap;

/// A reader who fixes the wrong statement loses a day, so the report says in which way its SQL can be another one.
#[test]
fn a_report_says_that_the_sql_of_a_statement_is_cut_or_comes_from_another_user() {
    let identity = NativeQueryIdentity { query_id: "5".into(), qualifiers: BTreeMap::new() };
    let of = |sql: &DefinitionPayload, context: &BTreeMap<String, NativeValue>| {
        let definition =
            Definition { position: 0, identity: &identity, origin: StatementOrigin::Application, sql, context };
        (
            application_text::<Tally>(definition).map(|(_, text)| text.into_owned()),
            doubts::<Tally>(definition).collect::<Vec<_>>(),
        )
    };
    let (own, other) = (BTreeMap::new(), BTreeMap::from([("text-of".to_owned(), "10".into())]));
    let whole = DefinitionPayload::from_redacted_text("SELECT total FROM orders".into());
    let cut = whole.clone().with_cut(true);
    let text = |text: &str| Some(text.to_owned());
    assert_eq!(of(&whole, &own), (text("SELECT total FROM orders"), vec![]));
    assert_eq!(
        of(&cut, &other),
        (
            text("SELECT total FROM orders…"),
            vec![CollectedAnalysisLimit::QueryTextCut, CollectedAnalysisLimit::QueryTextOfAnotherUser]
        )
    );
    assert_eq!(of(&whole, &other).1, [CollectedAnalysisLimit::QueryTextOfAnotherUser]);
    assert_eq!(of(&cut, &own).1, [CollectedAnalysisLimit::QueryTextCut]);
    let missing = DefinitionPayload::Unavailable { reason: PayloadUnavailable::SeveralStatements };
    assert_eq!(of(&missing, &own), (None, vec![]));
}
