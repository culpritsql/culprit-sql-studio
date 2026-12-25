use super::*;

const NAMESPACE: &str = "database-a";
const HASH: &str = "0123456789ABCDEF";
const TEXT: &str = "0900AB";
const BATCH: &str = "0200CD";

fn at(value: &str) -> UtcInstant {
    UtcInstant::parse(value).unwrap()
}

fn live(at: &UtcInstant) -> LiveStatement<'_> {
    LiveStatement {
        namespace: NAMESPACE,
        at,
        statement_handle: Some(TEXT),
        context: Some("2"),
        object: Some("0"),
        code_handle: Some(BATCH),
        query_hash: Some(HASH),
    }
}

/// A query that was first compiled at ten.
fn query(id: u32, changes: &[(&str, &str)]) -> NativeQueryIdentity {
    let mut qualifiers: BTreeMap<String, String> = [
        ("context_settings_id", "2"),
        ("object_id", "0"),
        ("query_hash", HASH),
        ("initial_compile_at", "2026-08-02T10:00:00Z"),
    ]
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .into();
    qualifiers.extend(changes.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())));
    NativeQueryIdentity { query_id: id.to_string(), qualifiers }
}

fn stored(identity: &NativeQueryIdentity) -> StoredStatement<'_> {
    StoredStatement { namespace: NAMESPACE, identity, statement_handle: Some(TEXT), batch_handle: None }
}

#[test]
fn a_statement_is_exactly_the_query_with_its_text_settings_object_and_batch() {
    let now = at("2026-08-02T11:00:00Z");
    let own = query(41, &[]);
    assert_eq!(match_stored(&live(&now), &[stored(&own)], false), StoredMatch::Exact(0));
    let of_batch = StoredStatement { batch_handle: Some(BATCH), ..stored(&own) };
    assert_eq!(match_stored(&live(&now), &[of_batch], false), StoredMatch::Exact(0));
    let of_another = StoredStatement { batch_handle: Some("0200EE"), ..stored(&own) };
    assert_eq!(match_stored(&live(&now), &[of_another], false), StoredMatch::Family(vec![0]));
    for other in [[("context_settings_id", "3")], [("object_id", "917578307")], [("query_hash", "FFFFFFFFFFFFFFFF")]] {
        let other = query(42, &other);
        assert_eq!(match_stored(&live(&now), &[stored(&other)], false), StoredMatch::Family(vec![0]), "{other:?}");
        assert_eq!(match_stored(&live(&now), &[stored(&other), stored(&own)], false), StoredMatch::Exact(1));
    }
}

#[test]
fn a_hash_alone_names_a_family_and_never_one_query() {
    let now = at("2026-08-02T11:00:00Z");
    let own = query(41, &[]);
    let without_handle = LiveStatement { statement_handle: None, context: None, ..live(&now) };
    assert_eq!(match_stored(&without_handle, &[stored(&own)], true), StoredMatch::Family(vec![0]));
    let not_asked = StoredStatement { statement_handle: None, ..stored(&own) };
    assert_eq!(match_stored(&live(&now), &[not_asked], true), StoredMatch::Family(vec![0]));
    let another_text = StoredStatement { statement_handle: Some("0900AC"), ..stored(&own) };
    assert_eq!(match_stored(&live(&now), &[another_text], true), StoredMatch::Family(vec![0]));
}

#[test]
fn what_the_poll_does_not_know_leaves_the_queries_of_one_text_open() {
    let now = at("2026-08-02T11:00:00Z");
    let (batch, module) = (query(41, &[]), query(42, &[("object_id", "917578307")]));
    let unknown_object = LiveStatement { object: None, ..live(&now) };
    let both = [stored(&batch), stored(&module)];
    assert_eq!(match_stored(&unknown_object, &both, true), StoredMatch::Several(vec![0, 1]));
    assert_eq!(match_stored(&unknown_object, &both[..1], true), StoredMatch::Family(vec![0]), "others can be missing");
}

/// The way a statement is parameterized also tells queries apart, and no poll shows it.
#[test]
fn two_queries_that_fit_completely_are_several() {
    let now = at("2026-08-02T11:00:00Z");
    let (one, other) = (query(41, &[]), query(42, &[]));
    let both = [stored(&one), stored(&other)];
    assert_eq!(match_stored(&live(&now), &both, true), StoredMatch::Several(vec![0, 1]));
    let again = [stored(&one), stored(&one)];
    assert_eq!(match_stored(&live(&now), &again, true), StoredMatch::Exact(1), "two reads of the same query");
}

#[test]
fn a_query_of_another_database_or_a_later_one_is_not_the_statement() {
    let now = at("2026-08-02T09:59:59Z");
    let own = query(41, &[]);
    assert_eq!(match_stored(&live(&now), &[stored(&own)], true), StoredMatch::NoMatch, "it was compiled later");
    let now = at("2026-08-02T10:00:00Z");
    assert_eq!(match_stored(&live(&now), &[stored(&own)], true), StoredMatch::Exact(0));
    let elsewhere = StoredStatement { namespace: "database-b", ..stored(&own) };
    assert_eq!(match_stored(&live(&now), &[elsewhere], true), StoredMatch::NoMatch);
}

#[test]
fn nothing_found_is_no_match_only_after_everything_was_read_and_with_something_to_look_for() {
    let now = at("2026-08-02T11:00:00Z");
    assert_eq!(match_stored(&live(&now), &[], true), StoredMatch::NoMatch);
    assert_eq!(match_stored(&live(&now), &[], false), StoredMatch::Unknown);
    let nameless = LiveStatement { statement_handle: None, query_hash: None, ..live(&now) };
    assert_eq!(match_stored(&nameless, &[], true), StoredMatch::Unknown);
    let mut incomplete = query(41, &[]);
    incomplete.qualifiers.remove("object_id");
    assert_eq!(match_stored(&live(&now), &[stored(&incomplete)], false), StoredMatch::Unknown);
}

#[test]
fn a_plan_ran_only_if_its_hash_is_the_one_that_ran() {
    let now = at("2026-08-02T11:00:00Z");
    let plan = |first: &str| NativePlanIdentity {
        plan_id: "7".into(),
        query: query(41, &[]),
        qualifiers: [("plan_hash".into(), "00000000000000AA".into()), ("initial_compile_at".into(), first.into())]
            .into(),
    };
    let known = plan("2026-08-02T10:30:00Z");
    assert_eq!(plan_link(&live(&now), Some("00000000000000AA"), &known), DerivedPlanLink::Running);
    assert_eq!(plan_link(&live(&now), Some("00000000000000AB"), &known), DerivedPlanLink::Historical);
    assert_eq!(plan_link(&live(&now), None, &known), DerivedPlanLink::Historical);
    let later = plan("2026-08-02T11:30:00Z");
    assert_eq!(plan_link(&live(&now), Some("00000000000000AA"), &later), DerivedPlanLink::Historical);
}
