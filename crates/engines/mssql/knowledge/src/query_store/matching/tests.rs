use super::*;
use crate::request_work::mssql_request_statement_identity;

const HASH: &str = "0123456789ABCDEF";
const TEXT: &str = "0900AB";
const BATCH: &str = "0200CD";

fn at(value: &str) -> UtcInstant {
    UtcInstant::parse(value).unwrap()
}

fn live(at: &UtcInstant) -> LiveStatement<'_> {
    LiveStatement {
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
    StoredStatement { identity, statement_handle: Some(TEXT), batch_handle: None }
}

#[test]
fn a_statement_is_exactly_the_query_with_its_text_settings_object_and_batch() {
    let now = at("2026-08-02T11:00:00Z");
    let own = query(41, &[]);
    assert_eq!(match_stored(&live(&now), &[stored(&own)], false), FoundQueries::Exact(0));
    let of_batch = StoredStatement { batch_handle: Some(BATCH), ..stored(&own) };
    assert_eq!(match_stored(&live(&now), &[of_batch], false), FoundQueries::Exact(0));
    let of_another = StoredStatement { batch_handle: Some("0200EE"), ..stored(&own) };
    assert_eq!(match_stored(&live(&now), &[of_another], false), FoundQueries::Family(vec![0]));
    for other in [[("context_settings_id", "3")], [("object_id", "917578307")], [("query_hash", "FFFFFFFFFFFFFFFF")]] {
        let other = query(42, &other);
        assert_eq!(match_stored(&live(&now), &[stored(&other)], false), FoundQueries::Family(vec![0]), "{other:?}");
        assert_eq!(match_stored(&live(&now), &[stored(&other), stored(&own)], false), FoundQueries::Exact(1));
    }
}

#[test]
fn a_hash_alone_names_a_family_and_never_one_query() {
    let now = at("2026-08-02T11:00:00Z");
    let own = query(41, &[]);
    let without_handle = LiveStatement { statement_handle: None, context: None, ..live(&now) };
    assert_eq!(match_stored(&without_handle, &[stored(&own)], true), FoundQueries::Family(vec![0]));
    let not_asked = StoredStatement { statement_handle: None, ..stored(&own) };
    assert_eq!(match_stored(&live(&now), &[not_asked], true), FoundQueries::Family(vec![0]));
    let another_text = StoredStatement { statement_handle: Some("0900AC"), ..stored(&own) };
    assert_eq!(match_stored(&live(&now), &[another_text], true), FoundQueries::Family(vec![0]));
}

#[test]
fn what_the_poll_does_not_know_leaves_the_queries_of_one_text_open() {
    let now = at("2026-08-02T11:00:00Z");
    let (batch, module) = (query(41, &[]), query(42, &[("object_id", "917578307")]));
    let unknown_object = LiveStatement { object: None, ..live(&now) };
    let both = [stored(&batch), stored(&module)];
    assert_eq!(match_stored(&unknown_object, &both, true), FoundQueries::Several(vec![0, 1]));
    assert_eq!(match_stored(&unknown_object, &both[..1], true), FoundQueries::Family(vec![0]), "others can be missing");
}

/// The way a statement is parameterized also tells queries apart, and no poll shows it.
#[test]
fn two_queries_that_fit_completely_are_several() {
    let now = at("2026-08-02T11:00:00Z");
    let (one, other) = (query(41, &[]), query(42, &[]));
    let both = [stored(&one), stored(&other)];
    assert_eq!(match_stored(&live(&now), &both, true), FoundQueries::Several(vec![0, 1]));
    let again = [stored(&one), stored(&one)];
    assert_eq!(match_stored(&live(&now), &again, true), FoundQueries::Exact(1), "two reads of the same query");
}

#[test]
fn a_query_that_was_compiled_later_is_not_the_statement() {
    let now = at("2026-08-02T09:59:59Z");
    let own = query(41, &[]);
    assert_eq!(match_stored(&live(&now), &[stored(&own)], true), FoundQueries::NoMatch, "it was compiled later");
    let now = at("2026-08-02T10:00:00Z");
    assert_eq!(match_stored(&live(&now), &[stored(&own)], true), FoundQueries::Exact(0));
}

#[test]
fn nothing_found_is_no_match_only_after_everything_was_read_and_with_something_to_look_for() {
    let now = at("2026-08-02T11:00:00Z");
    assert_eq!(match_stored(&live(&now), &[], true), FoundQueries::NoMatch);
    assert_eq!(match_stored(&live(&now), &[], false), FoundQueries::Unknown);
    let nameless = LiveStatement { statement_handle: None, query_hash: None, ..live(&now) };
    assert_eq!(match_stored(&nameless, &[], true), FoundQueries::Unknown);
    let mut incomplete = query(41, &[]);
    incomplete.qualifiers.remove("object_id");
    assert_eq!(match_stored(&live(&now), &[stored(&incomplete)], false), FoundQueries::Unknown);
}

#[test]
fn a_plan_ran_only_if_its_hash_is_the_one_that_ran() {
    let now = at("2026-08-02T11:00:00Z");
    let plan = |first: &str| NativePlanIdentity {
        plan_id: "7".into(),
        query: query(41, &[]),
        qualifiers: [(PLAN_HASH.into(), "00000000000000AA".into()), (COMPILED_AT.into(), first.into())].into(),
    };
    let link = |ran: Option<&str>, plan: &NativePlanIdentity| {
        let name = history_name(&execution(Some(TEXT), ran)).unwrap();
        let seen = SeenRunning { history_name: Some(&name), ..nameless(&now) };
        let found = plan_of(&seen, plan);
        assert_eq!(found.hash, Some("00000000000000AA"));
        assert_eq!(found.compiled_at, plan.qualifiers.get(COMPILED_AT).map(String::as_str));
        found.link
    };
    let known = plan("2026-08-02T10:30:00Z");
    assert_eq!(link(Some("00000000000000AA"), &known), DerivedPlanLink::Running);
    assert_eq!(link(Some("00000000000000AB"), &known), DerivedPlanLink::Historical);
    assert_eq!(link(None, &known), DerivedPlanLink::Historical);
    assert_eq!(plan_of(&nameless(&now), &known).link, DerivedPlanLink::Historical);
    let later = plan("2026-08-02T11:30:00Z");
    assert_eq!(link(Some("00000000000000AA"), &later), DerivedPlanLink::Historical);
}

/// A batch, and the procedure 917578307 of database 5.
const CODES: [&str; 2] = ["0200CD", "030005004322B136"];

fn nameless(at: &UtcInstant) -> SeenRunning<'_> {
    SeenRunning { at, database: "sample", history_name: None, code: None, query_hash: Some(HASH) }
}

fn execution(statement_handle: Option<&str>, plan_hash: Option<&str>) -> MssqlRequestExecution {
    MssqlRequestExecution {
        transaction_id: None,
        nest_level: None,
        statement_handle: statement_handle.map(Into::into),
        statement_context: Some("2".into()),
        plan_hash: plan_hash.map(Into::into),
        plan_handle: None,
        query_memory: None,
    }
}

/// The handle of the code says whether the statement belongs to a batch or to which procedure.
#[test]
fn the_same_text_in_a_procedure_is_another_query() {
    let now = at("2026-08-02T11:00:00Z");
    let context = [(STATEMENT_HANDLE.to_owned(), TEXT.into())].into();
    let both = [query(41, &[]), query(42, &[("object_id", "917578307")])];
    let recorded = both.each_ref().map(|query| RecordedName { query, context: &context });
    let name = history_name(&execution(Some(TEXT), None)).unwrap();
    for (place, code) in CODES.into_iter().enumerate() {
        let code = mssql_request_statement_identity(code, 0, -1, 5).unwrap();
        let seen = SeenRunning { history_name: Some(&name), code: Some(&code), ..nameless(&now) };
        assert_eq!(find(&seen, &recorded, false), FoundQueries::Exact(place), "{code:?}");
        let unnamed = SeenRunning { history_name: None, ..seen };
        assert_eq!(find(&unnamed, &recorded, false), FoundQueries::Family(vec![0, 1]), "only the hash is known");
    }
}
