use super::*;
use culprit_check_kit::recorded_statement::{FoundQueries, RecordedName, RecordedPlan, SeenRunning};
use culprit_model::request_code::NameLookup;
use culprit_model::{
    NativePlanIdentity, NativeQueryIdentity, NativeValue, plan::DefinitionPayload, workload::family::RecordedWork,
};

/// An engine that doesn't exist, so the rule is tested without the names of a real one.
struct MadeUpEngine {
    /// Its hash is another one when the names mean other tables.
    hashes_tables: bool,
    keeps_text_keys: bool,
}

const ENGINE: MadeUpEngine = MadeUpEngine { hashes_tables: true, keeps_text_keys: true };

impl RecordedStatements for MadeUpEngine {
    fn identify<'q>(&self, query: &RecordedQuery<'q>) -> Option<StatementIdentity<'q>> {
        let context = query.context;
        let recorded = |name: &str| context.get(name).and_then(NativeValue::shown);
        let hash = recorded("fingerprint")?;
        let differences = [(FamilyDifference::Batch, "script"), (FamilyDifference::Object, "routine")];
        Some(StatementIdentity {
            hash: match self.hashes_tables {
                true => StatementHash::OfTables(hash),
                false => StatementHash::OfText { hash, schema: recorded("schema") },
            },
            text_key: match (self.keeps_text_keys, recorded("text key")) {
                (false, _) => TextKey::NotKept,
                (true, None) => TextKey::Missing,
                (true, Some(key)) => TextKey::Recorded(key),
            },
            text: query.text,
            told_apart_by: differences.into_iter().filter_map(|(kind, name)| Some((kind, recorded(name)?))).collect(),
            object: recorded("routine"),
            object_lookup: recorded("shown by")
                .map(|command| NameLookup { command: command.into(), permission: "SEE NAMES".into() }),
            level: match recorded("called by") {
                None => CallLevel::NotRecorded,
                Some("nobody") => CallLevel::TopLevel,
                Some(_) => CallLevel::Nested,
            },
        })
    }

    fn counted_source(&self) -> Option<&'static culprit_protocol::CountedSource> {
        None
    }

    fn find(&self, _: &SeenRunning<'_>, _: &[RecordedName<'_>], _: bool) -> FoundQueries {
        FoundQueries::Unknown
    }

    fn plan_of<'p>(&self, _: &SeenRunning<'_>, _: &'p NativePlanIdentity) -> Option<RecordedPlan<'p>> {
        None
    }
}

struct Definition {
    query: NativeQueryIdentity,
    context: BTreeMap<String, NativeValue>,
    text: Option<&'static str>,
    calls: f64,
    elapsed_ms: f64,
}

const FILL: &str = "INSERT INTO @kinds SELECT kind FROM app.kinds_of(?)";

fn query(id: &str, text: impl Into<Option<&'static str>>, context: &[(&str, &str)]) -> Definition {
    let context = [("fingerprint", "F1")].iter().chain(context);
    Definition {
        query: NativeQueryIdentity { query_id: id.into(), qualifiers: BTreeMap::new() },
        context: context.map(|(name, value)| ((*name).into(), (*value).into())).collect(),
        text: text.into(),
        calls: 1.0,
        elapsed_ms: 1.0,
    }
}

impl Definition {
    fn ran(self, calls: f64, elapsed_ms: f64) -> Self {
        Self { calls, elapsed_ms, ..self }
    }
}

fn work(calls: f64, elapsed_ms: f64) -> RecordedWork {
    RecordedWork { calls, elapsed_ms: Some(elapsed_ms), cpu_ms: None, ..RecordedWork::nothing() }
}

fn hour() -> TelemetryInterval {
    let at = |hour: u32| format!("2030-05-06T{hour:02}:00:00Z");
    TelemetryInterval { native_id: "71".into(), from: at(4), until: at(5) }
}

fn found_by(engine: &dyn RecordedStatements, definitions: &[Definition]) -> Vec<StatementFamily> {
    recognized_by(engine, definitions).families
}

fn recognized_by(engine: &dyn RecordedStatements, definitions: &[Definition]) -> Recognized {
    let queries: Vec<_> = definitions
        .iter()
        .map(|definition| RecordedQuery {
            query: &definition.query,
            context: &definition.context,
            text: definition.text,
            plans: vec![],
            work: work(definition.calls, definition.elapsed_ms),
        })
        .collect();
    let mut found = families(engine, &hour(), &queries);
    found.families.iter_mut().for_each(list_main_members);
    assert!(found.families.iter().all(StatementFamily::is_valid));
    // No two statements of an hour have the same ID, and every ID that a query has is one of them.
    let named: BTreeSet<_> = found.families.iter().map(|family| &family.id).collect();
    assert_eq!(named.len(), found.families.len());
    assert_eq!(found.ids.iter().flatten().collect::<BTreeSet<_>>(), named);
    found
}

fn found(definitions: &[Definition]) -> Vec<StatementFamily> {
    found_by(&ENGINE, definitions)
}

fn ids(family: &StatementFamily) -> Vec<&str> {
    family.members.iter().map(|member| member.query.query_id.as_str()).collect()
}

/// What each family is based on and which queries it has.
fn shape(families: &[StatementFamily]) -> Vec<(FamilyBasis, Vec<&str>)> {
    families.iter().map(|family| (family.basis, ids(family))).collect()
}

fn hash_only() -> StatementId {
    StatementId::HashOnly { hash: "F1".into(), schema: None }
}

fn with_text(text: &str) -> StatementId {
    let text_digest = digest(normalized(text).as_bytes());
    StatementId::HashAndText { hash: "F1".into(), schema: None, text_digest }
}

const VERIFIED: FamilyBasis = FamilyBasis::VerifiedDefinition;
const HASH_ONLY: FamilyBasis = FamilyBasis::QueryHashOnly;

#[test]
fn one_statement_under_three_ids_is_one_family_with_the_work_of_all() {
    let families = found(&[
        query("302", FILL, &[("script", "S2")]).ran(9389.0, 300_000.0),
        query("301", FILL, &[("script", "S1")]).ran(9391.0, 410_000.0),
        query("303", FILL, &[("script", "S3")]).ran(2.0, 236.0),
        query("304", "SELECT 1", &[("fingerprint", "F2")]).ran(9.0, 900_000.0),
    ]);
    assert_eq!(shape(&families), [(VERIFIED, vec!["301", "302", "303"]), (VERIFIED, vec!["304"])]);
    let family = &families[0];
    assert_eq!((&family.id, &family.omitted), (&with_text(FILL), &None));
    assert_eq!(family.work(), work(18_782.0, 710_236.0));
    assert_eq!(family.differs_in, [FamilyDifference::Batch].into());
    let [period] = &family.members[1].periods[..] else { panic!("one period") };
    assert_eq!((&period.interval, &period.work), (&hour(), &work(9389.0, 300_000.0)));
    // Each query is in one family, so their sum is the work of the hour.
    let mut whole = RecordedWork::nothing();
    families.iter().for_each(|family| whole.add(&family.work()));
    assert_eq!(whole, work(18_791.0, 1_610_236.0));
}

#[test]
fn each_procedure_that_has_the_statement_is_named() {
    let families = found(&[
        query("1", FILL, &[("routine", "app.open_folder")]).ran(1.0, 2.0),
        query("2", FILL, &[("routine", "app.move_folder")]),
        query("3", FILL, &[("shown by", "NAME OF 3")]).ran(1.0, 0.5),
    ]);
    let lookups: Vec<_> = families[0].members.iter().map(|member| member.object_lookup.as_ref()).collect();
    assert_eq!(
        lookups,
        [None, None, Some(&NameLookup { command: "NAME OF 3".into(), permission: "SEE NAMES".into() })]
    );
    let objects: Vec<_> = families[0].members.iter().map(|member| member.object.as_deref()).collect();
    assert_eq!(objects, [Some("app.open_folder"), Some("app.move_folder"), None]);
    assert_eq!(families[0].differs_in, [FamilyDifference::Object].into());
}

#[test]
fn a_statement_that_others_call_is_known_to_count_twice() {
    let called = |id, caller| query(id, FILL, &[("called by", caller)]);
    let both = &found(&[called("1", "nobody"), called("2", "app.open_folder")])[0];
    assert_eq!((both.also_in_callers, &both.differs_in), (true, &[FamilyDifference::Nesting].into()));
    let nested = &found(&[called("1", "app.open_folder"), called("2", "app.move_folder")])[0];
    assert_eq!((nested.also_in_callers, nested.differs_in.len()), (true, 0));
    let unknown = &found(&[called("1", "nobody"), query("2", FILL, &[])])[0];
    assert_eq!((unknown.also_in_callers, unknown.differs_in.len()), (false, 0));
}

#[test]
fn comments_and_line_breaks_are_no_difference_but_another_text_is() {
    let same = "/* from the api */ INSERT INTO @kinds\n  SELECT kind FROM app.kinds_of(?) -- all";
    assert_eq!(shape(&found(&[query("1", FILL, &[]), query("2", same, &[])])), [(VERIFIED, vec!["1", "2"])]);
    let other = "INSERT INTO @kinds SELECT kind AS k FROM app.kinds_of(?)";
    apart(&found(&[query("1", FILL, &[]), query("2", other, &[])]));
}

/// Two queries, and each is a statement of its own.
#[track_caller]
fn apart(families: &[StatementFamily]) {
    let mut found = shape(families);
    found.sort_by_key(|(_, ids)| ids[0]);
    assert_eq!(found, [(VERIFIED, vec!["1"]), (VERIFIED, vec!["2"])]);
}

#[test]
fn statements_that_only_look_alike_without_their_values_are_no_family() {
    apart(&found(&[query("1", FILL, &[]), query("2", FILL, &[("fingerprint", "F2")])]));
}

#[test]
fn one_text_that_means_two_tables_is_two_statements() {
    let text = "UPDATE dirty_days SET done = ?";
    let key = ("text key", "K1");
    // The hash knows the tables: the same text and key don't make up for two hashes.
    let tables = [query("1", text, &[key]), query("2", text, &[key, ("fingerprint", "F2")])];
    apart(&found(&tables));

    let text_only = MadeUpEngine { hashes_tables: false, ..ENGINE };
    let sales = ("schema", "sales");
    let in_two_schemas = [query("1", text, &[key, sales]), query("2", text, &[key, ("schema", "stock")])];
    apart(&found_by(&text_only, &in_two_schemas));
    let in_one_schema = [query("1", text, &[sales]), query("2", text, &[sales])];
    assert_eq!(shape(&found_by(&text_only, &in_one_schema)), [(VERIFIED, vec!["1", "2"])]);
    let unknown_schema = [query("1", text, &[key]), query("2", text, &[key])];
    let families = found_by(&text_only, &unknown_schema);
    assert_eq!((shape(&families), &families[0].id), (vec![(HASH_ONLY, vec!["1", "2"])], &hash_only()));
}

#[test]
fn queries_without_a_text_are_never_counted_as_the_verified_statement() {
    let queries = [
        query("1", FILL, &[]).ran(5.0, 50.0),
        query("2", FILL, &[]).ran(4.0, 40.0),
        query("3", None, &[]).ran(3.0, 30.0),
        query("4", None, &[]).ran(2.0, 20.0),
    ];
    let mut families = found(&queries);
    families.sort_by_key(|family| family.basis == HASH_ONLY);
    assert_eq!(shape(&families), [(VERIFIED, vec!["1", "2"]), (HASH_ONLY, vec!["3", "4"])]);
    assert_eq!((families[0].work(), families[1].work()), (work(9.0, 90.0), work(5.0, 50.0)));
    assert_eq!((families[0].text_digest.is_some(), &families[1].text_digest), (true, &None));
    assert_eq!((&families[0].id, &families[1].id), (&with_text(FILL), &hash_only()));
}

#[test]
fn the_same_text_key_stands_in_for_a_missing_text() {
    let (first, second) = (("text key", "K1"), ("text key", "K2"));
    let queries = [query("1", FILL, &[first]), query("2", None, &[first])];
    assert_eq!(shape(&found(&queries)), [(VERIFIED, vec!["1", "2"])]);
    let without_keys = MadeUpEngine { keeps_text_keys: false, ..ENGINE };
    let unproven = [(HASH_ONLY, vec!["2"]), (VERIFIED, vec!["1"])];
    assert_eq!(shape(&found_by(&without_keys, &queries)), unproven);
    assert_eq!(shape(&found(&[query("1", FILL, &[first]), query("2", None, &[second])])), unproven);
    // Two different keys can still have texts that only differ in a comment.
    let both_known = [query("1", FILL, &[first]), query("2", FILL, &[second])];
    assert_eq!(shape(&found(&both_known)), [(VERIFIED, vec!["1", "2"])]);
    // A key that came with two texts proves nothing about a third query.
    let doubtful = [query("1", FILL, &[first]), query("2", "SELECT 1", &[first]), query("3", None, &[first])];
    let families = found(&doubtful);
    assert_eq!((families.len(), &shape(&families)[0]), (3, &(HASH_ONLY, vec!["3"])));
}

#[test]
fn a_query_without_a_hash_is_in_no_family() {
    let mut unknown = query("2", FILL, &[]);
    unknown.context.clear();
    assert_eq!(shape(&found(&[query("1", FILL, &[]), unknown])), [(VERIFIED, vec!["1"])]);
}

#[test]
fn a_large_family_lists_the_costliest_queries_and_adds_up_the_rest() {
    let queries = |count: usize| -> Vec<_> {
        (1..=count).map(|n| query(&format!("{n:02}"), FILL, &[]).ran(1.0, n as f64)).collect()
    };
    let all_listed = &found(&queries(MAX_FAMILY_MEMBERS))[0];
    assert_eq!((all_listed.members.len(), &all_listed.omitted), (MAX_FAMILY_MEMBERS, &None));

    let family = &found(&queries(MAX_FAMILY_MEMBERS + 2))[0];
    assert_eq!((ids(family)[0], ids(family)[MAX_FAMILY_MEMBERS - 1]), ("18", "03"));
    let rest = family.omitted.as_ref().unwrap();
    assert_eq!((rest.members, &rest.periods[0].work), (2, &work(2.0, 3.0)));
    assert_eq!((&rest.periods[0].interval, family.work()), (&hour(), work(18.0, 171.0)));
}

#[test]
fn queries_with_the_same_time_or_an_unknown_one_keep_a_fixed_order() {
    let [first, second, third] = ["1", "2", "3"].map(|id| query(id, FILL, &[]).query);
    let context = query("1", FILL, &[]).context;
    let recorded = |query, elapsed_ms| RecordedQuery {
        query,
        context: &context,
        text: Some(FILL),
        plans: vec![],
        work: RecordedWork { elapsed_ms, ..work(1.0, 0.0) },
    };
    let queries = [recorded(&third, Some(0.0)), recorded(&first, None), recorded(&second, Some(0.0))];
    let mut family = families(&ENGINE, &hour(), &queries).families.remove(0);
    list_main_members(&mut family);
    let family = &family;
    assert_eq!(ids(family), ["2", "3", "1"]);
    // One unknown time makes the sum unknown, never smaller.
    assert_eq!((family.work().elapsed_ms, family.work().calls), (None, 3.0));
}

/// The ID of each query of one hour, without anything about other hours.
fn ids_of(definitions: &[Definition]) -> Vec<Option<StatementId>> {
    recognized_by(&ENGINE, definitions).ids
}

#[test]
fn two_texts_with_one_hash_never_swap_their_ids() {
    let hour =
        |fill_ms, other_ms| [query("1", FILL, &[]).ran(1.0, fill_ms), query("2", "SELECT 1", &[]).ran(1.0, other_ms)];
    let expected = [Some(with_text(FILL)), Some(with_text("SELECT 1"))];
    assert_eq!(ids_of(&hour(900.0, 1.0)), expected);
    assert_eq!(ids_of(&hour(1.0, 900.0)), expected);
    // Neither does it matter whether the other one ran.
    assert_eq!(ids_of(&hour(900.0, 1.0)[1..]), expected[1..]);
}

#[test]
fn a_statement_has_another_id_for_as_long_as_its_text_is_missing() {
    assert_eq!(ids_of(&[query("1", None, &[])]), [Some(hash_only())]);
    assert_eq!(ids_of(&[query("1", FILL, &[])]), [Some(with_text(FILL))]);
    let both = ids_of(&[query("1", FILL, &[]), query("2", None, &[])]);
    assert_eq!(both, [Some(with_text(FILL)), Some(hash_only())]);
}

#[test]
fn a_statement_has_one_id_whatever_values_it_was_sent_with() {
    let sent = |value: &str| {
        let raw = format!("UPDATE orders SET paid = 1 WHERE id = {value}");
        match DefinitionPayload::sql_with_grammar(&raw, &crate::test_grammar::DOUBLE_GRAMMAR) {
            DefinitionPayload::Available { text, .. } => &*text.leak(),
            DefinitionPayload::Unavailable { .. } => panic!("the text is available"),
        }
    };
    let [number, name] = ["41", "'forty-two'"].map(sent);
    assert!(!number.contains("41") && !name.contains("forty"), "{number} and {name}");
    let ids = ids_of(&[query("1", number, &[]), query("2", name, &[])]);
    assert_eq!(ids, [Some(with_text(number)), Some(with_text(number))]);
}

/// An engine that keeps no hash of its statements.
struct WithoutHashes;

impl RecordedStatements for WithoutHashes {
    fn identify<'q>(&self, query: &RecordedQuery<'q>) -> Option<StatementIdentity<'q>> {
        let hash = StatementHash::NotKept { schema: query.context.get("schema")?.shown()? };
        Some(StatementIdentity { hash, text_key: TextKey::NotKept, ..ENGINE.identify(query)? })
    }

    fn counted_source(&self) -> Option<&'static culprit_protocol::CountedSource> {
        None
    }

    fn find(&self, _: &SeenRunning<'_>, _: &[RecordedName<'_>], _: bool) -> FoundQueries {
        FoundQueries::Unknown
    }

    fn plan_of<'p>(&self, _: &SeenRunning<'_>, _: &'p NativePlanIdentity) -> Option<RecordedPlan<'p>> {
        None
    }
}

#[test]
fn without_a_hash_the_text_names_the_statement() {
    let (sales, stock) = (("schema", "sales"), ("schema", "stock"));
    let queries = [
        query("1", FILL, &[sales]),
        query("2", FILL, &[sales, ("fingerprint", "F2")]),
        query("3", FILL, &[stock]),
        query("4", None, &[sales]),
    ];
    let text = |schema: &str| {
        let text_digest = digest(normalized(FILL).as_bytes());
        Some(StatementId::Text { schema: schema.into(), text_digest })
    };
    let found = recognized_by(&WithoutHashes, &queries);
    assert_eq!(found.ids, [text("sales"), text("sales"), text("stock"), None]);
    assert_eq!(shape(&found.families), [(VERIFIED, vec!["1", "2"]), (VERIFIED, vec!["3"])]);
}

#[test]
fn a_statement_without_a_text_can_be_any_with_its_hash() {
    let only =
        |hash: &str, schema: Option<&str>| StatementId::HashOnly { hash: hash.into(), schema: schema.map(Into::into) };
    let known = |schema: Option<&str>, text: &str| StatementId::HashAndText {
        hash: "F1".into(),
        schema: schema.map(Into::into),
        text_digest: text_digest(text),
    };
    let text = |schema: &str, text: &str| StatementId::Text { schema: schema.into(), text_digest: text_digest(text) };
    let sales = Some("sales");
    // Whether they can be one statement with the same text rules, and with other ones.
    let cases = [
        (known(None, "a"), only("F1", None), (true, true)),
        (known(None, "a"), only("F2", None), (false, false)),
        (known(sales, "a"), only("F1", None), (true, true)),
        (known(sales, "a"), only("F1", sales), (true, true)),
        (known(sales, "a"), only("F1", Some("stock")), (false, false)),
        (only("F1", sales), only("F1", None), (true, true)),
        (known(None, "a"), known(None, "b"), (false, true)),
        (known(sales, "a"), known(Some("stock"), "b"), (false, false)),
        (text("sales", "a"), text("sales", "b"), (false, true)),
        (text("sales", "a"), text("stock", "b"), (false, false)),
        (text("sales", "a"), only("F1", sales), (false, false)),
    ];
    for (one, other, expected) in cases {
        for (one, other) in [(&one, &other), (&other, &one)] {
            let found = (can_be_one_statement(one, other, true), can_be_one_statement(one, other, false));
            assert_eq!(found, expected, "{one:?} and {other:?}");
        }
    }
}
