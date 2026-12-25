use super::*;
use culprit_model::{NativeQueryIdentity, plan::DefinitionPayload};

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
        let recorded = |name: &str| context.get(name).map(String::as_str);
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
            level: match recorded("called by") {
                None => CallLevel::NotRecorded,
                Some("nobody") => CallLevel::TopLevel,
                Some(_) => CallLevel::Nested,
            },
        })
    }
}

struct Definition {
    query: NativeQueryIdentity,
    context: BTreeMap<String, String>,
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
    recognized_by(engine, definitions, &KnownTexts::default()).families
}

fn recognized_by(engine: &dyn RecordedStatements, definitions: &[Definition], known: &KnownTexts) -> Recognized {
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
    let found = families(engine, &hour(), &queries, known);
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

fn hash_alone(hash: &str) -> StatementId {
    StatementId::Hash { hash: hash.into(), schema: None }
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
    assert_eq!((&family.id, &family.omitted), (&hash_alone("F1"), &None));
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
        query("3", FILL, &[]).ran(1.0, 0.5),
    ]);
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
    assert_eq!(shape(&found_by(&text_only, &unknown_schema)), [(HASH_ONLY, vec!["1", "2"])]);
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
    let unknown = StatementId::TextUnknown { hash: "F1".into(), schema: None };
    assert_eq!((&families[0].id, &families[1].id), (&hash_alone("F1"), &unknown));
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
    let family = &families(&ENGINE, &hour(), &queries, &KnownTexts::default()).families[0];
    assert_eq!(ids(family), ["2", "3", "1"]);
    // One unknown time makes the sum unknown, never smaller.
    assert_eq!((family.work().elapsed_ms, family.work().calls), (None, 3.0));
}

/// The ID of each query, hour by hour, when each hour remembers the texts of those before it.
fn ids_by_hour(hours: &[&[Definition]]) -> Vec<Vec<Option<StatementId>>> {
    let mut known = KnownTexts::default();
    let recognize = |definitions: &&[Definition]| {
        let found = recognized_by(&ENGINE, definitions, &known);
        known.learn(&found.families);
        found.ids
    };
    hours.iter().map(recognize).collect()
}

#[test]
fn a_statement_keeps_its_id_when_its_text_arrives_late_or_is_missing_again() {
    let hours = ids_by_hour(&[&[query("1", None, &[])], &[query("1", FILL, &[])], &[query("2", None, &[])]]);
    assert_eq!(hours, vec![vec![Some(hash_alone("F1"))]; 3]);
}

#[test]
fn a_second_text_with_the_same_hash_gets_an_id_of_its_own_and_the_first_keeps_its_id() {
    let (first, second) = (|| query("1", FILL, &[]), || query("2", "SELECT 1", &[]).ran(1.0, 900.0));
    let text_digest = digest(normalized("SELECT 1").as_bytes());
    let own = Some(StatementId::HashAndText { hash: "F1".into(), schema: None, text_digest });
    let plain = Some(hash_alone("F1"));
    let unknown = Some(StatementId::TextUnknown { hash: "F1".into(), schema: None });
    let hours = ids_by_hour(&[&[first()], &[second(), first()], &[second()], &[query("3", None, &[])], &[first()]]);
    let expected =
        [vec![plain.clone()], vec![own.clone(), plain.clone()], vec![own.clone()], vec![unknown], vec![plain.clone()]];
    assert_eq!(hours, expected);
    // Without an earlier hour, the one with more time counts as the first.
    let at_once = &ids_by_hour(&[&[first(), second()]])[0];
    assert_eq!((at_once[1].clone(), at_once[0] == plain), (plain, false));
}

#[test]
fn two_new_texts_with_the_same_time_are_named_the_same_way_in_any_order() {
    let named = |queries: [&'static str; 2]| {
        let hour = queries.map(|text| query(text, text, &[]));
        let ids = ids_by_hour(&[&hour]).remove(0);
        queries.into_iter().zip(ids).collect::<BTreeMap<_, _>>()
    };
    assert_eq!(named([FILL, "SELECT 1"]), named(["SELECT 1", FILL]));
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
    let ids = &ids_by_hour(&[&[query("1", sent("41"), &[]), query("2", sent("'forty-two'"), &[])]])[0];
    assert_eq!(ids, &[Some(hash_alone("F1")), Some(hash_alone("F1"))]);
}

/// An engine that keeps no hash of its statements.
struct WithoutHashes;

impl RecordedStatements for WithoutHashes {
    fn identify<'q>(&self, query: &RecordedQuery<'q>) -> Option<StatementIdentity<'q>> {
        let hash = StatementHash::NotKept { schema: query.context.get("schema")? };
        Some(StatementIdentity { hash, text_key: TextKey::NotKept, ..ENGINE.identify(query)? })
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
    let found = recognized_by(&WithoutHashes, &queries, &KnownTexts::default());
    assert_eq!(found.ids, [text("sales"), text("sales"), text("stock"), None]);
    assert_eq!(shape(&found.families), [(VERIFIED, vec!["1", "2"]), (VERIFIED, vec!["3"])]);
}
