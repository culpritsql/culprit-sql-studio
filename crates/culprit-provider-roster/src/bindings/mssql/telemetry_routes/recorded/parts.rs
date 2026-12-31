//! What an answer keeps and names if a login lacks a right that only a part of it needs. The answer with every right
//! says what has to stay.
use super::{row, sources};
use crate::mssql::telemetry::{CollectionDescription, TelemetryRecord};
use culprit_mssql::reads::Lacking;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// The sources and the rows of one answer, as a report saves them.
#[derive(Clone, PartialEq)]
pub(super) struct Seen {
    sources: BTreeMap<String, Value>,
    /// By source and key.
    rows: BTreeMap<(String, String), Value>,
}

/// Where the rows have what the capture found out about its question.
const FOUND_OUT: &str = "what the question found out";

impl Seen {
    pub(super) fn in_answer((capture, records): &(CollectionDescription, Vec<TelemetryRecord>)) -> Self {
        let sources = sources(capture).into_iter().map(|(name, source)| (name.to_owned(), saved(source)));
        let rows = records.iter().map(|record| {
            let row = row(capture, record);
            // Around its fact, a definition also has a version, which is a digest of the fact.
            let value = row.fact.map_or_else(|| saved(record), saved);
            ((row.source.unwrap_or(&capture.source).to_owned(), row.key), value)
        });
        let answer = found_out(capture).map(|answer| ((FOUND_OUT.to_owned(), String::new()), answer));
        Self { sources: sources.collect(), rows: rows.chain(answer).collect() }
    }

    /// The same without the run of the server that answered, which is also in the name of what lives as long as the run. Its
    /// source says itself if that is missing and who hides it. An answer also repeats its question, with the run and the report
    /// that it came from. The run can be in the key of a row that names it, as `whole` shows. If this row is the only one of
    /// its source, it's the same row on any run.
    pub(super) fn on_any_run(self, whole: &Self) -> Self {
        /// Whether there was one.
        fn forget(value: &mut Value) -> bool {
            match value {
                Value::Object(fields) => {
                    let all = fields.len();
                    fields.retain(|name, _| !["partition", "process_epoch"].contains(&name.as_str()));
                    let had_one = fields.len() < all;
                    if let Some(Value::Object(question)) = fields.get_mut("focus") {
                        question.retain(|name, _| !["epoch", "parent"].contains(&name.as_str()));
                    }
                    fields.values_mut().fold(had_one, |had_one, value| had_one | forget(value))
                }
                Value::Array(values) => values.iter_mut().fold(false, |had_one, value| had_one | forget(value)),
                _ => false,
            }
        }
        let names_its_run = |source| whole.only_row_of(source).is_some_and(|row| forget(&mut row.clone()));
        let the_only_ones: BTreeSet<_> =
            self.sources_with_one_row().filter(|source| names_its_run(source)).map(str::to_owned).collect();
        let rows = self.rows.into_iter().map(|((source, key), mut value)| {
            forget(&mut value);
            let key = if the_only_ones.contains(&source) { "the only one".to_owned() } else { key };
            ((source, key), value)
        });
        Self { sources: self.sources, rows: rows.collect() }
    }

    fn sources_with_one_row(&self) -> impl Iterator<Item = &str> {
        self.rows.keys().map(|(source, _)| source.as_str()).filter(|source| self.only_row_of(source).is_some())
    }

    fn only_row_of(&self, source: &str) -> Option<&Value> {
        let mut rows = self.rows.iter().filter(|((of, _), _)| of == source).map(|(_, row)| row);
        rows.next().filter(|_| rows.next().is_none())
    }

    fn has_rows(&self) -> bool {
        self.rows.keys().any(|(source, _)| source != FOUND_OUT)
    }
}

/// What the capture says about the request that it was asked about. It isn't a row, and a report shows it as well.
pub(super) fn found_out(capture: &CollectionDescription) -> Option<Value> {
    let of_a_chain = capture.observation.focused_blocking_result().map(|(_, chain)| saved(chain));
    of_a_chain.or_else(|| capture.observation.engine_scope().map(saved))
}

fn saved(value: impl serde::Serialize) -> Value {
    serde_json::to_value(value).unwrap()
}

/// Which of `lacks` are missing in `partial`, the answer without `right`, and what is wrong with it. Nothing is wrong if it
/// lacks nothing else, and names the right wherever something is missing.
pub(super) fn check(whole: &Seen, partial: &Seen, lacks: &[Lacking], right: &str) -> (BTreeSet<usize>, Vec<String>) {
    let mut wrong = Vec::new();
    let mut found = BTreeSet::new();
    let mut gaps = BTreeSet::new();
    let mentions = |value: Option<&Value>| value.map_or(0, |value| value.to_string().matches(right).count());
    // A row can name the right for something that nobody sees with it either. The whole answer then has that too.
    let names = |with, without| mentions(without) > mentions(with);
    if whole.has_rows() && !partial.has_rows() {
        wrong.push("keeps no row, so more than a part is missing".into());
    }
    if whole.sources.keys().ne(partial.sources.keys()) {
        wrong.push(format!("reports {:?}", partial.sources.keys()));
    }
    for (name, with) in &whole.sources {
        let Some(without) = partial.sources.get(name) else { continue };
        if ["state", "complete_scope", "records"].iter().all(|field| with[field] == without[field]) {
            continue;
        }
        let is_unplaced = with["records"] == without["records"] && without.get("unplaced").is_some();
        let (names_it_in, what) = if is_unplaced { ("unplaced", "the server") } else { ("missing_right", "rows") };
        if !is_unplaced {
            gaps.insert(name);
        }
        let is_this = |(_, lacking): &(usize, &Lacking)| match lacking {
            Lacking::ServerOf(source) => is_unplaced && source == name,
            Lacking::RowsOf(source) => !is_unplaced && source == name,
            Lacking::Field(_) => false,
        };
        match lacks.iter().enumerate().find(is_this) {
            Some((declared, _)) => _ = found.insert(declared),
            None => wrong.push(format!("doesn't declare that {what} of {name} can be missing")),
        }
        if without["complete_scope"] != false || !names(with.get(names_it_in), without.get(names_it_in)) {
            wrong.push(format!("leaves no gap in {name} that names the right"));
        }
    }
    for (at @ (source, key), with) in &whole.rows {
        let Some(without) = partial.rows.get(at) else {
            if !gaps.contains(source) {
                wrong.push(format!("loses the row {key} and says that {source} is complete"));
            }
            continue;
        };
        let mut places = BTreeSet::new();
        changed(with, without, &mut Vec::new(), &mut places);
        for place in &places {
            let is_here = |(_, lacking): &(usize, &Lacking)| matches!(lacking, Lacking::Field(field) if place.split('/').any(|name| name == *field));
            match lacks.iter().enumerate().find(is_here) {
                Some((declared, _)) => _ = found.insert(declared),
                None => wrong.push(format!("doesn't declare that {place} is missing")),
            }
        }
        // What the capture found out is about all of its sources.
        let is_its = |name: &&String| source == FOUND_OUT || *name == source;
        let names_it = |name: &String| names(whole.sources.get(name), partial.sources.get(name));
        let in_its_source = || partial.sources.keys().filter(is_its).any(names_it);
        if !places.is_empty() && !names(Some(with), Some(without)) && !in_its_source() {
            wrong.push(format!("doesn't name the right for {places:?}"));
        }
    }
    if let Some((_, key)) = partial.rows.keys().find(|at| !whole.rows.contains_key(at)) {
        wrong.push(format!("has a new row {key}"));
    }
    (found, wrong)
}

/// What no recording lacks without the right, although its read declares that it's missing then.
pub(super) fn still_there<'a>(lacks: &'a [Lacking], found: &'a BTreeSet<usize>) -> impl Iterator<Item = &'a Lacking> {
    lacks.iter().enumerate().filter(|(declared, _)| !found.contains(declared)).map(|(_, lacking)| lacking)
}

/// Every place where the two are different. The places in a list have no numbers.
fn changed<'a>(with: &'a Value, without: &'a Value, at: &mut Vec<&'a str>, places: &mut BTreeSet<String>) {
    match (with, without) {
        (Value::Object(with), Value::Object(without)) => {
            for name in with.keys().chain(without.keys()).collect::<BTreeSet<_>>() {
                at.push(name);
                let value = |fields: &'a serde_json::Map<String, Value>| fields.get(name).unwrap_or(&Value::Null);
                changed(value(with), value(without), at, places);
                at.pop();
            }
        }
        (Value::Array(with), Value::Array(without)) if with.len() == without.len() => {
            with.iter().zip(without).for_each(|(with, without)| changed(with, without, at, places));
        }
        _ if with == without => {}
        _ => _ = places.insert(at.join("/")),
    }
}

/// Answers that break one rule each, which no read of the table does.
mod tests {
    use super::*;
    use serde_json::json;

    const RIGHT: &str = "VIEW DEFINITION";

    fn source(records: u32, gap: bool) -> Value {
        let mut source = json!({ "state": "collected", "complete_scope": !gap, "records": records });
        if gap {
            source["state"] = json!("partial");
            source["missing_right"] = json!({ "rights": [RIGHT] });
        }
        source
    }

    fn whole() -> Seen {
        let sources = [("requests", source(2, false)), ("identities", source(1, false))];
        let request = |name: &str| json!({ "wait": "LCK_M_X", "chain": [{ "code": { "name": name } }] });
        let rows = [
            (("requests", "1"), request("dbo.a")),
            (("requests", "2"), request("dbo.b")),
            (("identities", "t"), json!({ "last": "7" })),
        ];
        Seen {
            sources: sources.map(|(name, source)| (name.to_owned(), source)).into(),
            rows: rows.map(|((source, key), row)| ((source.to_owned(), key.to_owned()), row)).into(),
        }
    }

    fn request<'a>(seen: &'a mut Seen, key: &str) -> &'a mut Value {
        seen.rows.get_mut(&("requests".to_owned(), key.to_owned())).unwrap()
    }

    /// The answer without the names of the code. Each row says which right shows its name.
    fn without_names() -> Seen {
        let mut partial = whole();
        for key in ["1", "2"] {
            request(&mut partial, key)["chain"][0]["code"] = json!({ "name": null, "permission": RIGHT });
        }
        partial
    }

    /// The answer without the rows of one source, which says so.
    fn without_identities() -> Seen {
        let mut partial = whole();
        partial.rows.retain(|(source, _), _| source != "identities");
        partial.sources.insert("identities".into(), source(0, true));
        partial
    }

    /// The answer with every row, where nobody knows which run of the server the requests are from.
    fn without_server() -> Seen {
        let mut partial = whole();
        let source = partial.sources.get_mut("requests").unwrap();
        (source["state"], source["complete_scope"]) = (json!("partial"), json!(false));
        source["unplaced"] = json!({ "missing": "start", "right": RIGHT });
        partial
    }

    const NAMES: &[Lacking] = &[Lacking::Field("code")];
    const IDENTITIES: &[Lacking] = &[Lacking::RowsOf("identities")];
    const SERVER: &[Lacking] = &[Lacking::ServerOf("requests")];

    #[track_caller]
    fn is_as_declared(partial: &Seen, lacks: &[Lacking]) {
        let (found, wrong) = check(&whole(), partial, lacks, RIGHT);
        assert_eq!((found.len(), wrong), (lacks.len(), vec![]));
        assert_eq!(still_there(lacks, &found).next(), None);
    }

    #[track_caller]
    fn is_refused(partial: &Seen, lacks: &[Lacking], why: &str) {
        let (_, wrong) = check(&whole(), partial, lacks, RIGHT);
        assert!(wrong.iter().any(|wrong| wrong.contains(why)), "{wrong:?}");
    }

    #[test]
    fn an_answer_may_lack_what_is_declared_if_it_names_the_right() {
        is_as_declared(&without_names(), NAMES);
        is_as_declared(&without_identities(), IDENTITIES);
        is_as_declared(&without_server(), SERVER);
        // The coverage can name it once for all rows.
        let mut partial = without_names();
        for key in ["1", "2"] {
            request(&mut partial, key)["chain"][0]["code"] = json!({ "name": null });
        }
        partial.sources.get_mut("requests").unwrap()["unread_use"] = json!({ "rights": [RIGHT] });
        is_as_declared(&partial, NAMES);
    }

    #[test]
    fn what_is_missing_has_to_name_the_right() {
        let mut silent = without_names();
        request(&mut silent, "2")["chain"][0]["code"] = json!({ "name": null });
        is_refused(&silent, NAMES, "doesn't name the right");
        let mut silent = without_identities();
        silent.sources.get_mut("identities").unwrap().as_object_mut().unwrap().remove("missing_right");
        is_refused(&silent, IDENTITIES, "leaves no gap in identities");
        let mut complete = without_identities();
        complete.sources.insert("identities".into(), source(0, false));
        is_refused(&complete, IDENTITIES, "leaves no gap in identities");
        let mut silent = without_server();
        silent.sources.get_mut("requests").unwrap()["unplaced"] = json!({ "missing": "start" });
        is_refused(&silent, SERVER, "leaves no gap in requests");
    }

    #[test]
    fn everything_else_has_to_stay() {
        let mut more = without_names();
        request(&mut more, "1")["wait"] = Value::Null;
        is_refused(&more, NAMES, "doesn't declare that wait is missing");
        let mut fewer = without_names();
        fewer.rows.remove(&("requests".to_owned(), "2".to_owned()));
        is_refused(&fewer, NAMES, "loses the row 2");
        is_refused(&without_identities(), NAMES, "doesn't declare that rows of identities can be missing");
        is_refused(&without_server(), NAMES, "doesn't declare that the server of requests can be missing");
        let mut fewer = without_server();
        fewer.rows.remove(&("requests".to_owned(), "2".to_owned()));
        is_refused(&fewer, SERVER, "loses the row 2");
        fewer.sources.get_mut("requests").unwrap()["records"] = json!(1);
        is_refused(&fewer, SERVER, "doesn't declare that rows of requests can be missing");
        let mut nothing = without_identities();
        nothing.rows.clear();
        is_refused(&nothing, IDENTITIES, "keeps no row");
        // What a question found out isn't a row.
        nothing.rows.insert((FOUND_OUT.to_owned(), String::new()), json!({ "state": "gone" }));
        is_refused(&nothing, IDENTITIES, "keeps no row");
        let mut other = without_names();
        other.sources.remove("identities");
        is_refused(&other, NAMES, "reports");
    }

    /// What a pool hides is the run, and not another row.
    #[test]
    fn the_only_row_of_a_source_is_the_same_one_on_any_run() {
        let seen = |rows: &[(&str, Value)]| {
            let rows = rows.iter().map(|(key, row)| (("requests".to_owned(), (*key).to_owned()), row.clone()));
            Seen { sources: BTreeMap::new(), rows: rows.collect() }
        };
        let on = |run: &str, wait: &str| json!({ "context": { "partition": run }, "wait": wait });
        let is_the_same = |whole: &Seen, other: &Seen| {
            check(&whole.clone().on_any_run(whole), &other.clone().on_any_run(whole), &[], RIGHT).1.is_empty()
        };
        assert!(is_the_same(&seen(&[("a", on("1", "LCK_M_X"))]), &seen(&[("b", on("2", "LCK_M_X"))])));
        assert!(
            !is_the_same(&seen(&[("a", on("1", "LCK_M_X"))]), &seen(&[("b", on("2", "LCK_M_S"))])),
            "another answer"
        );
        let silent = json!({ "context": {}, "wait": "LCK_M_X" });
        assert!(is_the_same(&seen(&[("a", on("1", "LCK_M_X"))]), &seen(&[("b", silent)])), "a pool hides the run");
        let two = |second: &str| seen(&[("a", on("1", "LCK_M_X")), (second, on("1", "LCK_M_S"))]);
        assert!(!is_the_same(&two("b"), &two("c")), "nobody can say which one of two it is");
        let to = |report: &str, session: u8| {
            let question = json!({ "epoch": { "restart": report }, "parent": report, "session": session });
            seen(&[(report, json!({ "context": { "partition": report }, "focus": question }))])
        };
        assert!(is_the_same(&to("1", 42), &to("2", 42)));
        assert!(!is_the_same(&to("1", 42), &to("2", 43)), "a question about somebody else");
        let without = |key: &str| seen(&[(key, json!({ "wait": "LCK_M_X" }))]);
        assert!(!is_the_same(&without("a"), &without("b")), "its key doesn't come from the run");
    }

    #[test]
    fn nothing_is_declared_that_stays() {
        let lacks = [Lacking::Field("code"), Lacking::Field("wait")];
        let (found, _) = check(&whole(), &without_names(), &lacks, RIGHT);
        assert!(still_there(&lacks, &found).eq([&Lacking::Field("wait")]));
        let (found, _) = check(&whole(), &whole(), IDENTITIES, RIGHT);
        assert!(still_there(IDENTITIES, &found).eq(IDENTITIES));
        let (found, _) = check(&whole(), &whole(), SERVER, RIGHT);
        assert!(still_there(SERVER, &found).eq(SERVER));
    }
}
