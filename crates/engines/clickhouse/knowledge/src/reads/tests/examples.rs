//! Plays the rows that each read gives as its example, and checks what every read has to keep. So a new read needs no test
//! for any of this.
use super::{
    acquisition::{Sent, VERSIONS, complete},
    *,
};
use crate::reads::{
    async_inserts::AsyncInserts,
    declaration::{ScanRead, SentRow},
    part_history::PartHistory,
    part_retention::PartRetention,
    query_metrics::QueryMetrics,
    validation::Description,
};
use culprit_model::{ids::valid_evidence_key as valid_key, redact::HiddenValues};
use culprit_protocol::{
    DefinitionFields,
    declared_reads::test_support::{Decisions, PlayedRow, Promises},
    redact::FactShareDisposition,
};
use serde::{
    Deserializer,
    de::{DeserializeOwned, Error as _, Visitor, value::Error as Refused},
};
use serde_json::Value;

struct Example {
    saved: SavedRead,
    text: &'static str,
    rows: Vec<Value>,
    saves: Value,
    /// The names that a shared report shows letter by letter.
    shown: &'static [&'static str],
}

fn examples() -> Vec<Example> {
    macro_rules! listed {
        (
            scan { $($scan:tt)* }
            poll { $($poll:tt)* }
            saved { $($read:ty => $variant:ident($($row:ident)::+);)* }
            computed { $($computed:tt)* }
        ) => { vec![$(Example {
            saved: <$read>::SAVED,
            text: <$read as SystemRead>::EXAMPLE,
            rows: serde_json::from_str(<$read as SystemRead>::EXAMPLE).unwrap(),
            saves: <$read as SystemRead>::saves(),
            shown: <$($row)::+ as SystemRow>::SHOWN,
        }),*] };
    }
    every_read! { listed }
}

/// A capture of each kind from a server that has the rows of every example.
fn captures() -> Vec<(ReadScope, OperationalCapture)> {
    let earlier_request = Some(request_at(1_767_322_800_000_000));
    let compared = ClickHouseInvestigation { table: None, earlier_request, ..recorded_insert() };
    let about = |focus: ClickHouseInvestigation| {
        let focus = Box::new(focus);
        (ReadScope::RecordedRequest { focus: focus.clone() }, CaptureSelection::Operational(Some(focus)))
    };
    let kinds = [
        (ReadScope::Database, CaptureSelection::Operational(None)),
        (ReadScope::Node, CaptureSelection::Node(fixture().node_identity())),
        about(recorded_insert()),
        about(compared),
    ];
    let budget = CollectionBudget { max_snapshot_rows: 5000, ..Default::default() };
    let captured = kinds.map(|(scope, selection)| {
        let answers = examples().into_iter().map(|example| (example.saved.read.sent(), Ok(example.rows)));
        let mut session = Sent::on(VERSIONS[1]);
        session.answers = answers.collect();
        let open = || Ok(session.clone());
        let mut reader = CaptureReader::new(open, "localhost".into(), 8123, selection, &budget).unwrap();
        let Capture::Operational(mut captured) = complete(reader.observe()).unwrap() else { panic!("rows of a read") };
        add_unapproved(&mut captured, &scope, &session);
        (scope, captured)
    });
    captured.into()
}

/// No capture sends a read before its approval. Its rows have to keep their promises all the same.
fn add_unapproved(captured: &mut OperationalCapture, scope: &ReadScope, session: &Sent) {
    let (owner, mut effort) = (fixture(), Effort::of(u32::MAX));
    let window = Window::ending(owner.clock().unwrap(), HISTORY_MINUTES).unwrap();
    let recorded = match scope {
        ReadScope::RecordedRequest { focus } => Some(Recorded { focus, execution: None }),
        _ => None,
    };
    for saved in validation::reads_of(scope).filter(|saved| saved.approval.servers().is_none()) {
        let labels = session.endpoint_labels();
        let asked = Asked { records: &captured.records, recorded, ..Asked::about(&owner, &window, labels) };
        let Question::About { time, .. } = (saved.asks)(&asked) else { continue };
        let rows = complete(saved.capture(session, &asked, &time, saved.read.row_limit, &mut effort)).unwrap();
        captured.sources.push(rows.coverage(&saved.read));
        let rows = rows.rows.into_iter().map(|row| ClickhouseFact::Observation(Box::new(row)));
        captured.records.extend(rows.map(|row| CapturedFact::new(saved.read.source.name, row).unwrap()));
    }
}

/// What a store says about the whole capture, and its rows, each with its source and its key.
fn described(
    scope: ReadScope,
    capture: OperationalCapture,
) -> (Description, Vec<(&'static str, String, ClickhouseFact)>) {
    let OperationalCapture { target, partition, source, observed_from, observed_until, records, sources } = capture;
    let description = CollectionDescriptionFields {
        source: SourceId::parse(source).unwrap(),
        observation: ObservationFrame::Snapshot {
            observed_from: UtcInstant::parse(&observed_from).unwrap(),
            observed_until: UtcInstant::parse(&observed_until).unwrap(),
            records: records.len() as u32,
            sources,
        },
        continuity: SourceContinuity::Unverified,
        target,
        partition,
        scope,
    };
    (description, records.into_iter().map(CapturedFact::into_parts).collect())
}

/// The row as an export and every report have it.
fn shared(fact: &ClickhouseFact) -> Option<ClickhouseFact> {
    let mut fact = fact.clone();
    let shared = fact.withdraw_for_sharing(&mut HiddenValues::default());
    matches!(shared, FactShareDisposition::Keep).then_some(fact)
}

#[test]
fn the_rows_of_a_declared_read_keep_their_promises() {
    let (mut played, mut wrong, mut decisions) = (Vec::new(), Vec::new(), Decisions::default());
    for (scope, capture) in captures() {
        let (description, records) = described(scope, capture);
        let ObservationFrame::Snapshot { sources, .. } = &description.observation else { unreachable!() };
        let lost = sources.iter().filter(|source| source.state != SourceState::Collected);
        wrong.extend(lost.map(|source| format!("the example isn't all that its capture has: {source:?}")));
        let of_the_capture = records.into_iter().map(|(source, key, fact)| {
            let is_kept = operational_row_matches(&description, fact.observation().unwrap(), source, &key);
            (source, key, fact, is_kept)
        });
        played.push(of_the_capture.collect::<Vec<_>>());
    }
    for Example { saved: SavedRead { read, .. }, text, saves, .. } in examples() {
        let (name, mut promises) = (read.source.name, Promises::default());
        // Several captures can ask the same read. Each has its rows once.
        let own = played.iter().map(|rows| rows.iter().filter(|(source, ..)| *source == name).collect::<Vec<_>>());
        let own: Vec<_> = own.filter(|rows| !rows.is_empty()).collect();
        let first = own.first().into_iter().flatten().map(|(_, _, fact, _)| fact).collect::<Vec<_>>();
        decisions.played(name, saves, text, vec![serde_json::to_value(first).unwrap()]);
        for rows in &own {
            let recorded = rows.iter().map(|(_, key, fact, is_kept)| PlayedRow {
                key: key.clone(),
                record: fact,
                is_valid: fact.observation().unwrap().is_valid(),
                is_kept: *is_kept,
                exported: shared(fact),
            });
            promises.capture(name, Ok(&recorded.collect::<Vec<_>>()), read.row_limit);
        }
        for (_, key, fact, _) in own.into_iter().flatten() {
            let mut recorded = DefinitionFields::new("");
            fact.record_definitions(&mut recorded);
            // If it can't be shared, that was said above.
            promises.keeps(name, key, fact, recorded, |fact| {
                if let Some(shown) = shared(fact) {
                    *fact = shown;
                }
            });
        }
        wrong.extend(promises.finish(name));
    }
    wrong.extend(decisions.broken(examples().iter().map(|example| example.saved.read.source.name)));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Each of these values leaves the rest of the row as it was. So every part of the check has to look for itself.
#[test]
fn a_row_with_one_wrong_value_belongs_to_no_capture() {
    use serde_json::json;
    let wrong = [
        (AsyncInserts::READ, "/status", json!("")),
        (DistributedRegressions::READ, "/earlier_example/2", json!(1_767_322_140_000_000i64)),
        (DistributionQueue::READ, "/is_blocked", json!(2)),
        (DistributionQueue::READ, "/queue_id", json!("0A1B")),
        (DistributionQueue::READ, "/queue_id", json!("no".repeat(32))),
        (PartHistory::READ, "/event", json!("")),
        (PartHistory::READ, "/table", json!("orders")),
        (PartRetention::READ, "/table", json!("orders")),
        (PartRetention::READ, "/observed_us", json!(1_767_323_100_000_000i64)),
        (PlanComparison::READ, "/earlier/query_id", json!("query-2")),
        (QueryMetrics::READ, "/peak_memory_usage", json!(1)),
        (RecordedExecution::READ, "/profile", json!({ "ACounterOfNobody": 1 })),
        (Replicas::READ, "/is_session_expired", json!(2)),
        (WorkerPool::READ, "/minutes/0/minute", json!(1_767_322_680)),
        (WorkerPool::READ, "/minutes/4/intervals", json!(0)),
    ];
    let captures: Vec<_> = captures().into_iter().map(|(scope, capture)| described(scope, capture)).collect();
    let fits = |capture: &Description, row: &Value| {
        operational_point_fits(capture, &serde_json::from_value(row.clone()).unwrap())
    };
    for (read, place, value) in wrong {
        let mut tried = 0;
        for (capture, records) in &captures {
            for (_, _, fact) in records.iter().filter(|(source, ..)| *source == read.source.name) {
                let mut row = serde_json::to_value(fact.observation().unwrap()).unwrap();
                assert!(fits(capture, &row), "{row}");
                let Some(at) = row.pointer_mut(&format!("/observation{place}")) else { continue };
                *at = value.clone();
                assert!(!fits(capture, &row), "{row}");
                tried += 1;
            }
        }
        assert!(tried > 0, "{} has no example with {place}", read.source.name);
    }
}

/// Some rows say nothing of their own about the capture that they come from.
#[test]
fn a_capture_has_no_row_of_a_read_that_it_never_sends() {
    let captures: Vec<_> = captures().into_iter().map(|(scope, capture)| described(scope, capture)).collect();
    for (capture, _) in &captures {
        for (source, _, fact) in captures.iter().flat_map(|(_, records)| records) {
            let sent = validation::reads_of(&capture.scope).any(|saved| saved.read.source.name == *source);
            let fits = operational_point_fits(capture, fact.observation().unwrap());
            assert!(sent || !fits, "{:?} {fact:?}", capture.scope);
        }
    }
}

/// Somebody can have written a password into any name.
#[test]
fn a_shared_row_shows_a_password_only_where_the_read_says_so() {
    const NAME: &str = "password=hunter2";
    fn texts(value: &Value, at: String, found: &mut Vec<String>) {
        match value {
            Value::String(_) => found.push(at),
            Value::Object(fields) => {
                fields.iter().for_each(|(name, value)| texts(value, format!("{at}/{name}"), found));
            }
            Value::Array(values) => {
                values.iter().enumerate().for_each(|(nth, value)| texts(value, format!("{at}/{nth}"), found));
            }
            _ => {}
        }
    }
    let captures = captures();
    let records: Vec<_> = captures.into_iter().flat_map(|(_, capture)| capture.records).collect();
    let rows: Vec<_> = records.into_iter().map(CapturedFact::into_parts).collect();
    let mut wrong = Vec::new();
    for Example { saved, shown, .. } in examples() {
        let mut found = BTreeSet::new();
        for (_, _, fact) in rows.iter().filter(|(source, ..)| *source == saved.read.source.name) {
            let row = serde_json::to_value(fact).unwrap();
            let mut places = Vec::new();
            texts(&row["data"], "/data".into(), &mut places);
            for place in places {
                let mut changed = row.clone();
                *changed.pointer_mut(&place).unwrap() = NAME.into();
                // A row that can't have such a name there is in no report.
                let Some(shown) = serde_json::from_value(changed).ok().and_then(|fact| shared(&fact)) else { continue };
                if serde_json::to_string(&shown).unwrap().contains("hunter2") {
                    let named = place.rsplit('/').find(|part| part.parse::<usize>().is_err());
                    found.insert(named.unwrap().to_owned());
                }
            }
        }
        let shown: BTreeSet<_> = shown.iter().map(|name| (*name).to_owned()).collect();
        if found != shown {
            wrong
                .push(format!("{}: a shared row shows {found:?}, and the read says {shown:?}", saved.read.source.name));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Asks a type for the names that it reads, and gives it nothing.
struct NamesOf<'a>(&'a mut Vec<&'static str>);

impl<'de> Deserializer<'de> for NamesOf<'_> {
    type Error = Refused;

    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> std::result::Result<V::Value, Refused> {
        Err(Refused::custom("it has nothing"))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        names: &'static [&'static str],
        visitor: V,
    ) -> std::result::Result<V::Value, Refused> {
        self.0.extend(names);
        self.deserialize_any(visitor)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option unit unit_struct
        newtype_struct seq tuple tuple_struct map enum identifier ignored_any
    }
}

fn names_of<Sent: DeserializeOwned>() -> Vec<&'static str> {
    let mut names = Vec::new();
    assert!(Sent::deserialize(NamesOf(&mut names)).is_err());
    names
}

/// The columns that a statement answers with. With a pattern among them, an old server can have fewer.
pub(super) fn columns(sql: &str) -> (BTreeSet<String>, bool) {
    let sql = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    // This one only chooses among the rows of the statement inside, and keeps its columns but for these.
    if let Some((left_out, inside)) =
        sql.split_once("SELECT * EXCEPT (").and_then(|(_, rest)| rest.split_once(") FROM ("))
    {
        let (mut found, has_pattern) = columns(inside);
        found.retain(|column| !left_out.split(", ").any(|name| name == column));
        return (found, has_pattern);
    }
    let (mut depth, mut quoted, mut start, mut found) = (0, false, None, Vec::new());
    for (at, letter) in sql.char_indices() {
        match letter {
            '\'' => quoted = !quoted,
            _ if quoted => {}
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            _ if depth > 0 => {}
            'S' if start.is_none() && sql[at..].starts_with("SELECT ") => start = Some(at + "SELECT ".len()),
            ',' | ' ' if letter == ',' || sql[at..].starts_with(" FROM ") => {
                let Some(from) = start else { continue };
                found.push(sql[from..at].trim().to_owned());
                start = Some(at + 1);
                if letter == ' ' {
                    break;
                }
            }
            _ => {}
        }
    }
    let count = found.len();
    found.retain(|column| !column.starts_with("COLUMNS("));
    let has_pattern = found.len() < count;
    let named = |column: String| {
        let name = column.rsplit_once(" AS ").map_or(column.as_str(), |(_, name)| name);
        name.rsplit('.').next().unwrap().to_owned()
    };
    (found.into_iter().map(named).collect(), has_pattern)
}

/// The ID of each request in it. An example begins with its ID.
fn request_ids<'a>(value: &'a Value, found: &mut BTreeSet<&'a str>) {
    match value {
        Value::Object(fields) => {
            found.extend(fields.iter().filter_map(|(name, value)| match value {
                Value::Array(example) if name.ends_with("example") => example[0].as_str(),
                value => name.ends_with("query_id").then(|| value.as_str())?,
            }));
            fields.values().for_each(|field| request_ids(field, found));
        }
        Value::Array(items) => items.iter().for_each(|item| request_ids(item, found)),
        _ => {}
    }
}

/// Clients choose the IDs of their requests. One that no report can show costs neither the other rows nor its own.
#[test]
fn a_request_whose_id_no_report_can_show_keeps_its_row() {
    let (owner, mut with_ids) = (fixture(), 0);
    let window = Window::ending(owner.clock().unwrap(), HISTORY_MINUTES).unwrap();
    let focus =
        ClickHouseInvestigation { earlier_request: Some(request_at(1_767_322_800_000_000)), ..recorded_insert() };
    for Example { saved, rows, .. } in examples() {
        let text = serde_json::json!({ "data": rows }).to_string();
        let found = captures().into_iter().flat_map(|(_, capture)| capture.records).collect::<Vec<_>>();
        let asked = Asked {
            records: &found,
            recorded: Some(Recorded { focus: &focus, execution: None }),
            ..Asked::about(&owner, &window, "")
        };
        // A read that asks for a request by its ID gets the same ID back. Without the run that it compares, one of them can't
        // even say what it asks.
        let Ok(bound) = saved.parameters(&asked, &window, 1) else { continue };
        if bound.iter().any(|(_, value)| *value == focus.request.query_id) {
            continue;
        }
        let play = |text: &str| {
            let played = saved.rows(text.as_bytes(), &asked, &window, saved.read.row_limit);
            let rows = played.unwrap_or_else(|error| panic!("{}: {error:?}: {text}", saved.read.source.name)).rows;
            serde_json::to_value(rows).unwrap()
        };
        let rows = play(&text);
        let mut ids = BTreeSet::new();
        request_ids(&rows, &mut ids);
        with_ids += usize::from(!ids.is_empty());
        for odd in ["x".repeat(513), "two\\nlines".to_owned()] {
            let sent =
                ids.iter().fold(text.clone(), |text, id| text.replace(&format!("\"{id}\""), &format!("\"{id}{odd}\"")));
            let played = play(&sent);
            assert_eq!(played.as_array().unwrap().len(), rows.as_array().unwrap().len(), "{}", saved.read.source.name);
            let mut shown = BTreeSet::new();
            request_ids(&played, &mut shown);
            assert_eq!(shown.len(), ids.len(), "{}: each has its own", saved.read.source.name);
            assert!(shown.iter().all(|id| valid_key(id)), "{}: {shown:?}", saved.read.source.name);
        }
    }
    assert!(with_ids >= 8, "{with_ids} reads were played with other IDs");
}

/// A misspelled name of a column would only be a value that is always missing.
#[test]
fn a_statement_answers_with_every_value_that_its_row_reads() {
    let mut rows = Vec::new();
    macro_rules! listed {
        (
            scan { $($scan:ty;)* }
            poll { $($poll:ty;)* }
            saved { $($read:ty => $variant:ident($($row:ident)::+);)* }
            computed { $($computed:tt)* }
        ) => {
            $(rows.push((<$scan>::READ, names_of::<<$scan as ScanRead>::Sent>()));)*
            $(rows.push((<$poll>::READ, names_of::<<$poll as ScanRead>::Sent>()));)*
            $(
                let mut names = names_of::<<$read as SystemRead>::Sent>();
                if names.is_empty() {
                    // It takes the names of the row that it becomes, and has some of its own.
                    names = names_of::<<<$read as SystemRead>::Sent as SentRow>::Row>();
                }
                rows.push((<$read>::READ, names));
            )*
        };
    }
    every_read! { listed }
    for (read, names) in rows {
        let (columns, has_pattern) = columns(read.sent());
        assert!(!names.is_empty() && !columns.is_empty(), "{}", read.source.name);
        let missing: Vec<_> = names.into_iter().filter(|name| !columns.contains(*name)).collect();
        assert!(missing.is_empty() || has_pattern, "{} never answers with {missing:?}", read.source.name);
    }
    for Example { saved, rows, .. } in examples() {
        let (columns, has_pattern) = columns(saved.read.sent());
        for row in rows {
            let names: BTreeSet<_> = row.as_object().unwrap().keys().cloned().collect();
            let same = if has_pattern { names.is_superset(&columns) } else { names == columns };
            assert!(same, "{} has another example: {names:?}, {columns:?}", saved.read.source.name);
        }
    }
}
