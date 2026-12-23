//! Compares a report with its shared copy, field by field. What changes or goes is a planted value of a table or is on a
//! list below. Everything else (names, numbers, times, typed codes, operator numbers, fixed sentences) has to arrive as
//! it was. A masked text may lose a value, but no name that the scan lists, and it may not gain a word.
//!
//! A path ends in `*` when it covers everything below it, and in `[]` when entries of a list may go. The entries that
//! stay are still compared.
use super::disclosure_probe::violation;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Parts a shared report leaves out, each with its reason.
const WITHHELD: &[(&str, &str)] = &[
    ("evidence", "the raw scan that the report was made from"),
    ("sections[]", "native detail sections have no masked form"),
    ("sections[].rows[].metrics[].label", "the jobs section still has a copy of its own that cuts these words"),
    ("sections[].rows[].metrics[].text", "the jobs section still has a copy of its own that cuts these words"),
    ("snapshot.observations[].key", "an observation that doesn't confirm its key can hold any text there"),
    ("snapshot.observations[].identity*", "an observation that doesn't confirm its identity can hold any text there"),
    ("snapshot.server.missing[].fix*", "a fix can name accounts and hosts"),
    ("snapshot.workload.source_label*", "the label can quote the name of a log file"),
    ("snapshot.workload.queries[].plan.raw", "the engine's own plan document"),
    ("snapshot.workload.queries[].plan.view*", "the reader derives it again from the shared plan"),
    ("snapshot.workload.queries[].plan.insights*", "the reader derives it again from the shared plan"),
];

/// Facts that only the shared copy states.
const ADDED: &[(&str, &str)] =
    &[("snapshot.workload.queries[].plan.facts.statement_hints", "read from the statement before its text is masked")];

/// Fields whose text holds a private value.
const MASKED: &[(&str, &str)] = &[
    ("snapshot.server.version", "a build string can name its packager, so only the numbers are shared"),
    ("snapshot.observations[].body.data.fact.data.observation.partition_id", "made from the partition's values"),
    (
        "snapshot.observations[].body.data.fact.data.read.observations[].body.data.fact.data.filter.native_sha256",
        "a digest of SQL with literals, which a guess could confirm",
    ),
    ("snapshot.observations[].body.data.fact.data.read.origin.positions[].payload_sha256", "covers that digest"),
    ("snapshot.observations[].body.data.fact.data.read.origin.shared_copy", "says that such a digest is hidden"),
    // The next two name a table, and lose the server and the database in front of it.
    ("snapshot.notes[].table", "a name of four parts is masked like SQL"),
    ("snapshot.workload.queries[].object_name", "a name of four parts is masked like SQL"),
    ("snapshot.workload.queries[].text", "SQL with literals"),
    ("snapshot.workload.queries[].parameters", "parameter values"),
    ("snapshot.workload.queries[].plan.statement", "SQL with literals"),
    ("snapshot.workload.queries[].plans[].compiled", "parameter values"),
    ("findings[].metrics[].text", "an engine's error, which can quote a value"),
    ("findings[].facts.messages.metric_texts[].value", "an engine's error, which can quote a value"),
    ("snapshot.workload.queries[].plan.props.*", "expressions with literals and database names"),
    ("snapshot.workload.queries[].plan.facts.compiled_parameters", "parameter values"),
    ("snapshot.workload.queries[].plan.facts.conversions[].expression", "an expression with literals"),
    ("snapshot.workload.queries[].plan.root.predicate", "an expression with literals"),
    ("snapshot.workload.queries[].plan.root.seek_predicate", "an expression with literals"),
    ("snapshot.workload.queries[].plan.root.detail", "an expression with literals"),
    ("snapshot.workload.queries[].plan.root.props.*", "expressions with literals and database names"),
    ("snapshot.workload.queries[].plan.root.facts.conditions[]", "expressions with literals"),
];

/// The engines on which a table's schema is a database, and where that name is hidden.
const SCHEMA_IS_A_DATABASE: [&str; 3] = ["clickhouse", "mysql", "sqlite"];
const DATABASE_NAMES: &[&str] = &[
    "snapshot.indexes[].definition",
    "snapshot.workload.queries[].plan.root.names.relation.schema",
    "snapshot.workload.queries[].plan.root.object",
    // This claim needs the table's whole name.
    "snapshot.workload.queries[].plan.root.facts.automatic_index.on_catalog_table",
    "summary.table_ddls[].items[].sql*",
];

/// Arguments of a finding's sentences that hold a private value.
const PRIVATE_ARGUMENTS: &[(&str, &str)] = &[
    ("expression", "a condition of the plan, which can hold a literal"),
    ("predicate", "a condition of the plan, which can hold a literal"),
    ("error", "an engine's error, which can quote a value"),
];

/// Fixed sentences that a shared report hides because the saved scan holds only their text. A scan taken now holds the
/// recipe beside it, and then they stay.
const HIDDEN_WITHOUT_A_RECIPE: &[&str] = &[
    "assessments[].reason",
    "snapshot.notes[].message*",
    "snapshot.observations[].body.data.fact.data.nodes[].process_memory.name*",
    "snapshot.observations[].body.data.fact.data.notes[]*",
    "snapshot.observations[].body.data.fact.data.period.notes[]*",
    "snapshot.observations[].body.data.fact.data.period.source*",
    "snapshot.observations[].body.data.fact.data.source*",
    "snapshot.observations[].body.data.fact.data.visibility*",
    "snapshot.server.missing[].reason*",
    "snapshot.sources[].reason*",
    "snapshot.workload.queries[].plan_history.note*",
    "snapshot.workload.queries[].plan_history.source*",
];

/// What is still hidden although it's no customer data. Delete a line together with the rule that hides it.
const STILL_HIDDEN: &[&str] = &[
    "findings[].facts.messages.summary.messages[].arguments.parameters.value",
    // A fix fills in a replication slot, a session or a setting, and never a value of a table.
    "findings[].fix.sql.parts[].kind",
    "findings[].fix.sql.parts[].style",
    "findings[].fix.sql.parts[].value",
    "findings[].summary",
    "snapshot.deadlocks.deadlocks[].headline",
    "snapshot.deadlocks.deadlocks[].messages.headline*",
    "snapshot.deadlocks.deadlocks[].processes*",
    "snapshot.deadlocks.deadlocks[].resources*",
    "snapshot.deadlocks.note",
    "snapshot.deadlocks.source",
    "snapshot.pressure.signals[].healthy*",
    "snapshot.workload.queries[].waits[].wait_type",
];

/// Masked texts that still lose a name of the scan, by engine. Delete a line together with the rule that hides the name.
const STILL_LOSES_A_NAME: &[(&str, &str)] = &[
    // The name of the database, in front of a table.
    ("clickhouse", "snapshot.workload.queries[].text"),
    ("mssql", "snapshot.workload.queries[].text"),
    ("mssql", "snapshot.workload.queries[].plan.statement"),
    ("mssql", "snapshot.workload.queries[].plan.facts.conversions[].expression"),
    ("mssql", "snapshot.workload.queries[].plan.props.*"),
    ("mssql", "snapshot.workload.queries[].plan.root.predicate"),
    ("mssql", "snapshot.workload.queries[].plan.root.seek_predicate"),
    ("mysql", "snapshot.workload.queries[].plan.root.predicate"),
    ("mysql", "snapshot.workload.queries[].plan.root.props.*"),
    ("mysql", "snapshot.workload.queries[].plan.root.seek_predicate"),
    // Every name in double quotes, which SQLite reads as text when no column has that name.
    ("sqlite", "snapshot.workload.queries[].text"),
    ("sqlite", "snapshot.workload.queries[].plan.statement"),
];

/// Compares reports, and remembers which listed paths a difference needed.
#[derive(Default)]
pub struct Comparison {
    database_names: &'static [&'static str],
    engine: String,
    /// The names that the scan lists: its database, schemas, tables, columns and indexes.
    names: BTreeSet<String>,
    found: Vec<String>,
    needed: BTreeSet<&'static str>,
    lost_a_name: BTreeSet<(&'static str, &'static str)>,
}

/// The texts of a finding. Each has a recipe under `facts.messages`, where its arguments are compared one by one.
const SENTENCES: &[&str] = &["title", "summary", "fix.summary", "fix.cost", "verify[]", "caveats[]", "impact.label"];

/// Whether `shared` says what `original` says, with something hidden inside. A text that is hidden whole doesn't.
fn hides_a_part(original: &Value, shared: &Value) -> bool {
    let (Some(original), Some(shared)) = (original.as_str(), shared.as_str()) else { return false };
    let shared = shared.replace(culprit_model::REDACTED_PLACEHOLDER, "…");
    let mut parts = shared.split('…');
    let (first, last) = (parts.next().unwrap_or_default(), parts.next_back().unwrap_or_default());
    let Some(mut rest) = original.strip_prefix(first).and_then(|rest| rest.strip_suffix(last)) else { return false };
    let in_order = parts.all(|part| rest.split_once(part).map(|(_, after)| rest = after).is_some());
    in_order && shared.trim() != "…"
}

fn covers(listed: &str, path: &str) -> bool {
    listed.strip_suffix('*').map_or(path == listed, |prefix| path.starts_with(prefix))
}

/// Each run of words that `original` has and `shared` lacks, or nothing when `shared` has a word of its own.
fn missing_words<'a>(original: &'a str, shared: &str) -> Option<Vec<Vec<&'a str>>> {
    fn words(text: &str) -> impl Iterator<Item = &str> {
        text.split(|letter: char| !letter.is_alphanumeric() && letter != '_').filter(|word| !word.is_empty())
    }
    let shared = shared.replace(culprit_model::REDACTED_PLACEHOLDER, "");
    // A hidden ID is a token, so that the rows that share the ID can still be matched.
    let mut said = words(if shared.starts_with("redacted-") { "" } else { &shared }).peekable();
    let mut missing = vec![Vec::new()];
    for word in words(original) {
        if said.next_if_eq(&word).is_some() {
            missing.push(Vec::new());
        } else {
            missing.last_mut().expect("a run").push(word);
        }
    }
    said.next().is_none().then_some(missing)
}

fn listed_names(report: &Value) -> BTreeSet<String> {
    let snapshot = &report["snapshot"];
    let fields = [("tables", "schema"), ("tables", "name"), ("columns", "name"), ("indexes", "name")];
    let rows = fields.into_iter().flat_map(|(list, field)| {
        snapshot[list].as_array().into_iter().flatten().filter_map(move |row| row[field].as_str())
    });
    rows.chain(snapshot["server"]["database"].as_str()).map(str::to_owned).collect()
}

fn planted(value: &Value) -> bool {
    violation(&value.to_string()).is_some()
}

fn below(path: &str, name: &str) -> String {
    // A kept plan holds the same fields as a current one, and every operator the same as the first.
    match name {
        "captured_plan" => path.replace(".plan_history", ".plan"),
        "children" if path.ends_with(".root") => path.to_owned(),
        _ if path.is_empty() => name.to_owned(),
        // The texts of a finding's metrics are kept by their position.
        _ if name.parse::<usize>().is_ok() => format!("{path}[]"),
        _ => format!("{path}.{name}"),
    }
}

impl Comparison {
    /// What differs between a report and its shared copy without being planted or listed.
    pub fn differences(&mut self, original: &Value, shared: &Value) -> Vec<String> {
        let engine = original["snapshot"]["server"]["engine"].as_str().expect("the report's engine");
        self.database_names = if SCHEMA_IS_A_DATABASE.contains(&engine) { DATABASE_NAMES } else { &[] };
        self.engine = engine.to_owned();
        self.names = listed_names(original);
        self.compare("", original, shared);
        std::mem::take(&mut self.found)
    }

    /// Listed paths that no difference needed, so the lists only hold what sharing really hides.
    pub fn unused(&self) -> Vec<&'static str> {
        let arguments = PRIVATE_ARGUMENTS.iter().map(|(name, _)| *name);
        let all = Self::listed().chain(DATABASE_NAMES.iter().copied()).chain(arguments);
        let unused = all.filter(|path| !self.needed.contains(path));
        let shown = STILL_LOSES_A_NAME.iter().filter(|entry| !self.lost_a_name.contains(*entry)).map(|(_, path)| *path);
        unused.chain(shown).collect()
    }

    fn listed() -> impl Iterator<Item = &'static str> {
        let fixed = HIDDEN_WITHOUT_A_RECIPE.iter().chain(STILL_HIDDEN).copied();
        WITHHELD.iter().chain(ADDED).chain(MASKED).map(|(path, _)| *path).chain(fixed)
    }

    fn entry(&self, path: &str) -> Option<&'static str> {
        Self::listed().chain(self.database_names.iter().copied()).find(|listed| covers(listed, path))
    }

    /// Whether a difference at `path` is on a list.
    fn allowed(&mut self, path: &str) -> bool {
        let entry = self.entry(path).or_else(|| self.argument(path));
        self.needed.extend(entry);
        entry.is_some()
    }

    /// The listed argument of a finding's sentence that `path` leads to.
    fn argument(&self, path: &str) -> Option<&'static str> {
        let (sentence, argument) = path.rsplit_once(".arguments.")?;
        let argument = argument.strip_suffix(".value")?;
        let mut listed = PRIVATE_ARGUMENTS.iter().map(|(name, _)| *name);
        listed.find(|listed| *listed == argument && sentence.starts_with("findings[].facts.messages."))
    }

    fn compare(&mut self, path: &str, original: &Value, shared: &Value) {
        match (original, shared) {
            _ if original == shared => {}
            // A planted text is replaced together with its recipe.
            (Value::Object(text), _) if text.len() <= 2 && text.get("text").is_some_and(planted) => {}
            (Value::Object(original), Value::Object(shared)) => {
                for name in original.keys().chain(shared.keys().filter(|name| !original.contains_key(*name))) {
                    let field = |fields: &serde_json::Map<String, Value>| fields.get(name).cloned().unwrap_or_default();
                    self.compare(&below(path, name), &field(original), &field(shared));
                }
            }
            (Value::Array(original), Value::Array(shared)) => self.compare_lists(path, original, shared),
            // Hiding a fact is allowed on the lists. Stating a different one never is.
            (Value::Bool(_) | Value::Number(_), Value::Bool(_) | Value::Number(_)) => {
                self.found.push(format!("{path}: {original} became {shared}"));
            }
            _ if planted(original) => {}
            _ if self.allowed(path) => {
                if MASKED.iter().any(|(listed, _)| covers(listed, path)) {
                    self.compare_words(path, original, shared);
                }
            }
            _ if path.strip_prefix("findings[].").is_some_and(|text| SENTENCES.contains(&text))
                && hides_a_part(original, shared) =>
            {
                self.compare_words(path, original, shared);
            }
            _ => self.found.push(format!("{path}: {original} became {shared}")),
        }
    }

    /// What a text that may hide a value hides or says besides.
    fn compare_words(&mut self, path: &str, original: &Value, shared: &Value) {
        let (Some(original), Some(shared)) = (original.as_str(), shared.as_str()) else { return };
        let Some(missing) = missing_words(original, shared) else {
            self.found.push(format!("{path}: {original:?} became {shared:?}"));
            return;
        };
        let lost = missing.iter().find(|words| matches!(words[..], [word] if self.names.contains(word)));
        let Some(name) = lost.filter(|_| !self.database_names.contains(&path)) else { return };
        match STILL_LOSES_A_NAME.iter().find(|(engine, listed)| *engine == self.engine && covers(listed, path)) {
            Some(entry) => {
                self.lost_a_name.insert(*entry);
            }
            None => self.found.push(format!("{path}: {shared:?} hides the name {:?}", name[0])),
        }
    }

    fn compare_lists(&mut self, path: &str, original: &[Value], shared: &[Value]) {
        let path = if path.ends_with(".root") { path.to_owned() } else { format!("{path}[]") };
        let mut left = self.by_key(&path, shared);
        let mut renamed = Vec::new();
        for (key, entry) in self.by_key(&path, original) {
            match left.remove(&key) {
                Some(shared) => self.compare(&path, entry, shared),
                None if self.allowed(&path) => {}
                // Its name is a planted value too, so it arrives under another one.
                None if planted(entry) => renamed.push(entry),
                None => self.found.push(format!("{path} lost {}", key.0)),
            }
        }
        let mut left = left.into_iter();
        for entry in renamed {
            match left.next() {
                Some((_, shared)) => self.compare(&path, entry, shared),
                None => self.found.push(format!("{path} lost {entry}")),
            }
        }
        if self.entry(&path).is_none() {
            self.found.extend(left.map(|(key, _)| format!("{path} gained {}", key.0)));
        }
    }

    /// The entries of a list by the fields that name them. Entries that share those fields keep their order.
    fn by_key<'v>(&self, path: &str, entries: &'v [Value]) -> BTreeMap<(String, usize), &'v Value> {
        const NAMES: &str =
            "id check key source collector capability schema table name column index query_id rule header";
        let mut named = BTreeMap::new();
        for entry in entries {
            let names = NAMES.split(' ').filter(|name| self.entry(&below(path, name)).is_none());
            let key = names.filter_map(|name| entry.get(name)).map(Value::to_string).collect::<Vec<_>>().join(" ");
            let turn = (0..).find(|turn| !named.contains_key(&(key.clone(), *turn))).expect("a free turn");
            named.insert((key, turn), entry);
        }
        named
    }
}
