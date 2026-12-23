//! Compares a report with its shared copy, field by field. What changes or goes is a planted private value or is on a
//! list below. Everything else (numbers, times, typed codes, operator numbers, declared source names, fixed sentences)
//! has to arrive as it was.
//!
//! A path ends in `*` when it covers everything below it, and in `[]` when entries of a list may go. The entries that
//! stay are still compared.
use super::disclosure_probe::violation;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Parts a shared report leaves out, each with its reason.
const WITHHELD: &[(&str, &str)] = &[
    ("sections[]", "native detail sections have no masked form"),
    ("snapshot.settings[]", "a setting can hold a path, a host or an account, so only known ones are shared"),
    ("snapshot.server.missing[].fix*", "a fix can name accounts and hosts"),
    ("snapshot.workload.source_label*", "the label can quote the name of a log file"),
    ("snapshot.workload.queries[].plan.raw", "the engine's own plan document"),
    ("snapshot.workload.queries[].plan.view*", "the reader derives it again from the shared plan"),
    ("snapshot.workload.queries[].plan.insights*", "the reader derives it again from the shared plan"),
];

/// Fields whose text holds a private value.
const MASKED: &[(&str, &str)] = &[
    ("findings[].id", "a finding's ID can end in any name"),
    ("refinement[].finding", "a finding's ID"),
    ("refinement[].outcome.by[]", "a finding's ID"),
    ("refinement[].outcome.into", "a finding's ID"),
    ("summary.index_notes[].finding", "a finding's ID"),
    ("findings[].fix.sql.parts[]*", "a fix can name the database"),
    ("snapshot.server.version", "a build string can name its packager, so only the numbers are shared"),
    ("snapshot.workload.counter_set.members.*", "a node's identity"),
    ("snapshot.observations[].body.data.fact.data.events[].node", "a node's identity"),
    ("snapshot.observations[].body.data.fact.data.nodes[].node", "a node's identity"),
    ("snapshot.observations[].body.data.fact.data.nodes[]", "a node's identity"),
    ("snapshot.observations[].body.data.fact.data.period.nodes[]", "a node's identity"),
    ("snapshot.observations[].body.data.fact.data.observation.node", "a node's identity"),
    ("snapshot.observations[].body.data.fact.data.observation.database", "the database"),
    ("snapshot.observations[].body.data.fact.data.observation.tables[]", "tables qualified by their database"),
    (
        "snapshot.observations[].body.data.fact.data.observation.query_id",
        "one run, which a server log ties to its login",
    ),
    ("snapshot.observations[].body.data.fact.data.observation.initial_query_id", "one run, as above"),
    ("snapshot.observations[].body.data.fact.data.observation.flush_query_id", "one run, as above"),
    ("snapshot.observations[].body.data.fact.data.observation.partition_id", "made from the partition's values"),
    ("snapshot.workload.queries[].text", "SQL with literals"),
    ("snapshot.workload.queries[].parameters", "parameter values"),
    ("snapshot.workload.queries[].plan.statement", "SQL with literals"),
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
    "snapshot.columns[].schema",
    "snapshot.foreign_keys[].schema",
    "snapshot.foreign_keys[].ref_schema",
    "snapshot.indexes[].definition",
    "snapshot.indexes[].schema",
    "snapshot.tables[].schema",
    "snapshot.workload.queries[].plan.root.names.relation.schema",
    "snapshot.workload.queries[].plan.root.object",
    // This claim needs the table's whole name.
    "snapshot.workload.queries[].plan.root.facts.automatic_index.on_catalog_table",
    "findings[].facts.catalog_refs[].schema",
    "findings[].facts.table",
    "findings[].subject.name",
    "summary.foreign_key_indexes[].schema",
    "summary.index_notes[].schema",
    "summary.index_usage[].schema",
    "summary.table_ddls[].schema",
    "summary.table_ddls[].items[].sql*",
];

/// Arguments of a finding's sentences that hold a private value.
const PRIVATE_ARGUMENTS: &[(&str, &str)] = &[
    ("expression", "a condition of the plan, which can hold a literal"),
    ("predicate", "a condition of the plan, which can hold a literal"),
    ("node", "a node's identity"),
    ("request", "one run, which a server log ties to its login"),
    ("database", "the database"),
];

/// Arguments that name an object, which begins with the name of its database on some engines.
const OBJECT_ARGUMENTS: &[&str] = &["object", "table"];

/// Fixed sentences that a shared report hides because the saved scan holds only their text. A scan taken now holds the
/// recipe beside it, and then they stay.
const HIDDEN_WITHOUT_A_RECIPE: &[&str] = &[
    "assessments[].reason",
    "snapshot.notes[].collector",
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

/// Compares reports, and remembers which listed paths a difference needed.
#[derive(Default)]
pub struct Comparison {
    database_names: &'static [&'static str],
    found: Vec<String>,
    needed: BTreeSet<&'static str>,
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

fn planted(value: &Value) -> bool {
    violation(&value.to_string()).is_some()
}

fn below(path: &str, name: &str) -> String {
    // A kept plan holds the same fields as a current one, and every operator the same as the first.
    match name {
        "captured_plan" => path.replace(".plan_history", ".plan"),
        "children" if path.ends_with(".root") => path.to_owned(),
        _ if path.is_empty() => name.to_owned(),
        _ => format!("{path}.{name}"),
    }
}

impl Comparison {
    /// What differs between a report and its shared copy without being planted or listed.
    pub fn differences(&mut self, original: &Value, shared: &Value) -> Vec<String> {
        let engine = original["snapshot"]["server"]["engine"].as_str().expect("the report's engine");
        self.database_names = if SCHEMA_IS_A_DATABASE.contains(&engine) { DATABASE_NAMES } else { &[] };
        self.compare("", original, shared);
        std::mem::take(&mut self.found)
    }

    /// Listed paths that no difference needed, so the lists only hold what sharing really hides.
    pub fn unused(&self) -> Vec<&'static str> {
        let arguments = PRIVATE_ARGUMENTS.iter().map(|(name, _)| *name).chain(OBJECT_ARGUMENTS.iter().copied());
        let all = Self::listed().chain(DATABASE_NAMES.iter().copied()).chain(arguments);
        all.filter(|path| !self.needed.contains(path)).collect()
    }

    fn listed() -> impl Iterator<Item = &'static str> {
        WITHHELD.iter().chain(MASKED).map(|(path, _)| *path).chain(HIDDEN_WITHOUT_A_RECIPE.iter().copied())
    }

    fn entry(&self, path: &str) -> Option<&'static str> {
        Self::listed().chain(self.database_names.iter().copied()).find(|listed| match listed.strip_suffix('*') {
            Some(prefix) => path.starts_with(prefix),
            None => path == *listed,
        })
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
        let objects = OBJECT_ARGUMENTS.iter().copied().filter(|_| !self.database_names.is_empty());
        let mut listed = PRIVATE_ARGUMENTS.iter().map(|(name, _)| *name).chain(objects);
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
            _ if planted(original) || self.allowed(path) => {}
            _ if path.strip_prefix("findings[].").is_some_and(|text| SENTENCES.contains(&text))
                && hides_a_part(original, shared) => {}
            _ => self.found.push(format!("{path}: {original} became {shared}")),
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
