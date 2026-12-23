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
    ("snapshot.deadlocks.deadlocks[].resources[].id", "a lock's native ID can hold the key of a row"),
    ("snapshot.workload.queries[].plan.raw", "the engine's own plan document"),
    ("snapshot.workload.queries[].plan.view*", "the reader derives it again from the shared plan"),
    ("snapshot.workload.queries[].plan.insights*", "the reader derives it again from the shared plan"),
];

/// Facts that only the shared copy states.
const ADDED: &[(&str, &str)] = &[
    ("snapshot.workload.queries[].plan.facts.statement_hints", "read from the statement before its text is masked"),
    (
        "snapshot.observations[].body.data.fact.data.read.origin.positions[].payload_sha256",
        "covers the row of the copy",
    ),
    ("snapshot.observations[].body.data.fact.data.read.origin.shared_copy", "says that the copy hides a digest"),
];

/// Fields whose text holds a private value.
const MASKED: &[(&str, &str)] = &[
    ("snapshot.observations[].body.data.fact.data.observation.partition_id", "made from the partition's values"),
    (
        "snapshot.observations[].body.data.fact.data.read.observations[].body.data.fact.data.filter.native_sha256",
        "a digest of SQL with literals, which a guess could confirm",
    ),
    ("snapshot.workload.queries[].text", "SQL with literals"),
    ("snapshot.workload.queries[].plan.statement", "SQL with literals"),
    ("snapshot.workload.queries[].plans[].compiled", "parameter values"),
    ("findings[].metrics[].text", "an engine's error, which can quote a value"),
    ("findings[].facts.messages.metric_texts[].value", "an engine's error, which can quote a value"),
    ("snapshot.workload.queries[].plan.props.*", "expressions with literals"),
    ("snapshot.workload.queries[].plan.facts.compiled_parameters", "parameter values"),
    ("snapshot.workload.queries[].plan.facts.conversions[].expression", "an expression with literals"),
    ("snapshot.workload.queries[].plan.root.predicate", "an expression with literals"),
    ("snapshot.workload.queries[].plan.root.seek_predicate", "an expression with literals"),
    ("snapshot.workload.queries[].plan.root.detail", "an expression with literals"),
    ("snapshot.workload.queries[].plan.root.props.*", "expressions with literals"),
    ("snapshot.workload.queries[].plan.root.facts.conditions[]", "expressions with literals"),
];

/// Arguments of a finding's sentences that hold a private value.
const PRIVATE_ARGUMENTS: &[(&str, &str)] = &[
    ("expression", "a condition of the plan, which can hold a literal"),
    ("error", "an engine's error, which can quote a value"),
];

/// Compares reports, and remembers which listed paths a difference needed.
#[derive(Default)]
pub struct Comparison {
    /// The names that the scan lists: its database, schemas, tables, columns and indexes.
    names: BTreeSet<String>,
    found: Vec<String>,
    needed: BTreeSet<&'static str>,
}

/// The texts of a finding. Each has a recipe under `facts.messages`, where its arguments are compared one by one.
const SENTENCES: &[&str] = &["title", "summary", "fix.summary", "fix.cost", "verify[]", "caveats[]", "impact.label"];

/// Whether `shared` says what `original` says, with something hidden inside. A text that is hidden whole doesn't.
fn hides_a_part(original: &Value, shared: &Value) -> bool {
    let (Some(original), Some(shared)) = (original.as_str(), shared.as_str()) else { return false };
    let shared = shared.replace(culprit_model::REDACTED_PLACEHOLDER, "…");
    // A name or a message goes as `…`, and a value inside a condition or a statement as `?`.
    let mut parts = shared.split(['…', '?']);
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
        self.names = listed_names(original);
        self.compare("", original, shared);
        std::mem::take(&mut self.found)
    }

    /// Listed paths that no difference needed, so the lists only hold what sharing really hides.
    pub fn unused(&self) -> Vec<&'static str> {
        let arguments = PRIVATE_ARGUMENTS.iter().map(|(name, _)| *name);
        Self::listed().chain(arguments).filter(|path| !self.needed.contains(path)).collect()
    }

    fn listed() -> impl Iterator<Item = &'static str> {
        WITHHELD.iter().chain(ADDED).chain(MASKED).map(|(path, _)| *path)
    }

    fn entry(&self, path: &str) -> Option<&'static str> {
        Self::listed().find(|listed| covers(listed, path))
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
        if let Some(name) = missing.iter().find(|words| matches!(words[..], [word] if self.names.contains(word))) {
            self.found.push(format!("{path}: {shared:?} hides the name {:?}", name[0]));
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
