//! Compares an answer with its masked copy, field by field. What changes or goes is a planted value of a table or is on
//! the test's list. Everything else (names, numbers, times, typed codes, operator numbers, fixed sentences) has to
//! arrive as it was. A masked text may lose a value, but no name that the scan lists, and it may not gain a word.
//!
//! A path ends in `*` when it covers everything below it, and in `[]` when entries of a list may go. The entries that
//! stay are still compared.
use super::disclosure_probe::violation;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

type Reasons = &'static [(&'static str, &'static str)];

/// The paths where a copy may differ, each with its reason.
pub struct Differences {
    /// Parts that the copy leaves out.
    pub withheld: Reasons,
    /// Facts that only the copy states.
    pub added: Reasons,
    /// Fields whose text holds a private value.
    pub masked: Reasons,
    /// Texts that may hide a value, but not everything they say.
    pub sentences: Reasons,
    /// Arguments of a finding's sentences that hold a private value.
    pub arguments: Reasons,
}

/// Compares answers, and remembers which listed paths a difference needed.
pub struct Comparison {
    listed: &'static Differences,
    /// The names that the scan lists: its database, schemas, tables, columns and indexes.
    names: BTreeSet<String>,
    found: Vec<String>,
    needed: BTreeSet<&'static str>,
}

/// Whether `shared` says what `original` says, with something hidden inside. A text that is hidden whole doesn't.
fn hides_a_part(original: &Value, shared: &Value) -> bool {
    let (Some(original), Some(shared)) = (original.as_str(), shared.as_str()) else { return false };
    // A value that says its type goes with the type.
    let original = original.replace("TIMESTAMP'", "'");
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
    // A hidden ID has a label such as `[partition]#1`, so that the rows that share the ID can still be matched.
    let label = shared.starts_with('[') && shared.contains("]#");
    let mut said = words(if label { "" } else { &shared }).peekable();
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
    pub fn new(listed: &'static Differences) -> Self {
        Self { listed, names: BTreeSet::new(), found: Vec::new(), needed: BTreeSet::new() }
    }

    /// What differs between an answer and its copy without being planted or listed. `report` has the scan that lists the
    /// names.
    pub fn differences(&mut self, report: &Value, original: &Value, shared: &Value) -> Vec<String> {
        self.names = listed_names(report);
        self.compare("", original, shared);
        std::mem::take(&mut self.found)
    }

    /// Listed paths that no difference needed, so the lists only hold what sharing really hides.
    pub fn unused(&self) -> Vec<&'static str> {
        let Differences { sentences, arguments, .. } = self.listed;
        let texts = sentences.iter().chain(*arguments).map(|(name, _)| *name);
        self.listed().chain(texts).filter(|path| !self.needed.contains(path)).collect()
    }

    fn listed(&self) -> impl Iterator<Item = &'static str> + use<> {
        let Differences { withheld, added, masked, .. } = self.listed;
        withheld.iter().chain(*added).chain(*masked).map(|(path, _)| *path)
    }

    fn entry(&self, path: &str) -> Option<&'static str> {
        self.listed().find(|listed| covers(listed, path))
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
        let mut listed = self.listed.arguments.iter().map(|(name, _)| *name);
        listed.find(|listed| *listed == argument && sentence.contains(".facts.messages."))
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
                if self.listed.masked.iter().any(|(listed, _)| covers(listed, path)) {
                    self.compare_words(path, original, shared);
                }
            }
            _ => match self.listed.sentences.iter().find(|(listed, _)| covers(listed, path)) {
                Some((listed, _)) if hides_a_part(original, shared) => {
                    self.needed.insert(listed);
                    self.compare_words(path, original, shared);
                }
                _ => self.found.push(format!("{path}: {original} became {shared}")),
            },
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
