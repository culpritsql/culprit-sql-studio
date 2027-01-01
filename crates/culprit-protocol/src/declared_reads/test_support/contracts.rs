//! What only the build knows that writes the contracts of the interface: which types a row is made of.
use super::super::{ReadRow, Texts};
use culprit_model::{AdviceSql, SuggestedSql, i18n::Message, plan::DefinitionPayload};
use std::{
    any::{TypeId, type_name},
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
use ts_rs::{Config, TS, TypeVisitor};

/// Exports the rows of a table with the types that they are made of. `dev/generated_bindings.py` reads their names from the
/// file that this leaves, so they stand in no list there.
pub struct Export<'a> {
    config: &'a Config,
    /// The package whose types these are. The others have their own writers.
    owner: &'static str,
    files: BTreeSet<String>,
}

impl TypeVisitor for Export<'_> {
    fn visit<T: TS + 'static + ?Sized>(&mut self) {
        let is_own = type_name::<T>().strip_prefix(self.owner).is_some_and(|rest| rest.starts_with("::"));
        let Some(file) = T::output_path().filter(|_| is_own) else { return };
        if self.files.insert(file.to_str().unwrap().to_owned()) {
            T::export(self.config).unwrap();
            T::visit_dependencies(self);
        }
    }
}

impl<'a> Export<'a> {
    pub fn of(owner: &'static str, config: &'a Config) -> Self {
        Self { config, owner, files: BTreeSet::new() }
    }

    pub fn finish(self, directory: &Path) {
        std::fs::write(directory.join("rows-of-reads.json"), serde_json::to_vec(&self.files).unwrap()).unwrap();
    }
}

/// What the types of a row look like once they are saved, by their names.
struct Saved<'a> {
    config: &'a Config,
    types: BTreeMap<String, String>,
    /// The types that hold a text of a query or of a table's data.
    texts: BTreeSet<String>,
}

impl TypeVisitor for Saved<'_> {
    fn visit<T: TS + 'static + ?Sized>(&mut self) {
        let name = T::name(self.config);
        let holders = [
            TypeId::of::<DefinitionPayload>(),
            TypeId::of::<AdviceSql>(),
            TypeId::of::<SuggestedSql>(),
            TypeId::of::<Message>(),
            TypeId::of::<culprit_model::plan::deadlock::Deadlock>(),
        ];
        if holders.contains(&TypeId::of::<T>()) {
            self.texts.insert(name);
        } else if !name.starts_with('[') && !self.types.contains_key(&name) {
            // A tuple has only its parts, and they are visited by themselves.
            let inline = T::inline(self.config);
            // A string or a number is only its name.
            if inline != name {
                self.types.insert(name, inline);
                T::visit_dependencies(self);
            }
        }
    }
}

impl Saved<'_> {
    /// Follows the fields of a type down to the texts. An entry of a list or a map is `*`.
    fn places(&self, name: &str, at: &[String], found: &mut BTreeSet<String>) {
        if self.texts.contains(name) {
            found.insert(at.join("/"));
            return;
        }
        assert!(at.len() < 16, "{name} holds itself at {at:?}");
        let mut rest = self.types[name].as_str();
        // One entry for each open bracket: the field that comes after it, or the entry of a list.
        let mut fields: Vec<Option<String>> = Vec::new();
        while let Some(next) = rest.chars().next() {
            if rest.starts_with("/*") {
                rest = &rest[rest.find("*/").unwrap() + 2..];
                continue;
            }
            let quoted = next == '"';
            let word = if quoted {
                &rest[1..1 + rest[1..].find('"').unwrap()]
            } else {
                &rest[..rest.find(|c: char| !c.is_alphanumeric() && c != '_').unwrap_or(rest.len())]
            };
            if word.is_empty() && !quoted {
                match next {
                    '{' => fields.push(None),
                    '<' | '[' => fields.push(Some("*".into())),
                    '}' | '>' | ']' => drop(fields.pop()),
                    // Only a map has a key in brackets.
                    ':' => *fields.last_mut().unwrap() = Some("*".into()),
                    _ => {}
                }
                rest = &rest[next.len_utf8()..];
                continue;
            }
            rest = &rest[word.len() + 2 * usize::from(quoted)..];
            if let Some(after) = rest.trim_start_matches('?').strip_prefix(':') {
                rest = after;
                *fields.last_mut().unwrap() = Some(word.into());
            } else if !quoted {
                let whole = |name: &&String| {
                    name.strip_prefix(word)
                        .is_some_and(|tail| tail.is_empty() || tail.starts_with('<') && rest.starts_with(tail))
                };
                if let Some(name) = self.types.keys().chain(&self.texts).filter(whole).max_by_key(|name| name.len()) {
                    rest = &rest[name.len() - word.len()..];
                    let at: Vec<String> = at.iter().cloned().chain(fields.iter().flatten().cloned()).collect();
                    self.places(name, &at, found);
                }
            }
        }
    }
}

/// Every place in the saved row that can hold a text of the customer. The type decides, not what a recording has there, so a
/// place that is mostly empty counts too.
fn can_hold<Row: TS + 'static>() -> BTreeSet<String> {
    let config = Config::default();
    let mut saved = Saved { config: &config, types: BTreeMap::new(), texts: BTreeSet::new() };
    saved.visit::<Row>();
    let (name, mut found) = (Row::name(&config), BTreeSet::new());
    // A number or a string holds nothing else.
    if saved.types.contains_key(&name) || saved.texts.contains(&name) {
        saved.places(&name, &[], &mut found);
    }
    found
}

/// Nothing masks a text in such a type, so it may have none.
pub fn holds_no_text<T: TS + 'static>() {
    assert_eq!(can_hold::<T>(), BTreeSet::new(), "{}", type_name::<T>());
}

/// The row names each place where it can have a text of the customer. `Request` is the request of a host, whose texts are in
/// the same places in every host.
pub fn says_what_it_masks<Row: ReadRow + TS, Request: TS + 'static>() {
    says_what_it_masks_in::<Row, Request>("");
}

/// The same for an engine whose saved fact has the row in a field of its own, such as `row/`. Each place begins with it.
pub fn says_what_it_masks_in<Row: ReadRow + TS, Request: TS + 'static>(field: &str) {
    let any_entry = |part: &str| if part.parse::<usize>().is_ok() { "*".into() } else { part.to_owned() };
    let place = |at: &str| at.split('/').map(any_entry).collect::<Vec<_>>().join("/");
    let places = |at: &'static str| match at.strip_suffix("**") {
        Some(request) => can_hold::<Request>().iter().map(|text| format!("{}{text}", place(request))).collect(),
        None => vec![place(at)],
    };
    let texts: &Texts<Row> = &Row::TEXTS;
    let declared: BTreeSet<String> = texts.places().into_iter().flat_map(places).collect();
    let can_hold: BTreeSet<String> = can_hold::<Row>().iter().map(|at| format!("{field}{at}")).collect();
    assert_eq!(declared, can_hold, "{}: TEXTS has to name each place", type_name::<Row>());
}

/// The walk finds a text wherever a row can have one.
#[cfg(test)]
#[test]
fn a_text_is_found_in_a_list_a_map_a_variant_and_a_type_of_its_own() {
    #[derive(serde::Serialize, TS)]
    #[allow(dead_code)]
    struct Inner<Text> {
        text: Text,
    }
    #[derive(serde::Serialize, TS)]
    #[serde(tag = "kind", content = "data")]
    #[allow(dead_code)]
    enum Either {
        Name(String),
        Text(DefinitionPayload),
        Both { sql: DefinitionPayload, name: String },
    }
    #[derive(serde::Serialize, TS)]
    #[allow(dead_code)]
    struct Row {
        name: String,
        optional: Option<DefinitionPayload>,
        list: Vec<Inner<DefinitionPayload>>,
        map: BTreeMap<String, DefinitionPayload>,
        names: Vec<Inner<String>>,
        pair: Option<(String, DefinitionPayload)>,
        either: Either,
        #[serde(flatten)]
        beside: Inner<Option<DefinitionPayload>>,
        #[serde(rename = "said")]
        message: Box<Message>,
    }
    let found = can_hold::<Row>();
    let expected = ["either/data", "either/data/sql", "list/*/text", "map/*", "optional", "pair/*", "said", "text"];
    assert_eq!(found.iter().map(String::as_str).collect::<Vec<_>>(), expected);
}
