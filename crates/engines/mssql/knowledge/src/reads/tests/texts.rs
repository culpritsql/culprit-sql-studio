//! A row declares each place where its type can hold a customer's text. The type decides, not what a recording has there, so
//! a place that is mostly empty counts too. `dev/generated_bindings.py` runs this, because only there the types say what they
//! look like.
use super::*;
// The table names the request of a host like this. A host can have another one, but the texts are in the same places of each.
use crate::activity::MssqlActivityPoint as Request;
use culprit_model::{AdviceSql, SuggestedSql, i18n::Message, plan::DefinitionPayload};
use serde::Serialize;
use std::{
    any::TypeId,
    collections::{BTreeMap, BTreeSet},
};
use ts_rs::{Config, TS, TypeVisitor};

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
        } else if !self.types.contains_key(&name) {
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

/// Every place in the saved row that can hold a text of the customer.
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

fn declared<Row: ReadRow>() -> BTreeSet<String> {
    let any_entry = |part: &str| if part.parse::<usize>().is_ok() { "*".into() } else { part.to_owned() };
    let place = |at: &str| at.split('/').map(any_entry).collect::<Vec<_>>().join("/");
    let places = |at: &'static str| match at.strip_suffix("**") {
        Some(request) => can_hold::<Request>().iter().map(|text| format!("{}{text}", place(request))).collect(),
        None => vec![place(at)],
    };
    Row::TEXTS.places().into_iter().flat_map(places).collect()
}

fn says_what_it_masks<Row: ReadRow + TS>() {
    assert_eq!(declared::<Row>(), can_hold::<Row>(), "{}: TEXTS has to name each place", std::any::type_name::<Row>());
}

#[test]
fn a_row_declares_every_place_that_can_hold_a_text_of_the_customer() {
    macro_rules! rows {
        (
            forms { $($dataset:ident = $form:ident $read:ty => $fact:ident($row:ty);)* }
            every_engine { $($common:ident = $common_form:ident $common_read:ty => $common_fact:ident($common_row:ty);)* }
            selected { $($about:ident = $about_read:ty => $about_fact:ident($about_row:ty), $selection:ident($target:ty), $scope:ident { $seen:ident: $seen_ty:ty };)* }
            own { $($own:ident = $own_read:ty => $($own_fact:ident($own_row:ty)),*;)* }
            shared { $($shared_read:ty => $($shared_fact:ident($shared_row:ty)),*;)* }
        ) => {
            $(says_what_it_masks::<$row>();)*
            $(says_what_it_masks::<$common_row>();)*
            $(says_what_it_masks::<$about_row>();)*
            // Nothing masks a text there.
            $(assert_eq!(can_hold::<$target>(), BTreeSet::new());)*
            $(assert_eq!(can_hold::<$seen_ty>(), BTreeSet::new());)*
            $($(says_what_it_masks::<$own_row>();)*)*
            $($(says_what_it_masks::<$shared_row>();)*)*
        };
    }
    every_read! { rows }
    says_what_it_masks::<<super::trial::SecurityPredicates as DatasetRead>::Row>();
}

/// The walk finds a text wherever a row can have one.
#[test]
fn a_text_is_found_in_a_list_a_map_a_variant_and_a_type_of_its_own() {
    #[derive(Serialize, TS)]
    #[allow(dead_code)]
    struct Inner<Text> {
        text: Text,
    }
    #[derive(Serialize, TS)]
    #[serde(tag = "kind", content = "data")]
    #[allow(dead_code)]
    enum Either {
        Name(String),
        Text(DefinitionPayload),
        Both { sql: DefinitionPayload, name: String },
    }
    #[derive(Serialize, TS)]
    #[allow(dead_code)]
    struct Row {
        name: String,
        optional: Option<DefinitionPayload>,
        list: Vec<Inner<DefinitionPayload>>,
        map: BTreeMap<String, DefinitionPayload>,
        names: Vec<Inner<String>>,
        either: Either,
        #[serde(flatten)]
        beside: Inner<Option<DefinitionPayload>>,
        #[serde(rename = "said")]
        message: Box<Message>,
    }
    let found = can_hold::<Row>();
    let expected = ["either/data", "either/data/sql", "list/*/text", "map/*", "optional", "said", "text"];
    assert_eq!(found.iter().map(String::as_str).collect::<Vec<_>>(), expected);
}
