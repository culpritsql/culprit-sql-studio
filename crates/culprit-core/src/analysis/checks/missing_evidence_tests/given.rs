//! What the readers of an engine write into a scan, found in their source.
//!
//! A check can't report where nobody reads what it needs, and its own tests don't notice: they fill such a value by
//! hand. So this looks for the code that fills it: a literal of the struct with the field, something that is put into a
//! field of that name, or a shared function that does so and that the engine's code names, also through others. What only
//! hands on a field of the same name counts where somebody fills that one.
//!
//! It doesn't see whether that code runs, on which version of a server it does, or that two functions share a name. It
//! doesn't look into a struct whose name another one has, too. A signal counts as read where the engine names it, also
//! if only a live view does.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::OnceLock,
};

use proc_macro2::{Delimiter, Group, Ident, TokenStream, TokenTree};
use serde_json::Value;

mod tests;

/// The struct and the field that hold a value of a scan.
pub(super) type Place = (String, String);

/// Where engines find what they share.
const SHARED: [&str; 6] =
    ["culprit-model", "culprit-protocol", "culprit-read", "culprit-check-kit", "culprit-pgwire", "culprit-pgwire-host"];

/// What is added to a scan of any engine: what its cloud says, what earlier scans saw, how the recorded statements
/// rank, and what the analysis prepares.
const FOR_ALL: [&str; 6] = [
    "culprit-cloud",
    "culprit-checks/src/history",
    "culprit-checks/src/query_family/recorded.rs",
    "culprit-checks/src/query_ranking",
    "culprit-checks/src/query_ranking.rs",
    "culprit-core/src/analysis/pipeline.rs",
];

/// Where an engine that keeps no statements gets them: from the log of the application.
const QUERY_LOG: [&str; 2] = ["culprit-querylog", "culprit-workspace/src/query_log.rs"];

/// Folders and files that fill a scan only in a test, or cover what is there already.
const NO_READERS: [&str; 15] = [
    "tests",
    "tests.rs",
    "fixture",
    "fixture.rs",
    "fixtures",
    "fixtures.rs",
    "test_support",
    "native_tests",
    "native_tests.rs",
    "scripted",
    "scripted.rs",
    "examples",
    "target",
    "redact",
    "redact.rs",
];

fn crates() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn binding(engine: &str) -> PathBuf {
    crates().join("culprit-provider-roster/src/bindings").join(engine)
}

/// The engine, its declared family packages and the binding that projects its reads into a scan.
/// Include only this engine's binding so another engine cannot supply missing evidence.
fn packages(engine: &str) -> Vec<PathBuf> {
    let engines = crates().join("engines");
    let own = engines.join(engine);
    let manifests: String = ["portable", "knowledge", "provider", "host"]
        .iter()
        .filter_map(|package| std::fs::read_to_string(own.join(package).join("Cargo.toml")).ok())
        .collect();
    let named = |folder: &PathBuf| manifests.contains(&format!("/{}/", folder.file_name().unwrap().to_str().unwrap()));
    let others = std::fs::read_dir(&engines).unwrap().map(|entry| entry.unwrap().path()).filter(|path| *path != own);
    let mut packages: Vec<_> = others.filter(|path| path.is_dir() && named(path)).collect();
    let binding = binding(engine);
    // Other binding modules also build scans for integration tests.
    let projection = [binding.join("snapshot.rs"), binding.join("snapshot")];
    packages.extend(projection.into_iter().filter(|path| path.exists()));
    packages.push(own);
    packages
}

/// The source files of a package without its tests.
fn sources(folder: &Path, found: &mut Vec<String>) {
    files(folder, &|name| NO_READERS.contains(&name) || name.ends_with("_tests.rs"), found);
}

fn files(folder: &Path, is_left_out: &dyn Fn(&str) -> bool, found: &mut Vec<String>) {
    if folder.is_file() {
        found.push(std::fs::read_to_string(folder).unwrap());
        return;
    }
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        if is_left_out(name) {
            continue;
        }
        if path.is_dir() {
            files(&path, is_left_out, found);
        } else if name.ends_with(".rs") {
            found.push(std::fs::read_to_string(&path).unwrap());
        }
    }
}

type Tokens = [TokenTree];

fn is_word(token: Option<&TokenTree>, words: &[&str]) -> bool {
    matches!(token, Some(TokenTree::Ident(word)) if words.iter().any(|expected| word == expected))
}

fn is_sign(token: Option<&TokenTree>, sign: char) -> bool {
    matches!(token, Some(TokenTree::Punct(found)) if found.as_char() == sign)
}

fn text(tokens: &Tokens) -> String {
    tokens.iter().map(ToString::to_string).collect::<String>().replace(' ', "")
}

/// The parts of a list between its commas. A comma between angle brackets belongs to a type.
fn items(list: &Group) -> Vec<Vec<TokenTree>> {
    let (mut items, mut angles) = (vec![Vec::new()], 0_i32);
    for token in list.stream() {
        let item = items.last_mut().unwrap();
        let is_arrow = is_sign(item.last(), '-') || is_sign(item.last(), '=');
        match &token {
            TokenTree::Punct(sign) if sign.as_char() == '<' => angles += 1,
            TokenTree::Punct(sign) if sign.as_char() == '>' && !is_arrow => angles -= 1,
            TokenTree::Punct(sign) if sign.as_char() == ',' && angles <= 0 => {
                items.push(Vec::new());
                continue;
            }
            _ => {}
        }
        item.push(token);
    }
    items
}

/// The tokens without the items that only a test build has.
fn shipped(tokens: TokenStream) -> Vec<TokenTree> {
    let is_test = |attribute: &str| {
        attribute.starts_with("[cfg(") && attribute.contains("test") && !attribute.contains("not(test")
    };
    let mut kept: Vec<TokenTree> = Vec::new();
    let mut tokens = tokens.into_iter();
    while let Some(token) = tokens.next() {
        let TokenTree::Group(group) = &token else {
            kept.push(token);
            continue;
        };
        if !(is_sign(kept.last(), '#') && is_test(&group.to_string().replace(' ', ""))) {
            kept.push(token);
            continue;
        }
        kept.pop();
        // It ends with its body, or with a semicolon.
        let is_end = |token: &TokenTree| match token {
            TokenTree::Group(group) => group.delimiter() == Delimiter::Brace,
            token => is_sign(Some(token), ';'),
        };
        tokens.by_ref().find(is_end);
    }
    kept
}

/// Whether nothing is written here: the value is `None`, a default or an empty list.
fn is_empty(value: &Tokens) -> bool {
    matches!(text(value).as_str(), "None" | "Default::default()" | "Vec::new()" | "String::new()" | "vec![]")
}

/// `other.field`, also cloned: it hands on what somebody else read. The call of a method with that name doesn't.
fn is_copy(value: &Tokens, field: &str) -> bool {
    let of = match value {
        [of @ .., dot, TokenTree::Ident(copied), TokenTree::Group(_)]
            if is_sign(Some(dot), '.') && ["clone", "cloned", "take"].iter().any(|copies| copied == copies) =>
        {
            of
        }
        value => value,
    };
    matches!(of, [.., dot, TokenTree::Ident(last)] if is_sign(Some(dot), '.') && last == field)
}

/// The type of the `impl` whose body comes after these tokens.
fn implemented(before: &Tokens) -> Option<String> {
    let is_end = |token: &TokenTree| {
        is_sign(Some(token), ';') || matches!(token, TokenTree::Group(group) if group.delimiter() == Delimiter::Brace)
    };
    let start = before.iter().rposition(is_end).map_or(0, |end| end + 1);
    let head = &before[start..];
    let head = &head[head.iter().position(|token| is_word(Some(token), &["impl"]))? + 1..];
    let head = &head[..head.iter().position(|token| is_word(Some(token), &["where"])).unwrap_or(head.len())];
    let head = &head[head.iter().rposition(|token| is_word(Some(token), &["for"])).map_or(0, |at| at + 1)..];
    let (mut angles, mut name) = (0, None);
    for token in head {
        match token {
            token if is_sign(Some(token), '<') => angles += 1,
            token if is_sign(Some(token), '>') => angles -= 1,
            TokenTree::Ident(word) if angles == 0 => name = Some(word.to_string()),
            _ => {}
        }
    }
    name
}

/// What an engine keeps in a type of its own, and what it wrote in its own SQL. The arguments of a message have names of
/// their own.
fn is_of_one_engine(pointer: &str) -> bool {
    !pointer.contains("/arguments/")
        && (pointer.ends_with("/native")
            || pointer.ends_with("/advice_engine")
            || (pointer.contains("/fixes/") && pointer.ends_with("/sql")))
}

/// A plan without native facts has no place for them, not an empty one.
fn take_away(scan: &mut Value, pointer: &str) {
    let (owner, field) = pointer.rsplit_once('/').unwrap();
    // Without an owner it was in something that is already gone.
    let Some(Value::Object(owner)) = scan.pointer_mut(owner) else { return };
    if field == "native" {
        owner.remove(field);
    } else {
        owner.insert(field.to_owned(), Value::Null);
    }
}

/// The name of the function whose body comes after these tokens.
fn function(before: &Tokens) -> Option<String> {
    let is_end = |token: &TokenTree| {
        is_sign(Some(token), ';') || matches!(token, TokenTree::Group(group) if group.delimiter() == Delimiter::Brace)
    };
    let start = before.iter().rposition(is_end).map_or(0, |end| end + 1);
    let head = &before[start..];
    match head.get(head.iter().rposition(|token| is_word(Some(token), &["fn"]))? + 1) {
        Some(TokenTree::Ident(name)) => Some(name.to_string()),
        _ => None,
    }
}

/// What one part of the code writes.
#[derive(Default)]
struct Written {
    /// Built with a value, with the functions that do so.
    built: BTreeMap<Place, BTreeSet<String>>,
    /// Built with the value of another field of the same name.
    copied: BTreeSet<Place>,
    /// Set to something, with the functions that do so.
    set: BTreeMap<String, BTreeSet<String>>,
    /// Set to the value of another field of the same name.
    handed_on: BTreeSet<String>,
    /// The words of each function, among them the functions that it calls or passes on.
    words: BTreeMap<String, BTreeSet<String>>,
    /// All its texts and the names of its constants, among them those of signals.
    named: BTreeSet<String>,
    /// The type behind `Self`, while its `impl` is read.
    own_type: Option<String>,
    /// The function that is read.
    function: String,
}

impl Written {
    fn of(folders: &[PathBuf]) -> Self {
        let mut found = Vec::new();
        folders.iter().for_each(|folder| sources(folder, &mut found));
        let mut written = Self::default();
        for source in found {
            written.read(&shipped(source.parse().unwrap()));
        }
        written
    }

    fn read(&mut self, tokens: &Tokens) {
        for (at, token) in tokens.iter().enumerate() {
            let next = |after: usize| tokens.get(at + after);
            match token {
                TokenTree::Group(group) => {
                    match group.delimiter() {
                        Delimiter::Brace => self.literal(&tokens[..at], group),
                        Delimiter::Parenthesis if is_sign(next(1), '=') && !is_sign(next(2), '=') => {
                            items(group).iter().for_each(|item| self.set_last_of(item));
                        }
                        _ => {}
                    }
                    let outer = (self.own_type.clone(), self.function.clone());
                    if group.delimiter() == Delimiter::Brace {
                        match implemented(&tokens[..at]) {
                            Some(of) => self.own_type = Some(of),
                            None => self.function = function(&tokens[..at]).unwrap_or(outer.1.clone()),
                        }
                    }
                    self.read(&group.stream().into_iter().collect::<Vec<_>>());
                    (self.own_type, self.function) = outer;
                }
                TokenTree::Ident(word) if *word == "mut" && at > 0 && is_sign(tokens.get(at - 1), '&') => {
                    let is_path =
                        |token: &&TokenTree| is_sign(Some(token), '.') || matches!(token, TokenTree::Ident(_));
                    let path = tokens[at + 1..].iter().take_while(is_path).count();
                    if !matches!(next(1 + path), Some(TokenTree::Group(_))) {
                        self.set_last_of(&tokens[at + 1..=at + path]);
                    }
                }
                TokenTree::Ident(field) if at > 0 && is_sign(tokens.get(at - 1), '.') => {
                    let end =
                        tokens[at..].iter().position(|token| is_sign(Some(token), ';')).unwrap_or(tokens.len() - at);
                    let is_assigned = is_sign(next(1), '=') && !is_sign(next(2), '=');
                    let grows = ["push", "extend", "insert", "append", "replace", "get_or_insert"];
                    let is_filled = is_sign(next(1), '.')
                        && matches!(next(2), Some(TokenTree::Ident(called))
                            if grows.iter().any(|name| called.to_string().starts_with(name)));
                    if is_assigned {
                        self.set(field.to_string(), &tokens[at + 2..(at + end).max(at + 2)]);
                    } else if is_filled {
                        let added = match next(3) {
                            Some(TokenTree::Group(group)) => group.stream().into_iter().collect(),
                            _ => Vec::new(),
                        };
                        self.set(field.to_string(), &added);
                    }
                    self.mention(field);
                }
                TokenTree::Ident(word) => {
                    self.named.insert(word.to_string());
                    self.mention(word);
                }
                TokenTree::Literal(literal) => {
                    let text = literal.to_string();
                    // The server puts it together, and it arrives under the names in the statement.
                    if text.contains("build_object") {
                        for word in text.split('\'').skip(1).step_by(2) {
                            self.set.entry(word.to_owned()).or_default().insert(self.function.clone());
                        }
                    }
                    self.named.insert(text.trim_matches('"').to_owned());
                }
                TokenTree::Punct(_) => {}
            }
        }
    }

    /// Whether one of these functions puts something there.
    fn gives(&self, place: &Place, runs: impl Fn(&String) -> bool) -> bool {
        self.built.get(place).into_iter().chain(self.set.get(&place.1)).flatten().any(runs)
    }

    /// Whether one of these functions puts something into any field of this name.
    fn fills(&self, field: &str, runs: impl Fn(&String) -> bool) -> bool {
        let built = self.built.iter().filter(|((_, built), _)| built == field).map(|(_, functions)| functions);
        built.chain(self.set.get(field)).flatten().any(runs)
    }

    fn set(&mut self, field: String, value: &Tokens) {
        if is_copy(value, &field) {
            self.handed_on.insert(field);
        } else if !is_empty(value) {
            self.set.entry(field).or_default().insert(self.function.clone());
        }
    }

    fn set_last_of(&mut self, path: &Tokens) {
        if let [.., dot, TokenTree::Ident(field)] = path
            && is_sign(Some(dot), '.')
        {
            self.set.entry(field.to_string()).or_default().insert(self.function.clone());
        }
    }

    fn mention(&mut self, word: &Ident) {
        let word = match word.to_string().as_str() {
            "into" => "from".to_owned(),
            "try_into" => "try_from".to_owned(),
            word => word.to_owned(),
        };
        self.words.entry(self.function.clone()).or_default().insert(word);
    }

    /// The functions of `shared` code that this code runs, also through others of them. What stands in no function is
    /// always there.
    fn reaches(&self, shared: &Self) -> BTreeSet<String> {
        let mut next: Vec<_> = self.words.values().flatten().cloned().chain([String::new()]).collect();
        let mut reached = BTreeSet::new();
        while let Some(function) = next.pop() {
            if let Some(words) = shared.words.get(&function)
                && !reached.contains(&function)
            {
                next.extend(words.iter().cloned());
                reached.insert(function);
            }
        }
        reached
    }

    fn hands_on(&self, place: &Place) -> bool {
        self.copied.contains(place) || self.handed_on.contains(&place.1)
    }

    /// `path::Name { field: value, other }`, and not a pattern, a declaration or the body of a function.
    fn literal(&mut self, before: &Tokens, fields: &Group) {
        let Some(TokenTree::Ident(name)) = before.last() else { return };
        let mut start = before.len() - 1;
        while start >= 3 && is_sign(before.get(start - 1), ':') && is_sign(before.get(start - 2), ':') {
            start -= 3;
        }
        let leads = start.checked_sub(1).and_then(|at| before.get(at));
        let declares = ["struct", "enum", "impl", "for", "trait", "union", "mod", "let", "dyn"];
        let items = items(fields);
        let is_pattern = items.last().is_some_and(|last| text(last) == "..");
        if is_pattern || is_word(leads, &declares) || is_sign(leads, '>') {
            return;
        }
        let name = self.own_type.clone().filter(|_| *name == "Self").unwrap_or_else(|| name.to_string());
        for item in items {
            let attributes = item.iter().take_while(|token| !matches!(token, TokenTree::Ident(_))).count();
            let [TokenTree::Ident(field), value @ ..] = &item[attributes..] else { continue };
            let place = (name.clone(), field.to_string());
            match value {
                [colon, value @ ..] if is_sign(Some(colon), ':') && is_copy(value, &place.1) => {
                    self.copied.insert(place);
                }
                [colon, value @ ..] if !is_sign(Some(colon), ':') || is_empty(value) => {}
                _ => {
                    self.built.entry(place).or_default().insert(self.function.clone());
                }
            }
        }
    }
}

/// What a field of a struct holds.
struct Kind {
    /// Whether it can say that nobody read it.
    can_lack: bool,
    is_list: bool,
    /// The first of its types that is a struct of a scan, too.
    holds: Option<String>,
}

type Structs = BTreeMap<String, BTreeMap<String, Kind>>;

/// Every struct and enum in the shared code with the words of its fields, or of its variants. Where two have the same
/// name, nobody can tell whose fields a scan holds, so it has none.
fn declared(tokens: &Tokens, found: &mut BTreeMap<String, Vec<Vec<String>>>) {
    for (at, token) in tokens.iter().enumerate() {
        let TokenTree::Group(group) = token else { continue };
        declared(&group.stream().into_iter().collect::<Vec<_>>(), found);
        let starts = |token: &TokenTree| is_word(Some(token), &["struct", "enum"]);
        let Some(start) = tokens[..at].iter().rposition(starts) else { continue };
        let ends = |token: &TokenTree| matches!(token, TokenTree::Group(_)) || is_sign(Some(token), ';');
        let [TokenTree::Ident(name), rest @ ..] = &tokens[start + 1..at] else { continue };
        if rest.iter().any(ends) {
            continue;
        }
        let words = |item: Vec<TokenTree>| {
            let tokens = item.into_iter().flat_map(|token| match token {
                TokenTree::Group(group) if group.delimiter() == Delimiter::Parenthesis => {
                    group.stream().into_iter().collect()
                }
                token => vec![token],
            });
            let words = tokens.filter_map(|token| match token {
                TokenTree::Ident(word) => Some(word.to_string()),
                _ => None,
            });
            words.filter(|word| !matches!(word.as_str(), "pub" | "crate" | "super")).collect()
        };
        let named = Some(group).filter(|group| group.delimiter() == Delimiter::Brace);
        let fields = named.into_iter().flat_map(items).map(words).filter(|item: &Vec<_>| !item.is_empty()).collect();
        found.entry(name.to_string()).and_modify(Vec::clear).or_insert(fields);
    }
}

fn structs() -> (Structs, BTreeMap<String, String>) {
    let mut found = BTreeMap::new();
    let mut texts = Vec::new();
    for part in ["culprit-model", "culprit-protocol", "culprit-core/src/observation.rs"] {
        sources(&crates().join(part), &mut texts);
    }
    for text in texts {
        declared(&shipped(text.parse().unwrap()), &mut found);
    }
    let bodies = found["ObservationBody"].iter().filter_map(|variant| {
        let name = variant[0].char_indices().fold(String::new(), |mut name, (at, letter)| {
            if letter.is_uppercase() && at > 0 {
                name.push('-');
            }
            name.push(letter.to_ascii_lowercase());
            name
        });
        Some((name, variant.last().filter(|_| variant.len() > 1)?.clone()))
    });
    let bodies = bodies.collect();
    let names: BTreeSet<_> = found.keys().cloned().collect();
    let kind = |types: &[String]| Kind {
        can_lack: types.first().is_some_and(|name| name == "Option"),
        is_list: types.first().is_some_and(|name| name == "Vec"),
        holds: types.iter().find(|name| names.contains(*name)).cloned(),
    };
    let fields = |fields: Vec<Vec<String>>| fields.iter().map(|field| (field[0].clone(), kind(&field[1..]))).collect();
    (found.into_iter().map(|(name, items)| (name, fields(items))).collect(), bodies)
}

/// What the readers of each engine write.
pub(super) struct Given {
    structs: Structs,
    /// The struct behind each kind of observation.
    bodies: BTreeMap<String, String>,
    shared: Written,
    for_all: Written,
    engines: BTreeMap<String, Engine>,
}

struct Engine {
    own: Written,
    /// The shared functions that it runs.
    shared: BTreeSet<String>,
}

impl Given {
    pub(super) fn read() -> &'static Self {
        static GIVEN: OnceLock<Given> = OnceLock::new();
        GIVEN.get_or_init(|| {
            let engines: Vec<_> =
                culprit_portable_roster::builtin_roster().engines().map(|engine| engine.id().to_string()).collect();
            std::thread::scope(|scope| {
                let of = |packages: &[&str]| {
                    let folders: Vec<_> = packages.iter().map(|package| crates().join(package)).collect();
                    scope.spawn(move || Written::of(&folders))
                };
                let (shared, for_all) = (of(&SHARED), of(&FOR_ALL));
                let structs = scope.spawn(structs);
                let read = |engine: &String| {
                    scope.spawn({
                        let mut own = packages(engine);
                        move || {
                            let written = Written::of(&own);
                            if written.built.keys().any(|(holder, _)| holder == "Workload") {
                                return written;
                            }
                            own.extend(QUERY_LOG.map(|path| crates().join(path)));
                            Written::of(&own)
                        }
                    })
                };
                let written: Vec<_> = engines.iter().map(read).collect();
                let (structs, bodies) = structs.join().unwrap();
                let (shared, for_all) = (shared.join().unwrap(), for_all.join().unwrap());
                let always = for_all.reaches(&shared);
                let written = written.into_iter().map(|written| {
                    let own = written.join().unwrap();
                    Engine { shared: own.reaches(&shared).union(&always).cloned().collect(), own }
                });
                let engines = engines.iter().cloned().zip(written).collect();
                Self { structs, bodies, engines, shared, for_all }
            })
        })
    }

    /// The struct and the field behind a pointer into a scan (`/tables/0/storage/bloat_bytes`). `None` for what an
    /// engine keeps in a type of its own.
    pub(super) fn place(&self, scan: &Value, pointer: &str) -> Option<Place> {
        let mut parts = pointer.trim_start_matches('/').split('/').peekable();
        let mut holder = "SnapshotBaseFields".to_owned();
        if parts.next_if_eq(&"observations").is_some() {
            let kind = scan["observations"][parts.next()?.parse::<usize>().ok()?]["body"]["kind"].as_str()?;
            holder.clone_from(self.bodies.get(kind)?);
            parts.next_if_eq(&"body")?;
            parts.next_if_eq(&"data")?;
        }
        while let Some(field) = parts.next() {
            let kind = self.structs.get(&holder)?.get(field)?;
            while parts.next_if(|part| part.bytes().all(|byte| byte.is_ascii_digit())).is_some() {}
            if parts.peek().is_none() {
                return Some((holder, field.to_owned()));
            }
            holder.clone_from(kind.holds.as_ref()?);
        }
        None
    }

    /// Whether a scan can say that nobody read this. Any other value has to come with its struct.
    pub(super) fn can_be_missing(&self, place: &Place) -> bool {
        let kind = self.structs.get(&place.0).and_then(|fields| fields.get(&place.1));
        kind.is_some_and(|kind| kind.can_lack || kind.is_list)
    }

    pub(super) fn gives(&self, engine: &str, place: &Place) -> bool {
        let Engine { own, shared } = &self.engines[engine];
        let (always, runs) = (|_: &String| true, |function: &String| shared.contains(function));
        let all = [own, &self.for_all];
        let is_handed_on = all.iter().any(|written| written.hands_on(place)) || self.shared.hands_on(place);
        let is_filled = || all.iter().any(|all| all.fills(&place.1, always)) || self.shared.fills(&place.1, runs);
        all.iter().any(|written| written.gives(place, always))
            || self.shared.gives(place, runs)
            || (is_handed_on && is_filled())
    }

    /// The structs that a scan holds, each inside another one.
    fn of_a_scan(&self) -> BTreeSet<&String> {
        let mut next: Vec<_> = self.bodies.values().cloned().chain(["SnapshotBaseFields".to_owned()]).collect();
        let mut found = BTreeSet::new();
        while let Some(name) = next.pop() {
            if let Some((name, fields)) = self.structs.get_key_value(&name)
                && found.insert(name)
            {
                next.extend(fields.values().filter_map(|kind| kind.holds.clone()));
            }
        }
        found
    }

    /// What the tests in this engine's packages put into a scan although none of its readers does.
    pub(super) fn only_in_tests(&self, engine: &str) -> BTreeSet<String> {
        let (mut texts, mut written) = (Vec::new(), Written::default());
        let is_left_out = |name: &str| matches!(name, "target" | "redact" | "redact.rs");
        files(&crates().join("engines").join(engine), &is_left_out, &mut texts);
        // Binding tests also construct scans for engines with a live driver.
        let binding = binding(engine);
        if binding.is_dir() {
            files(&binding, &is_left_out, &mut texts);
        }
        for text in texts {
            written.read(&text.parse::<TokenStream>().unwrap().into_iter().collect::<Vec<_>>());
        }
        let scan = self.of_a_scan();
        let is_invented = |place: &Place| self.can_be_missing(place) && !self.gives(engine, place);
        let built = written.built.keys().filter(|place| scan.contains(&place.0) && is_invented(place));
        let built = built.map(|(holder, field)| format!("{holder}.{field}"));
        // An assignment doesn't say to which struct. It counts if each that has such a field stands in a scan without it.
        let set = written.set.keys().filter_map(|field| {
            let holders = self.structs.iter().filter(|(_, fields)| fields.contains_key(field));
            let places: Vec<_> = holders.map(|(holder, _)| (holder.clone(), field.clone())).collect();
            let only_there = places.iter().all(|place| scan.contains(&place.0) && is_invented(place));
            places.first().filter(|_| only_there).map(|(holder, field)| format!("{holder}.{field}"))
        });
        built.chain(set).collect()
    }

    /// Whether the engine's code names this signal, as text or by its constant.
    pub(super) fn names_signal(&self, engine: &str, key: &str) -> bool {
        let own = &self.engines[engine].own.named;
        own.contains(key) || own.contains(&key.replace('-', "_").to_uppercase())
    }

    /// `scan` with only what the readers of `engine` give. Another engine's scan loses what only that one keeps, too.
    pub(super) fn only_from(&self, engine: &str, scan: &Value, places: &super::Places) -> Value {
        let is_own = scan["server"]["engine"] == engine;
        let mut less = scan.clone();
        for pointer in places.values().flatten() {
            if is_of_one_engine(pointer) {
                if !is_own {
                    take_away(&mut less, pointer);
                }
                continue;
            }
            let Some(place) = self.place(scan, pointer).filter(|place| !self.gives(engine, place)) else { continue };
            let kind = &self.structs[&place.0][&place.1];
            // What lies inside something that was already taken away is gone with it.
            let Some(value) = less.pointer_mut(pointer) else { continue };
            if kind.can_lack {
                *value = Value::Null;
            } else if kind.is_list && value.is_array() {
                *value = Value::Array(Vec::new());
            }
        }
        if let Some(Value::Array(observations)) = less.get_mut("observations").filter(|_| !is_own) {
            observations.retain(|observation| observation["body"]["kind"] != "engine");
        }
        if let Some(Value::Array(signals)) = less.pointer_mut("/pressure/signals") {
            signals.retain(|signal| self.names_signal(engine, signal["key"].as_str().unwrap()));
        }
        less
    }
}
