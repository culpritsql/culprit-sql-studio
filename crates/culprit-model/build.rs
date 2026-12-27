//! Compiles English and, with the default `locales` feature, every translation catalog into the library.
//! Central metadata selects the languages; the generated input index selects the owner fragments.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

#[path = "src/i18n/language_code.rs"]
mod language_code;

/// No function asks for this message. If a browser module has it, something holds every message of the catalog.
const UNASKED: (&str, &str) = ("browser.unasked", "No function of the browser asks for this message.");

fn is_for_the_browser(translations: bool) -> bool {
    !translations
        && std::env::var_os("CARGO_FEATURE_BROWSER_CATALOG").is_some()
        && std::env::var_os("CARGO_FEATURE_NATIVE_PROFILE").is_none()
        && std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("wasm32")
}

fn key_constant_name(key: &str) -> String {
    let mut name = String::from("KEY_");
    // Every separator escape starts with an underscore. Preserve case and
    // escape literal underscores too, so different keys cannot share a name.
    for character in key.chars() {
        match character {
            '.' => name.push_str("__"),
            '_' => name.push_str("_u"),
            '-' => name.push_str("_h"),
            character => name.push(character),
        }
    }
    name
}

fn browser_policy(messages: &Map<String, Value>) -> String {
    let mut policy = String::new();
    let mut matcher = String::from("#[doc(hidden)]\n#[macro_export]\nmacro_rules! __browser_catalog_key {\n");
    policy.push_str("#[allow(non_upper_case_globals)]\nimpl self::key::BrowserCatalogKey<'static> {\n");
    let messages = messages.iter().filter(|(key, _)| key.as_str() != "_meta");
    let messages = messages.map(|(key, text)| (key.as_str(), text.as_str().expect("catalog text")));
    for (key, text) in messages.chain([UNASKED]) {
        let name = key_constant_name(key);
        let message = format!("self::key::EnglishMessage {{ key: {key:?}, text: {text:?} }}");
        writeln!(policy, "    #[doc(hidden)]\n    pub const {name}: Self = Self(&{message});").unwrap();
        writeln!(matcher, "    ({key:?}) => {{ $crate::i18n::CatalogKey::{name} }};").unwrap();
    }
    matcher.push_str(
        r#"    ($($unmatched:tt)*) => {
        $crate::i18n::catalog_diagnostics::compile_error!($crate::i18n::catalog_diagnostics::concat!(
            "A browser catalog key must be an ordinary quoted string literal written at the call. ",
            "Wrapper macros must capture and forward the key as tokens (`tt`). ",
            "If the correctly spelled key is missing, no catalog fragment that the browser reads has its message. ",
            "Received: ",
            $crate::i18n::catalog_diagnostics::stringify!($($unmatched)*),
            "\nEdit the owner's English fragment and run python3 dev/catalog.py bundle --write to refresh the projection."
        ))
    };
}
"#,
    );
    policy.push_str("}\n");
    policy.push_str(&matcher);
    policy
}

fn read_object(path: &Path) -> Map<String, Value> {
    println!("cargo:rerun-if-changed={}", path.display());
    let bytes = std::fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    serde_json::from_slice(&bytes).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

struct CatalogInputs {
    metadata: PathBuf,
    fragments: Vec<(String, PathBuf)>,
}

impl CatalogInputs {
    fn read(manifest: &Path, browser: bool) -> Self {
        let root = manifest.parent().unwrap().parent().unwrap();
        let index = read_object(&manifest.join("locales/inputs.json"));
        let metadata = root.join(index["metadata"].as_str().expect("catalog metadata directory"));
        let browser_owners: BTreeSet<_> = index["browser_owners"]
            .as_array()
            .expect("catalog browser owners")
            .iter()
            .map(|value| value.as_str().expect("catalog owner name"))
            .collect();
        let fragments: Vec<_> = index["fragments"]
            .as_object()
            .expect("catalog fragment directories")
            .iter()
            .filter(|(owner, _)| !browser || browser_owners.contains(owner.as_str()))
            .map(|(owner, path)| (owner.clone(), root.join(path.as_str().expect("catalog fragment directory"))))
            .collect();
        assert!(!fragments.is_empty(), "expected catalog fragments");
        if browser {
            assert_eq!(fragments.len(), browser_owners.len(), "catalog input index names an unknown browser owner");
        }
        Self { metadata, fragments }
    }

    fn languages(&self, translations: bool) -> Vec<String> {
        if !translations {
            return vec!["en".into()];
        }
        println!("cargo:rerun-if-changed={}", self.metadata.display());
        let mut languages: Vec<_> = std::fs::read_dir(&self.metadata)
            .expect("read catalog metadata directory")
            .filter_map(|entry| {
                let name = entry.expect("catalog metadata entry").file_name();
                let code = name.to_str()?.strip_suffix(".json")?;
                language_code::is_language_code(code).then(|| code.to_owned())
            })
            .collect();
        languages.sort();
        assert!(languages.iter().any(|code| code == "en"), "expected English catalog metadata");
        languages
    }

    fn assemble(&self, code: &str) -> (Value, BTreeMap<String, &str>) {
        let file = format!("{code}.json");
        let mut metadata = read_object(&self.metadata.join(&file));
        metadata.remove("source_hashes");
        let mut catalog = BTreeMap::from([("_meta".to_owned(), Value::Object(metadata))]);
        let mut owners = BTreeMap::new();
        for (owner, directory) in &self.fragments {
            let path = directory.join(&file);
            let mut messages = read_object(&path);
            assert!(
                matches!(messages.remove("_meta"), Some(Value::Object(fields))
                    if fields.keys().all(|field| field == "source_hashes")),
                "{}: owner fragments may contain fingerprints only in _meta",
                path.display(),
            );
            for (key, value) in messages {
                assert!(value.is_string(), "{}: {key}: expected a string template", path.display());
                assert!(
                    catalog.insert(key.clone(), value).is_none(),
                    "{}: duplicate catalog key {key}",
                    path.display()
                );
                owners.insert(key, owner.as_str());
            }
        }
        (Value::Object(catalog.into_iter().collect()), owners)
    }
}

fn write_catalog(out: &mut String, code: &str, catalog: &Value) {
    let json = serde_json::to_string(catalog).expect("serialize catalog messages");
    writeln!(out, "    ({code:?}, {json:?}),").expect("write catalog payload");
}

/// The browser has one language, so it gets the rule of that language alone.
fn write_cardinals(manifest: &Path, target: &Path, only: Option<&str>) {
    let mut cardinals = read_object(&manifest.join("../../locales/.cldr/cardinals.json"));
    if let Some(language) = only {
        let rule = cardinals["languages"][language].as_u64().expect("a cardinal rule for the browser's language");
        let rule = cardinals["rules"][rule as usize].take();
        cardinals["languages"] = serde_json::json!({ language: 0 });
        cardinals["rules"] = serde_json::json!([rule]);
    }
    let text = serde_json::to_string(&cardinals).expect("serialize cardinal rules");
    std::fs::write(target.join("cardinals.json"), text).expect("write cardinals.json");
}

fn write_storage_wire(manifest: &Path, target: &Path) {
    let path = manifest.join("schema/storage-code.json");
    println!("cargo:rerun-if-changed={}", path.display());
    let text = std::fs::read_to_string(path).expect("read storage code schema");
    let mut schema: serde_json::Value = serde_json::from_str(&text).expect("parse storage code schema");
    let classes: Vec<(String, Vec<i32>)> =
        serde_json::from_value(schema["classes"].take()).expect("storage code classes and numbers");
    let namespace = schema["namespace"].as_str().expect("storage code namespace");
    let label = schema["label"].as_str().expect("storage code label");
    let diagnostic_key = schema["diagnostic_key"].as_str().expect("storage diagnostic key");
    assert!(!namespace.is_empty() && namespace != "os" && !label.is_empty(), "invalid native storage namespace");
    assert!(!classes.is_empty(), "missing native storage codes");

    let mut rust = format!(
        "const NATIVE_STORAGE: StorageWire = StorageWire {{\n    namespace: {namespace:?},\n    label: {label:?},\n    diagnostic_key: {diagnostic_key:?},\n    classes: &[\n"
    );
    let mut seen = BTreeSet::new();
    for (kind, codes) in classes {
        assert!(
            matches!(kind.as_str(), "NotFound" | "Permission" | "Full" | "Corrupt" | "Other"),
            "unknown storage failure kind: {kind}"
        );
        for &code in &codes {
            assert!(code > 0 && seen.insert(code), "invalid or duplicate storage code: {code}");
        }
        writeln!(rust, "        (IoFailure::{kind}, &{codes:?}),").unwrap();
    }
    rust.push_str("    ],\n};\n");
    std::fs::write(target.join("storage_wire.rs"), rust).expect("write storage_wire.rs");
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"));
    let translations = std::env::var_os("CARGO_FEATURE_LOCALES").is_some();
    let browser = is_for_the_browser(translations);
    let inputs = CatalogInputs::read(&manifest, browser);
    let (english, owners) = inputs.assemble("en");
    println!("cargo:rustc-check-cfg=cfg(culprit_browser_catalog)");

    let mut out = String::from("pub(crate) static CATALOGS: &[(&str, &str)] = &[\n");
    for code in inputs.languages(translations) {
        if code == "en" {
            // In the browser each key brings its message, and only the language's own facts are left for the table.
            let facts = browser.then(|| serde_json::json!({ "_meta": english["_meta"] }));
            write_catalog(&mut out, &code, facts.as_ref().unwrap_or(&english));
        } else {
            let (catalog, translated) = inputs.assemble(&code);
            for (key, owner) in translated {
                assert_eq!(
                    owners.get(&key).copied(),
                    Some(owner),
                    "{code}: {key} has no English message in the {owner} fragment"
                );
            }
            write_catalog(&mut out, &code, &catalog);
        }
    }
    out.push_str("];\npub(super) const CATALOG_KEY_OWNERS: &[(&str, &str)] = &[\n");
    for (key, owner) in owners {
        writeln!(out, "    ({key:?}, {owner:?}),").expect("write owner membership");
    }
    out.push_str("];\n");

    let target = PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets OUT_DIR"));
    std::fs::write(target.join("catalogs.rs"), out).expect("write catalogs.rs");
    write_storage_wire(&manifest, &target);
    let plural = english["_meta"]["plural"].as_str().expect("English plural rule");
    write_cardinals(&manifest, &target, browser.then_some(plural));
    if browser {
        println!("cargo:rustc-cfg=culprit_browser_catalog");
        std::fs::write(target.join("catalog_policy.rs"), browser_policy(english.as_object().expect("catalog object")))
            .expect("write catalog_policy.rs");
    }
}
