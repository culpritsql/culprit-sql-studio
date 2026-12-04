//! Compiles English and, with the default `locales` feature, every translation catalog into the library.
//! A language is one file, picked up by the next build; nothing is read from disk when Culprit runs.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

#[path = "src/i18n/language_code.rs"]
mod language_code;

const BROWSER_CATALOG_MARKER: &str = "\u{1e}culprit-browser-catalog.v2\0";

fn browser_keys(manifest: &Path, translations: bool) -> Option<BTreeSet<String>> {
    if translations
        || std::env::var_os("CARGO_FEATURE_BROWSER_CATALOG").is_none()
        || std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() != Ok("wasm32")
    {
        return None;
    }
    let path = manifest.join("browser-catalog.keys");
    println!("cargo:rerun-if-changed={}", path.display());
    let list = std::fs::read_to_string(path).expect("read browser catalog manifest");
    let mut keys = BTreeSet::new();
    for key in list.lines() {
        assert!(
            key.contains('.') && key.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
            "invalid browser catalog key: {key}"
        );
        assert!(
            keys.last().is_none_or(|last: &String| last.as_str() < key),
            "browser catalog keys must be sorted and unique: {key}"
        );
        keys.insert(key.to_owned());
    }
    assert!(!keys.is_empty(), "browser catalog manifest is empty");
    Some(keys)
}

fn select_messages(catalog: &mut serde_json::Value, keys: &BTreeSet<String>) {
    let messages = catalog.as_object_mut().expect("catalog object");
    for key in keys {
        assert!(
            messages.get(key).is_some_and(serde_json::Value::is_string),
            "browser catalog key is absent from English: {key}"
        );
    }
    messages.retain(|key, _| key == "_meta" || keys.contains(key));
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

fn browser_policy(keys: &BTreeSet<String>) -> String {
    let mut policy = format!("const BROWSER_CATALOG_MARKER: &str = {BROWSER_CATALOG_MARKER:?};\n");
    let mut matcher = String::from("#[doc(hidden)]\n#[macro_export]\nmacro_rules! __browser_catalog_key {\n");
    policy.push_str("#[allow(non_upper_case_globals)]\nimpl self::key::BrowserCatalogKey<'static> {\n");
    for key in keys {
        let name = key_constant_name(key);
        writeln!(policy, "    #[doc(hidden)]\n    pub const {name}: Self = Self({key:?});").unwrap();
        writeln!(matcher, "    ({key:?}) => {{ $crate::i18n::CatalogKey::{name} }};").unwrap();
    }
    matcher.push_str(
        r#"    ($($unmatched:tt)*) => {
        $crate::i18n::catalog_diagnostics::compile_error!($crate::i18n::catalog_diagnostics::concat!(
            "A browser catalog key must be an ordinary quoted string literal written at the call. ",
            "Wrapper macros must capture and forward the key as tokens (`tt`). ",
            "If the correctly spelled key is missing, add it to locales/en.json and ",
            "crates/culprit-model/browser-catalog.keys. Received: ",
            $crate::i18n::catalog_diagnostics::stringify!($($unmatched)*)
        ))
    };
}
"#,
    );
    policy.push_str("}\n");
    policy.push_str(&matcher);
    policy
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
    assert!(!namespace.is_empty() && namespace != "os" && !label.is_empty(), "invalid native storage namespace");
    assert!(!classes.is_empty(), "missing native storage codes");

    let mut rust = format!(
        "const NATIVE_STORAGE: StorageWire = StorageWire {{\n    namespace: {namespace:?},\n    label: {label:?},\n    classes: &[\n"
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
    let dir = manifest.join("../../locales").canonicalize().expect("the locales directory");
    let translations = std::env::var_os("CARGO_FEATURE_LOCALES").is_some();
    let browser_keys = browser_keys(&manifest, translations);
    println!("cargo:rustc-check-cfg=cfg(culprit_browser_catalog)");
    // A file added, removed or edited there rebuilds the catalogs.
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut catalogs: Vec<(String, PathBuf)> = std::fs::read_dir(&dir)
        .expect("read locales/")
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            let code = path.file_name()?.to_str()?.strip_suffix(".json")?.to_string();
            (language_code::is_language_code(&code) && (translations || code == "en")).then_some((code, path))
        })
        .collect();
    catalogs.sort();
    let mut out = String::from("/// Every `locales/<code>.json`, by language code, as the build found them.\n");
    out.push_str("pub(crate) static CATALOGS: &[(&str, &str)] = &[\n");
    for (code, path) in &catalogs {
        println!("cargo:rerun-if-changed={}", path.display());
        let text = std::fs::read_to_string(path).expect("read a language catalog");
        let mut catalog: serde_json::Value = serde_json::from_str(&text).expect("a JSON language catalog");
        catalog["_meta"].as_object_mut().expect("catalog metadata").remove("source_hashes");
        if let Some(keys) = &browser_keys {
            select_messages(&mut catalog, keys);
        }
        let mut runtime = serde_json::to_string(&catalog).expect("serialize catalog messages");
        if browser_keys.is_some() {
            runtime = format!("{BROWSER_CATALOG_MARKER}{}:{runtime}", runtime.len());
        }
        writeln!(out, "    ({code:?}, {runtime:?}),").expect("write to a String");
    }
    out.push_str("];\n");
    let target = PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets OUT_DIR"));
    std::fs::write(target.join("catalogs.rs"), out).expect("write catalogs.rs");
    write_storage_wire(&manifest, &target);
    if let Some(keys) = browser_keys {
        println!("cargo:rustc-cfg=culprit_browser_catalog");
        std::fs::write(target.join("catalog_policy.rs"), browser_policy(&keys)).expect("write catalog_policy.rs");
    }
}
