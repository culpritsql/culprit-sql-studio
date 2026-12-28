use std::collections::BTreeSet;
#[cfg(not(culprit_browser_catalog))]
use std::path::{Path, PathBuf};

use super::*;

#[cfg(not(culprit_browser_catalog))]
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("../../../../locales/.tests/messages.json")).expect("messages.json")
}

fn test_lang(meta: &serde_json::Value) -> Lang {
    Lang {
        code: "test".into(),
        name: "test".into(),
        english_name: "test".into(),
        plural: PluralRule::for_locale(meta["plural"].as_str().unwrap()).expect("a CLDR rule set"),
        decimal: meta["decimal"].as_str().unwrap().into(),
        group: meta["group"].as_str().unwrap().into(),
        direction: meta["direction"].as_str().unwrap_or("ltr").into(),
        messages: Default::default(),
    }
}

// The same cases the app's implementation runs (app/src/lib/message-format.test.ts): both read messages alike.
#[test]
fn every_shared_case_formats_as_the_app_formats_it() {
    let v = vectors();
    for case in v["cases"].as_array().unwrap() {
        let lang = test_lang(&v["locales"][case["locale"].as_str().unwrap()]);
        let args: Vec<(String, Arg)> = case["args"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                (k.clone(), v.as_f64().map(Arg::Number).unwrap_or_else(|| Arg::Text(v.as_str().unwrap().into())))
            })
            .collect();
        let args: Vec<(&str, Arg)> = args.iter().map(|(k, a)| (k.as_str(), a.clone())).collect();
        let message = case["message"].as_str().unwrap();
        assert_eq!(format_message(message, &args, &lang), case["expected"].as_str().unwrap(), "{message}");
    }
    for malformed in v["malformed"].as_array().unwrap() {
        assert!(parse(malformed.as_str().unwrap()).is_err(), "{malformed}");
    }
}

#[test]
fn every_cldr_sample_selects_its_recorded_category() {
    let samples: Vec<(String, f64, String)> =
        serde_json::from_str(include_str!("../../../../locales/.tests/plurals.json")).unwrap();
    let data: serde_json::Value =
        serde_json::from_str(include_str!("../../../../locales/.cldr/cardinals.json")).unwrap();
    let expected: BTreeSet<&str> = data["languages"].as_object().unwrap().keys().map(String::as_str).collect();
    let covered: BTreeSet<&str> = samples.iter().map(|(language, _, _)| language.as_str()).collect();
    assert_eq!(covered, expected, "every CLDR language has independent samples");
    for (language, number, expected) in samples {
        let rule = PluralRule::for_locale(&language).unwrap();
        assert_eq!(rule.category(number), expected, "{language}: {number}");
    }
}

#[test]
fn catalog_tags_allow_scripts_regions_and_variants_with_canonical_spelling() {
    let cases: serde_json::Value =
        serde_json::from_str(include_str!("../../../../locales/.tests/language-tags.json")).unwrap();
    for (kind, valid) in [("valid", true), ("invalid", false)] {
        for code in cases[kind].as_array().unwrap() {
            let code = code.as_str().unwrap();
            assert_eq!(is_language_code(code), valid, "{code}");
        }
    }
}

#[cfg(not(culprit_browser_catalog))]
#[test]
fn english_fallback_keeps_its_reading_direction_inside_an_rtl_language() {
    let mut lang = test_lang(&serde_json::json!({ "plural": "ar", "decimal": ".", "group": ",", "direction": "rtl" }));
    lang.messages.insert("ui.common.copy".into(), "نسخ".into());
    scope("en", || {
        CURRENT.with(|current| *current.borrow_mut() = Some(Arc::new(lang)));
        assert_eq!(t("ui.common.copy", &[]), "نسخ");
        assert_eq!(t("ui.sidebar.language", &[]), "\u{2066}Language\u{2069}");
    });
}

// Every file in locales/ the build compiled in: each one reads, describes itself, and says what English says with the
// same arguments used the same way; none has a key English lacks.
#[cfg(not(culprit_browser_catalog))]
#[test]
fn every_catalog_is_compiled_in_and_agrees_with_english() {
    let on_disk: BTreeSet<String> = std::fs::read_dir(root().join("locales"))
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().to_str()?.strip_suffix(".json").map(str::to_string))
        .filter(|code| cfg!(feature = "locales") || code == "en")
        .collect();
    let compiled: BTreeSet<String> = CATALOGS.iter().map(|(code, _)| code.to_string()).collect();
    assert_eq!(compiled, on_disk, "the selected catalogs are compiled into the library");
    let english = english();
    for (code, text) in CATALOGS {
        let lang = Lang::parse(code, text).unwrap_or_else(|e| panic!("{e}"));
        assert!(!lang.name.is_empty() && !lang.english_name.is_empty(), "{code}.json describes itself");
        for key in lang.keys() {
            let message = lang.message(key).unwrap();
            let theirs = english.message(key).unwrap_or_else(|| panic!("{code}.json: {key} is not in en.json"));
            let ours = argument_kinds(message).unwrap_or_else(|e| panic!("{code}.json {key}: {e}"));
            assert_eq!(ours, argument_kinds(theirs).unwrap(), "{code}.json {key}: arguments differ from English");
        }
    }
}

#[test]
fn a_scope_speaks_its_language_and_restores_the_one_before() {
    assert_eq!(current().code, "en");
    let inner = scope("fr", || {
        let nested = scope("de", || current().code.clone());
        (nested, current().code.clone())
    });
    let expected = if cfg!(feature = "locales") { ("de", "fr") } else { ("en", "en") };
    assert_eq!(inner, (expected.0.to_string(), expected.1.to_string()));
    assert_eq!(current().code, "en");
    // A language Culprit doesn't have speaks English and is rejected by try_new.
    assert_eq!(scope("xx", || current().code.clone()), "en");
    assert!(LanguageContext::try_new("xx").is_none());
    assert_eq!(LanguageContext::english().code(), "en");
    assert_eq!(LanguageContext::new("fr").run(|| current().code.clone()), expected.1);
    assert_eq!(current().code, "en");
    // A key no catalog has reads as itself rather than vanishing.
    #[cfg(not(culprit_browser_catalog))]
    assert_eq!(t("no.such.key", &[]), "no.such.key");
}

#[cfg(not(culprit_browser_catalog))]
fn strip_comment_lines(text: &str) -> String {
    strip_comments(text, true)
}

/// Drops comments. Block comments nest only for Rust. Quotes, raw strings, and
/// templates keep their text, so a marker inside one is not a comment, and a
/// lifetime's `'` does not open a string.
#[cfg(not(culprit_browser_catalog))]
fn strip_comments(text: &str, nested_block_comments: bool) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if pair_at(&chars, i, '/', '/') {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if pair_at(&chars, i, '/', '*') {
            i = skip_block(&chars, i, nested_block_comments, &mut out);
            continue;
        }
        if let Some(end) = raw_string_end(&chars, i) {
            out.extend(chars[i..end].iter().copied());
            i = end;
            continue;
        }
        if chars[i] == '"' || chars[i] == '`' {
            let end = quoted_end(&chars, i, chars[i]);
            out.extend(chars[i..end].iter().copied());
            i = end;
            continue;
        }
        if chars[i] == '\'' {
            let end = single_quote_end(&chars, i);
            out.extend(chars[i..end].iter().copied());
            i = end;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

#[cfg(not(culprit_browser_catalog))]
fn pair_at(chars: &[char], i: usize, a: char, b: char) -> bool {
    chars.get(i) == Some(&a) && chars.get(i + 1) == Some(&b)
}

#[cfg(not(culprit_browser_catalog))]
fn skip_block(chars: &[char], start: usize, nested: bool, out: &mut String) -> usize {
    let mut i = start + 2;
    let mut depth = 1usize;
    while i < chars.len() && depth > 0 {
        if nested && pair_at(chars, i, '/', '*') {
            depth += 1;
            i += 2;
            continue;
        }
        if pair_at(chars, i, '*', '/') {
            depth -= 1;
            i += 2;
            continue;
        }
        if chars[i] == '\n' {
            out.push('\n');
        }
        i += 1;
    }
    i
}

#[cfg(not(culprit_browser_catalog))]
fn is_ident_start(c: char) -> bool {
    c == '_' || c.is_ascii_alphabetic()
}

#[cfg(not(culprit_browser_catalog))]
fn is_ident_continue(c: char) -> bool {
    c == '_' || c.is_ascii_alphanumeric()
}

/// End index of a Rust raw string (`r"`, `r#"..."#`, `br#`, `cr#`) starting at `i`.
#[cfg(not(culprit_browser_catalog))]
fn raw_string_end(chars: &[char], i: usize) -> Option<usize> {
    if i > 0 && is_ident_continue(chars[i - 1]) {
        return None;
    }
    let mut j = i;
    match chars[j] {
        'b' | 'c' => {
            if chars.get(j + 1) != Some(&'r') {
                return None;
            }
            j += 1;
        }
        'r' => {}
        _ => return None,
    }
    j += 1;
    let mut hashes = 0usize;
    while chars.get(j) == Some(&'#') {
        hashes += 1;
        j += 1;
    }
    if chars.get(j) != Some(&'"') {
        return None;
    }
    j += 1;
    while j < chars.len() {
        if chars[j] == '"' {
            let tail = j + 1;
            let closed = chars.len() - tail >= hashes && chars[tail..tail + hashes].iter().all(|c| *c == '#');
            if closed {
                return Some(tail + hashes);
            }
        }
        j += 1;
    }
    Some(chars.len())
}

/// End of a quote that stops at the matching closer. `'` and `"` also stop at a
/// newline; a template (`` ` ``) may span lines. An escaped newline stays inside.
#[cfg(not(culprit_browser_catalog))]
fn quoted_end(chars: &[char], i: usize, quote: char) -> usize {
    let mut j = i + 1;
    while j < chars.len() {
        if chars[j] == '\\' && j + 1 < chars.len() {
            j += 2;
            continue;
        }
        if chars[j] == '\n' && quote != '`' {
            return j;
        }
        if chars[j] == quote {
            return j + 1;
        }
        j += 1;
    }
    chars.len()
}

#[cfg(not(culprit_browser_catalog))]
fn char_literal_end(chars: &[char], i: usize) -> Option<usize> {
    if chars.get(i) != Some(&'\'') {
        return None;
    }
    match chars.get(i + 1)? {
        '\\' => match chars.get(i + 2)? {
            'u' => {
                if chars.get(i + 3) != Some(&'{') {
                    return None;
                }
                let mut j = i + 4;
                while j < chars.len() && chars[j] != '}' && chars[j] != '\n' && chars[j] != '\'' {
                    if !chars[j].is_ascii_hexdigit() {
                        return None;
                    }
                    j += 1;
                }
                if chars.get(j) == Some(&'}') && chars.get(j + 1) == Some(&'\'') { Some(j + 2) } else { None }
            }
            'x' => {
                let hex = chars.get(i + 3).is_some_and(|c| c.is_ascii_hexdigit())
                    && chars.get(i + 4).is_some_and(|c| c.is_ascii_hexdigit());
                if hex && chars.get(i + 5) == Some(&'\'') { Some(i + 6) } else { None }
            }
            '\n' => None,
            _ => chars.get(i + 3).filter(|c| **c == '\'').map(|_| i + 4),
        },
        '\n' | '\'' => None,
        _ => chars.get(i + 2).filter(|c| **c == '\'').map(|_| i + 3),
    }
}

/// A lifetime is `'ident` with no closing quote on the line. `'a'` is a character,
/// and `'hello world'` is a string.
#[cfg(not(culprit_browser_catalog))]
fn single_quote_end(chars: &[char], i: usize) -> usize {
    if let Some(end) = char_literal_end(chars, i) {
        return end;
    }
    let Some(next) = chars.get(i + 1) else { return i + 1 };
    if is_ident_start(*next) {
        let mut j = i + 1;
        while j < chars.len() && is_ident_continue(chars[j]) {
            j += 1;
        }
        if chars.get(j) != Some(&'\'') {
            let mut k = j;
            let mut closed = false;
            while k < chars.len() && chars[k] != '\n' {
                if chars[k] == '\\' && k + 1 < chars.len() && chars[k + 1] != '\n' {
                    k += 2;
                    continue;
                }
                if chars[k] == '\'' {
                    closed = true;
                    break;
                }
                k += 1;
            }
            if !closed {
                return i + 1;
            }
        }
    }
    quoted_end(chars, i, '\'')
}

/// Every message key the code uses: `t!("..")` and `key!("..")` in Rust, and `t("..")`, `tx("..")` and `key("..")` in
/// the app's TypeScript.
#[cfg(not(culprit_browser_catalog))]
fn keys_used() -> BTreeSet<String> {
    fn scan(dir: &Path, out: &mut BTreeSet<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if path.is_dir() {
                if !matches!(name, "target" | "node_modules" | "dist" | "gen") {
                    scan(&path, out);
                }
                continue;
            }
            if !(name.ends_with(".rs") || name.ends_with(".ts") || name.ends_with(".tsx")) {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            // Examples in comments and docs aren't uses; a call may put its key on the next line.
            // Rust nests block comments. TypeScript does not.
            let code = strip_comments(&text, name.ends_with(".rs"));
            for marker in ["t!(", "message!(", "t(", "tx(", "key!(", "catalog_key!(", "key("] {
                let mut from = 0;
                while let Some(at) = code[from..].find(marker).map(|at| at + from) {
                    from = at + marker.len();
                    // `t` or `key` as a name of its own, not the end of `format!(` or `split(`.
                    if code[..at].chars().next_back().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                        continue;
                    }
                    let rest = code[from..].trim_start();
                    let Some(rest) = rest.strip_prefix('"') else { continue };
                    let Some(key) = rest.split('"').next() else { continue };
                    if key.contains('.') && key.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
                        out.insert(key.to_string());
                    }
                }
            }
        }
    }
    // Storage diagnostics declare their display key with the wire namespace.
    let storage: serde_json::Value = serde_json::from_str(include_str!("../../schema/storage-code.json")).unwrap();
    let mut out = BTreeSet::from([storage["diagnostic_key"].as_str().unwrap().to_owned()]);
    scan(&root().join("crates"), &mut out);
    scan(&root().join("app/src"), &mut out);
    scan(&root().join("app/src-tauri/src"), &mut out);
    scan(&root().join("packages/culprit-plan-viewer/src"), &mut out);
    out
}

// A key the code uses that English doesn't have would show as the key itself; one English has that nothing uses is a
// translation no one reads.
#[cfg(not(culprit_browser_catalog))]
#[test]
fn every_key_the_code_uses_is_in_english_and_every_english_message_is_used() {
    let english = english();
    let used = keys_used();
    let missing: Vec<&String> =
        used.iter().filter(|k| english.message(k).is_none() && !k.starts_with("no.such")).collect();
    assert!(missing.is_empty(), "keys used but not in locales/en.json: {missing:?}");
    let unused: Vec<&str> = english.keys().filter(|k| !used.contains(*k)).collect();
    assert!(unused.is_empty(), "locales/en.json keys nothing uses: {unused:?}");
}

#[cfg(not(culprit_browser_catalog))]
#[test]
fn strip_comment_lines_preserves_deref_assignment_and_drops_comments() {
    let sample = r#"
        // t!("no.such.doc.line")
        /* t!("no.such.doc.single_block") */
        /*
         * t!("no.such.doc.multiline_block")
         * /* nested t!("no.such.doc.nested_block") */
         */
        let query = "/* culprit */ SELECT 1";
        *summary = [summary.clone(), t!("core.events.around_then.summary", events = words)].join(" ");
    "#;
    let stripped = strip_comment_lines(sample);
    assert!(stripped.contains("core.events.around_then.summary"), "must keep deref-assignment line");
    assert!(stripped.contains("/* culprit */"), "must keep inline string literal containing /* */");
    assert!(!stripped.contains("no.such.doc.line"), "must drop // comments");
    assert!(!stripped.contains("no.such.doc.single_block"), "must drop single-line /* */ comments");
    assert!(!stripped.contains("no.such.doc.multiline_block"), "must drop multi-line /* */ comment body");
    assert!(!stripped.contains("no.such.doc.nested_block"), "must drop nested /* */ comment body");
}

#[cfg(not(culprit_browser_catalog))]
#[test]
fn typescript_block_comments_do_not_nest_and_strings_keep_comment_markers() {
    let typescript = "/** files in `engines/*.rs` stay documented. */\nconst refused = t(\"ui.engines.refused\");\n";
    let ts = strip_comments(typescript, false);
    assert!(ts.contains("ui.engines.refused"), "a non-nested closer must end the comment: {ts:?}");

    let ts_inner = "/* outer /* inner */ const kept = t(\"ui.beyond_time.constraints.untrusted\");\n";
    let ts_inner = strip_comments(ts_inner, false);
    assert!(
        ts_inner.contains("ui.beyond_time.constraints.untrusted"),
        "the first closer ends a TypeScript comment: {ts_inner:?}"
    );

    let rust_nested = "/* outer /* inner */ t!(\"no.such.rust.hidden\"); */ t!(\"no.such.rust.kept\");\n";
    let rust_nested = strip_comments(rust_nested, true);
    assert!(!rust_nested.contains("no.such.rust.hidden"), "rust still nests: {rust_nested:?}");
    assert!(rust_nested.contains("no.such.rust.kept"), "code after the outer closer stays: {rust_nested:?}");

    let mid = "let a = t!(\"no.such.mid.before\"); /* hide t!(\"no.such.mid.hidden\") */ let b = t!(\"no.such.mid.after\"); // t!(\"no.such.mid.line\")\n";
    let mid = strip_comments(mid, true);
    assert!(mid.contains("no.such.mid.before"), "{mid:?}");
    assert!(mid.contains("no.such.mid.after"), "{mid:?}");
    assert!(!mid.contains("no.such.mid.hidden"), "a mid-line block comment drops: {mid:?}");
    assert!(!mid.contains("no.such.mid.line"), "a mid-line line comment drops: {mid:?}");

    let quoted =
        "/* c */ const s = \"/* t!(\\\"no.such.quoted.marker\\\") */\"; const k = t!(\"no.such.after.quote\");\n";
    let quoted = strip_comments(quoted, false);
    assert!(quoted.contains("no.such.quoted.marker"), "a string keeps comment markers: {quoted:?}");
    assert!(quoted.contains("no.such.after.quote"), "code after the comment stays: {quoted:?}");

    let raw = "let q = r#\"\n/* t!(\"no.such.raw.inside\") */\n\"#;\nlet after = t!(\"no.such.raw.after\");\n";
    let raw = strip_comments(raw, true);
    assert!(raw.contains("no.such.raw.inside"), "a raw string keeps its text: {raw:?}");
    assert!(raw.contains("no.such.raw.after"), "{raw:?}");

    let template =
        "const q = `\n/* t(\"no.such.template.inside\") */\n`;\nconst after = t(\"no.such.template.after\");\n";
    let template = strip_comments(template, false);
    assert!(template.contains("no.such.template.inside"), "a template keeps its text: {template:?}");
    assert!(template.contains("no.such.template.after"), "{template:?}");

    let life = "fn f<'a>(/* t!(\"no.such.lifetime.hidden\") */ t!(\"no.such.lifetime.kept\")) {}\n";
    let life = strip_comments(life, true);
    assert!(!life.contains("no.such.lifetime.hidden"), "a lifetime is not a string: {life:?}");
    assert!(life.contains("no.such.lifetime.kept"), "{life:?}");

    let ch = "let star = '*'; let k = t!(\"no.such.char.after\"); // t!(\"no.such.char.line\")\n";
    let ch = strip_comments(ch, true);
    assert!(ch.contains("no.such.char.after"), "{ch:?}");
    assert!(ch.contains("'*'"), "a char literal stays: {ch:?}");
    assert!(!ch.contains("no.such.char.line"), "{ch:?}");

    let unclosed =
        "const q = \"unclosed\n// t(\"no.such.unclosed.hidden\")\nconst after = t(\"no.such.unclosed.after\");\n";
    let unclosed = strip_comments(unclosed, false);
    assert!(!unclosed.contains("no.such.unclosed.hidden"), "a quote ends at the newline: {unclosed:?}");
    assert!(unclosed.contains("no.such.unclosed.after"), "{unclosed:?}");
}

#[cfg(not(culprit_browser_catalog))]
#[test]
fn an_unlisted_native_literal_keeps_the_missing_key_fallback() {
    let key = crate::key!("no.such.browser.key");
    assert!(!has_registered_catalog_key(key));
    assert!(!matches_catalog_phrase(key, key));
    assert_eq!(t(key, &[]), key);
}

#[test]
fn a_catalog_phrase_must_match_a_bundled_translation_exactly() {
    let key = crate::owner_catalog_key!("model", "common.duration.ms");
    for phrase in all().values().filter_map(|lang| lang.said(key)) {
        assert!(matches_catalog_phrase(key, phrase));
        assert!(!matches_catalog_phrase(key, &format!("{phrase} ")));
    }
}

#[test]
fn owner_key_matches_its_fragment_in_both_builds() {
    const KEY: CatalogKey<'static> = crate::owner_catalog_key!("model", "common.duration.ms");
    assert!(has_registered_catalog_key(KEY));
    assert_eq!(catalog_key_text(KEY), "common.duration.ms");
    assert!(!catalog_key_belongs_to("feature.plans", catalog_key_text(KEY)));
}

#[cfg(feature = "locales")]
#[test]
fn simultaneous_language_contexts_render_in_their_own_language() {
    use std::sync::Barrier;

    let english = LanguageContext::new("en");
    let french = LanguageContext::new("fr");
    let key = crate::catalog_key!("engine.query_log.statements");
    let args = [("n", 1234.into()), ("count", 1234.into())];
    let recipe = crate::message!("engine.query_log.statements", n = 1234, count = MessageValue::Count(1234.0));
    let expected_en = scope("en", || (t(key, &args), recipe.render()));
    let expected_fr = scope("fr", || (t(key, &args), recipe.render()));
    assert_ne!(expected_en, expected_fr);
    assert!(expected_en.1.contains("1.2K"));
    assert!(expected_fr.1.contains("1,2K"));
    let barrier = Barrier::new(2);
    std::thread::scope(|workers| {
        for (reader, ambient, expected) in [(english, "fr", expected_en), (french, "en", expected_fr)] {
            let (args, recipe, barrier) = (&args, &recipe, &barrier);
            workers.spawn(move || {
                scope(ambient, || {
                    barrier.wait();
                    let actual = (reader.t(key, args), recipe.render_in(&reader));
                    assert_eq!(actual, expected);
                    assert_eq!(current().code, ambient);
                });
            });
        }
    });
}
