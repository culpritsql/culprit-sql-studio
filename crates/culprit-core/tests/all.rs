use culprit_core::source_id;
use std::collections::BTreeSet;

/// A source that two engines spell differently would become two sources.
fn spelled_twice<'a>(names: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    let mut spellings = BTreeSet::new();
    names.into_iter().find(|name| !spellings.insert(name.to_ascii_lowercase().replace([' ', '-'], "_")))
}

#[test]
fn a_source_has_one_name() {
    assert_eq!(spelled_twice(["plan_cache", "Plan-cache"]), Some("Plan-cache"));
    assert_eq!(spelled_twice(source_id::ALL.iter().copied()), None);
}

#[test]
fn a_new_source_is_named_with_lowercase_words_and_hyphens() {
    let mut unusual = Vec::new();
    for &name in source_id::ALL.iter() {
        assert_eq!(culprit_model::SourceId::parse(name).unwrap().as_str(), name);
        // A native name has its schema before a dot, or the prefix that one of the servers keeps for its own relations.
        let is_native = name.contains('.') || ["pg_", "yb_"].iter().any(|prefix| name.starts_with(prefix));
        let separators: &[char] = if is_native { &['.', '_', '-'] } else { &['-'] };
        let is_word = |word: &str| {
            !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        };
        if !name.split(separators).all(is_word) {
            unusual.push(name);
        }
    }
    // Names that saved scans already hold.
    assert_eq!(unusual.len(), 81, "{unusual:?}");
}

#[test]
fn the_catalog_holds_what_every_engine_declares() {
    let mut declared = BTreeSet::from(source_id::ARCHIVE_FRAMEWORK_SOURCES);
    declared.insert(culprit_model::posture::POSTURE_SOURCE);
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let sources = culprit_core::own_policies(&owner.id()).sources;
        assert!(source_id::ARCHIVE_FRAMEWORK_SOURCES.iter().all(|source| sources.archive.contains(source)));
        assert!(sources.described.len() > 4, "{owner:?}");
        declared.extend(sources.names());
    }
    assert_eq!(*source_id::ALL, declared);
    assert!(!declared.contains("private_provider_92a3"));
}
