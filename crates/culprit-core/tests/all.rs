use culprit_core::source_id;
use std::collections::BTreeSet;

// These names and their order are persisted in the original archive format.
const HISTORICAL_ARCHIVE_SOURCE_COUNT: usize = 136;

#[test]
fn built_in_sources_preserve_wire_ids_and_name_new_sources_consistently() {
    for &name in source_id::ALL {
        let id = culprit_model::SourceId::parse(name).unwrap();
        assert_eq!(id.as_str(), name);
    }

    // Built-in logical names use lowercase words joined by hyphens. A qualified native
    // name keeps the underscores in identifiers such as system.query_log.
    for &name in &source_id::ALL[HISTORICAL_ARCHIVE_SOURCE_COUNT..] {
        if name == source_id::CHECKSUM_FAILURES {
            continue;
        }
        let separators: &[char] = if name.contains('.') { &['.', '_', '-'] } else { &['-'] };
        assert!(
            name.split(separators).all(|word| {
                !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            }),
            "expected a lowercase source name with hyphens or a qualified native identifier, got {name:?}"
        );
    }
}

#[test]
fn archive_source_declarations_cover_the_historical_list_in_order() {
    let historical = &source_id::ALL[..HISTORICAL_ARCHIVE_SOURCE_COUNT];
    assert_eq!(
        culprit_model::plan::digest(historical.join("\n").as_bytes()),
        "0ca3fe3772a2ea37f009ae1ed3f696b7949b10851e4eee82cc43dd96746cb632"
    );
    let archived = historical.iter().copied().chain([source_id::CHECKSUM_FAILURES]);
    let mut union = BTreeSet::new();
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let sources = culprit_core::native_spec(owner).scan().sources().archive;
        assert!(source_id::ARCHIVE_FRAMEWORK_SOURCES.iter().all(|source| sources.contains(source)));
        assert_eq!(
            sources.contains(&source_id::CHECKSUM_FAILURES),
            owner.id() == culprit_portable_roster::engine_ids::POSTGRES
        );
        let in_order: Vec<_> = archived.clone().filter(|id| sources.contains(id)).collect();
        assert_eq!(sources, in_order, "{owner:?}");
        union.extend(sources.iter().copied());
    }
    assert_eq!(union, archived.collect());
}
