use crate as culprit_portable_roster;
use culprit_model::{EngineRefusal, Profile, ResolvedEngine, Roster, RosterBuildError};
use std::{
    collections::HashSet,
    hash::{DefaultHasher, Hash, Hasher},
};

// Two applicable impls make this inference ambiguous if the handle ever gains the prohibited trait.
macro_rules! assert_not_implemented {
    ($trait:path) => {
        const _: fn() = || {
            trait Probe<Marker> {
                fn check() {}
            }
            impl<T: ?Sized> Probe<()> for T {}
            impl<T: ?Sized + $trait> Probe<u8> for T {}
            let _ = <ResolvedEngine as Probe<_>>::check;
        };
    };
}

assert_not_implemented!(serde::Serialize);
assert_not_implemented!(serde::de::DeserializeOwned);
assert_not_implemented!(PartialOrd);
assert_not_implemented!(Ord);

#[test]
fn unknown_engine_refusal_strips_controls_and_bounds_the_raw_input() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let tag = "x\n\u{001b}[31m\u{0085}\\y\u{061c}\u{200e}\u{200f}\u{2028}\u{2029}\u{202a}\u{202e}\u{2066}\u{2069}";
    assert_eq!(roster.resolve_tag(tag), Err(EngineRefusal::UnknownEngine { tag: "x[31my".into() }));
    let hostile_prefix = format!("{}extra", "\u{202e}".repeat(64));
    assert_eq!(roster.resolve_tag(&hostile_prefix), Err(EngineRefusal::UnknownEngine { tag: "".into() }));
}

#[test]
fn disjoint_rosters_admit_only_their_own_ids() {
    let sqlite = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let postgres = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    for (admitted, excluded, id, tag) in [
        (&sqlite, &postgres, culprit_portable_roster::engine_ids::SQLITE, "sqlite"),
        (&postgres, &sqlite, culprit_portable_roster::engine_ids::POSTGRES, "postgres"),
    ] {
        let handle = admitted.resolve(&id).unwrap();
        assert_eq!(handle, admitted.resolve_tag(tag).unwrap());
        assert_eq!(excluded.resolve(&id), Err(EngineRefusal::unknown(tag)));
        assert_eq!(excluded.resolve_tag(tag), Err(EngineRefusal::unknown(tag)));
        assert_eq!(admitted.resolve_tag(&tag.to_uppercase()), Err(EngineRefusal::unknown(&tag.to_uppercase())));
    }
    assert_eq!(sqlite.resolve_tag(&"é".repeat(512)), Err(EngineRefusal::UnknownEngine { tag: "é".repeat(64).into() }));
    assert_eq!(culprit_portable_roster::builtin_subset(&[]).unwrap().engines().len(), 0);
}

#[test]
fn builtins_preserve_tags_labels_and_both_orders() {
    let roster = culprit_portable_roster::builtin_roster();
    let expected = [
        (culprit_portable_roster::engine_ids::MSSQL, "mssql", "SQL Server", "Mssql"),
        (culprit_portable_roster::engine_ids::POSTGRES, "postgres", "PostgreSQL", "Postgres"),
        (culprit_portable_roster::engine_ids::YUGABYTE, "yugabyte", "YugabyteDB", "Yugabyte"),
        (culprit_portable_roster::engine_ids::MYSQL, "mysql", "MySQL", "Mysql"),
        (culprit_portable_roster::engine_ids::SQLITE, "sqlite", "SQLite", "Sqlite"),
        (culprit_portable_roster::engine_ids::CLICKHOUSE, "clickhouse", "ClickHouse", "Clickhouse"),
    ];
    assert_eq!(roster.engines().len(), expected.len());
    for (engine, (id, tag, label, debug)) in roster.engines().zip(expected.clone()) {
        assert_eq!(engine.id(), id);
        assert_eq!(serde_json::to_string(&engine.id()).unwrap(), format!("\"{tag}\""));
        assert_eq!(engine.to_string(), label);
        assert_eq!(id.as_str(), tag);
        assert_eq!(format!("{engine:?}"), debug);
    }
    let sorted = [
        culprit_portable_roster::engine_ids::CLICKHOUSE,
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::SQLITE,
    ];
    let subset = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    for (left_rank, left) in sorted.iter().enumerate() {
        for (right_rank, right) in sorted.iter().enumerate() {
            let order = left_rank.cmp(&right_rank);
            assert_eq!(roster.compare(left, right), order);
            assert_eq!(subset.compare(left, right), order);
        }
    }
    assert_eq!(roster.engines_where(|_| true), expected.map(|(id, ..)| id));
    assert!(matches!(
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE, culprit_portable_roster::engine_ids::MSSQL, culprit_portable_roster::engine_ids::SQLITE]).err(),
        Some(culprit_portable_roster::BuiltinSubsetError::InvalidRoster(RosterBuildError::DuplicateId(id)))
            if id == culprit_portable_roster::engine_ids::SQLITE
    ));
}

#[test]
fn handle_equality_and_hash_use_only_the_id() {
    let handle =
        culprit_portable_roster::builtin_roster().resolve(&culprit_portable_roster::engine_ids::SQLITE).unwrap();
    let copied = handle;
    let other = Box::leak(Box::new(Profile { debug_name: "Other fixture profile", ..*handle.spec() }));
    let separate = Roster::new([&*other], &[]).unwrap();
    let other_profile = separate.require(&handle.id()).unwrap();
    assert!(!std::ptr::eq(handle.spec(), other_profile.spec()));
    assert_eq!(copied, other_profile);
    assert_eq!(HashSet::from([handle, other_profile]).len(), 1);
    let hash = |engine: ResolvedEngine| {
        let mut state = DefaultHasher::new();
        engine.hash(&mut state);
        state.finish()
    };
    assert_eq!(hash(handle), hash(other_profile));
    assert_ne!(
        handle,
        culprit_portable_roster::builtin_roster().resolve(&culprit_portable_roster::engine_ids::MYSQL).unwrap()
    );
}
