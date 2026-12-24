//! What an INSERT says about its own rows and what happens when one is already there.
use super::*;
use crate::test_grammar::DOUBLE_GRAMMAR;

fn values_rows(sql: &str) -> Option<usize> {
    Insert::observe(sql, &DOUBLE_GRAMMAR)?.values_rows
}

#[test]
fn a_values_list_counts_its_rows() {
    assert_eq!(values_rows("INSERT INTO t (a, b) VALUES ($1, $2) ON CONFLICT DO NOTHING"), Some(1));
    assert_eq!(values_rows("INSERT INTO t (a, b) VALUES ($1, '(x)'), ($3, $4)"), Some(2));
    assert_eq!(values_rows("INSERT INTO t (a) SELECT a FROM u"), None);
}

#[test]
fn only_a_single_complete_insert_supplies_exact_rows_and_a_conflict_action() {
    for text in [
        "INSERT INTO t (a) VALUES ('ON CONFLICT DO NOTHING')",
        "INSERT INTO t (a) VALUES (fn(1,2)) /* ON CONFLICT DO NOTHING */",
    ] {
        let input = Insert::observe(text, &DOUBLE_GRAMMAR).unwrap();
        assert_eq!(input.values_rows, Some(1));
        assert_eq!(input.conflict, Conflict::None);
    }
    assert!(Insert::observe("INSERT INTO t VALUES (1); INSERT INTO t VALUES (2)", &DOUBLE_GRAMMAR).is_none());
    assert_eq!(values_rows("INSERT INTO t (a) VALUES (1), (2"), None);
    assert_eq!(values_rows("INSERT INTO t (a) VALUES (1), (2), (3)"), Some(3));
    for (suffix, expected) in [
        ("DO NOTHING", Conflict::Skip),
        ("DO UPDATE SET a = t.a RETURNING a", Conflict::GetOrCreate),
        ("DO UPDATE SET a = EXCLUDED.a", Conflict::Update),
    ] {
        let text = format!("INSERT INTO t (a) VALUES (1) ON CONFLICT (a) {suffix}");
        assert_eq!(Insert::observe(&text, &DOUBLE_GRAMMAR).unwrap().conflict, expected);
    }
}

fn conflict(text: &str) -> Option<Conflict> {
    Insert::observe(text, &DOUBLE_GRAMMAR).map(|insert| insert.conflict)
}

#[test]
fn only_an_insert_is_read_as_one() {
    assert!(Insert::observe("UPDATE t SET a = 1", &DOUBLE_GRAMMAR).is_none());
    assert!(Insert::observe("INSERT INTO t", &DOUBLE_GRAMMAR).is_none());
    assert!(Insert::observe("", &DOUBLE_GRAMMAR).is_none());
    for source in ["VALUES (1)", "SELECT 1", "DEFAULT VALUES", "OUTPUT inserted.a VALUES (1)", "SET a = 1"] {
        assert!(Insert::observe(&format!("insert into t {source}"), &DOUBLE_GRAMMAR).is_some(), "{source}");
    }
    assert!(Insert::observe("INSERT INTO t (a, b + 1) VALUES (1, 2)", &DOUBLE_GRAMMAR).is_none());
    assert!(Insert::observe("INSERT INTO t (a VALUES (1)", &DOUBLE_GRAMMAR).is_none());
}

/// What the statement does with a row whose key is already there.
#[test]
fn a_conflict_is_skipped_updated_or_read_back() {
    let on = |rest: &str| conflict(&format!("INSERT INTO t (a, b) VALUES (1, 2) {rest}")).unwrap();
    assert_eq!(conflict("INSERT IGNORE INTO t (a) VALUES (1)"), Some(Conflict::Skip));
    assert_eq!(on("on conflict (a) do nothing"), Conflict::Skip);
    assert_eq!(on("ON CONFLICT (a) DO UPDATE SET a = t.a"), Conflict::GetOrCreate);
    assert_eq!(on("ON CONFLICT (a) DO UPDATE SET a = t.a, b = t.b WHERE t.a > 1"), Conflict::GetOrCreate);
    assert_eq!(on("ON CONFLICT (a) DO UPDATE SET a = t.a, b = 5"), Conflict::Update);
    assert_eq!(on("ON CONFLICT (a) DO UPDATE SET b = excluded.b"), Conflict::Update);
    assert_eq!(on("ON CONFLICT (a) DO UPDATE SET a = t.b"), Conflict::Update);
    assert_eq!(on("ON CONFLICT (a) DO UPDATE SET a = a + 1"), Conflict::Update);
    for unknown in [
        "ON CONFLICT (a)",
        "ON CONFLICT (a) DO",
        "ON CONFLICT (a) DO SELECT",
        "ON CONFLICT (a) DO UPDATE",
        "ON CONFLICT (a) DO UPDATE SET",
        "ON CONFLICT (a) DO UPDATE SET WHERE a = 1",
        "ON DUPLICATE KEY UPDATE a = 1",
        "RETURNING conflict",
    ] {
        assert_eq!(on(unknown), Conflict::None, "{unknown}");
    }
}

/// The unique index an INSERT can collide with, by the columns it fills.
#[test]
fn an_insert_can_repeat_a_key_only_when_it_fills_it() {
    use culprit_check_kit::test_support::ScanFixture;
    type Index<'a> = (&'a str, &'a [&'a str], fn(&mut IndexStat));
    let key = |text: &str, indexes: &[Index<'_>]| {
        let scan = indexes
            .iter()
            .fold(ScanFixture::healthy(), |scan, (name, columns, change)| scan.index("t", name, columns, change));
        let fixture = scan.admit();
        let insert = Insert::observe(text, &DOUBLE_GRAMMAR).unwrap();
        match insert.key(fixture.base().fields().indexes.iter()) {
            InsertKey::Unknown => "unknown".to_owned(),
            InsertKey::NotAssigned => "none".to_owned(),
            InsertKey::Assigned(name) => name.to_owned(),
        }
    };
    const NAMED: &str = "INSERT INTO t (code, name) VALUES (1, 2)";
    let unique: fn(&mut IndexStat) = |index| index.is_unique = true;
    let primary: fn(&mut IndexStat) = |index| index.is_primary_key = true;
    assert_eq!(key(NAMED, &[]), "unknown");
    assert_eq!(key(NAMED, &[("plain", &["code"], |_| {})]), "none");
    assert_eq!(key(NAMED, &[("uq", &["Code"], unique)]), "uq");
    assert_eq!(key(NAMED, &[("uq", &["code", "region"], unique)]), "none", "the default fills the other column");
    assert_eq!(key(NAMED, &[("uq", &["lower(region)"], unique)]), "uq", "an expression may read a filled column");
    assert_eq!(key("INSERT INTO t VALUES (1, 2)", &[("uq", &["region"], unique)]), "uq");
    assert_eq!(key(NAMED, &[("uq", &["code"], unique), ("pk", &["name"], primary)]), "pk");
    assert_eq!(key(NAMED, &[("uq", &["code"], |index| (index.is_unique, index.is_disabled) = (true, true))]), "none");
    assert!(InsertKey::Unknown.can_repeat() && InsertKey::Assigned("uq").can_repeat());
    assert!(!InsertKey::NotAssigned.can_repeat());
}
