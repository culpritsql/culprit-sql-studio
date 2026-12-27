use super::*;
use crate::{PARTITIONED_TABLE_KIND, PROFILE, advice_fragments::family};
use culprit_model::{
    AdviceDisclosure, AdviceIndexKeys, AdviceRelation, AdviceSql, NewIndexPart, NewIndexSpec, OnlineIndexDdlKind,
    dialect::{NewIndex, Online},
};
use culprit_postgres_family_portable::partitioned::{MOST_PARTS, Script};

const EVENTS: AdviceRelation<'static> = AdviceRelation::Qualified { schema: "public", table: "events" };

fn written(sql: Option<AdviceSql>) -> String {
    let dialect = PROFILE.table_dialect(Some(PARTITIONED_TABLE_KIND));
    sql.unwrap().render(AdviceDisclosure::Granted, dialect, PROFILE.grammar()).unwrap()
}

fn part<'a>(table: &'a str, kind: Option<&'a str>, below: Option<usize>) -> NewIndexPart<'a> {
    NewIndexPart { schema: "Sales", table, kind, name: format!("ix_{table}"), below }
}

fn index(parts: &[NewIndexPart<'_>]) -> String {
    let index = NewIndexSpec {
        target: EVENTS,
        unique: true,
        name: "ix_events",
        keys: AdviceIndexKeys::Catalog(&["kind".into(), "day DESC".into()]),
        include: &["note".into()],
        filter: Some("kind > 0"),
        online: Online::Unknown,
        parts,
    };
    written(PROFILE.table_dialect(Some(PARTITIONED_TABLE_KIND)).create_index_advice(&index))
}

/// What a script does, without the details of the definitions.
fn steps(script: &str) -> Vec<&str> {
    script.lines().filter(|line| !line.starts_with(' ')).collect()
}

/// The server builds nothing concurrently on a table with partitions, and `ON ONLY` leaves them out. Whoever waits for a
/// lock gives up soon, because everybody else waits behind it. A concurrent build mustn't give up while it waits.
#[test]
fn every_part_is_built_while_others_write_and_attached_to_the_one_above_it() {
    let script = index(&[
        part("day_1", None, None),
        part("day_2", Some(PARTITIONED_TABLE_KIND), None),
        part("day_2a", None, Some(1)),
    ]);
    assert_eq!(
        script,
        r#"SET lock_timeout = '2s';
CREATE UNIQUE INDEX ix_events ON ONLY public.events (kind, day DESC)
    INCLUDE (note)
    WHERE kind > 0;
RESET lock_timeout;
CREATE UNIQUE INDEX CONCURRENTLY ix_day_1 ON "Sales".day_1 (kind, day DESC)
    INCLUDE (note)
    WHERE kind > 0;
SET lock_timeout = '2s';
ALTER INDEX public.ix_events ATTACH PARTITION "Sales".ix_day_1;
CREATE UNIQUE INDEX ix_day_2 ON ONLY "Sales".day_2 (kind, day DESC)
    INCLUDE (note)
    WHERE kind > 0;
ALTER INDEX public.ix_events ATTACH PARTITION "Sales".ix_day_2;
RESET lock_timeout;
CREATE UNIQUE INDEX CONCURRENTLY ix_day_2a ON "Sales".day_2a (kind, day DESC)
    INCLUDE (note)
    WHERE kind > 0;
SET lock_timeout = '2s';
ALTER INDEX "Sales".ix_day_2 ATTACH PARTITION "Sales".ix_day_2a;
RESET lock_timeout;"#
    );
}

/// Without its parts, the index stays invalid. A script that leaves some out says so.
#[test]
fn partitions_that_the_script_leaves_out_are_told() {
    let names: Vec<String> = (0..=MOST_PARTS).map(|nth| format!("day_{nth}")).collect();
    let parts: Vec<_> = names.iter().map(|name| part(name, None, None)).collect();
    let says = |parts| index(parts).ends_with(family::OTHER_PARTS.as_str());
    let built = |parts| index(parts).matches("CONCURRENTLY").count();
    assert_eq!((says(&parts), built(&parts)), (true, MOST_PARTS));
    assert_eq!((says(&parts[1..]), built(&parts[1..])), (false, MOST_PARTS));
    let unknown = index(&[]);
    assert_eq!(steps(&unknown).len(), 4, "{unknown}");
    assert!(says(&[]) && unknown.contains("ON ONLY public.events"), "{unknown}");
}

/// The server refuses to drop it concurrently, and to drop one part of it.
#[test]
fn a_drop_says_who_waits_and_gives_up_soon() {
    let dialect = PROFILE.table_dialect(Some(PARTITIONED_TABLE_KIND));
    let drop = written(dialect.drop_index_advice("public", "events", "By Kind"));
    let expected = ["SET lock_timeout = '2s';", "DROP INDEX public.\"By Kind\";", "RESET lock_timeout;"];
    let steps = steps(&drop);
    assert_eq!(steps[1..], expected);
    assert!(steps[0].starts_with("-- Nobody can read or write the table"), "{drop}");
    assert!(dialect.drop_index_warning().is_some() && PROFILE.dialect().drop_index_warning().is_none());
    assert_eq!(dialect.online_index_ddl(), OnlineIndexDdlKind::None);
}

/// The review of a statement knows the table's name, but not its partitions.
#[test]
fn an_index_for_a_statement_leaves_the_partitions_out_too() {
    let index = NewIndex {
        target: "events",
        table_schema: "public",
        name: "ix_events_kind",
        keys: &["kind"],
        online: Online::Unknown,
    };
    let sql = PROFILE.table_dialect(Some(PARTITIONED_TABLE_KIND)).create_index_with_keys(&index).unwrap();
    let steps = steps(&sql);
    assert_eq!(steps[1], "CREATE INDEX ix_events_kind ON ONLY events (kind);");
    assert_eq!((steps.len(), steps[3]), (4, family::OTHER_PARTS.as_str()));
}

/// The session is as it was, and a script without a statement isn't one.
#[test]
fn a_script_sets_the_limit_only_around_what_locks() {
    let written = |script: Script<'_>| written(script.build());
    let mut waits = Script::new(&PARTITIONED);
    waits.patiently(AdviceSql::from_fragment(family::SEMICOLON));
    assert_eq!(written(waits), ";");
    let mut locks = Script::new(&PARTITIONED);
    locks.attach(["a", "whole"], ["a", "one"]);
    locks.attach(["a", "whole"], ["a", "two"]);
    let locks = written(locks);
    assert_eq!(locks.matches("lock_timeout").count(), 2, "{locks}");
    assert!(Script::new(&PARTITIONED).build().is_none());
}
