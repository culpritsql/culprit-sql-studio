//! The shared script decides when to wait, independently of the ordinary dialect's spelling.
use super::*;
use culprit_model::{AdviceIndexKeys, AdvicePart, NewIndexPart, dialect::Online};

struct Ordinary;
impl Dialect for Ordinary {
    fn quote(&self, name: &str) -> Result<String, EmptyIdentifier> {
        crate::quote(name, &[])
    }
}

static SYNTAX: AdviceSyntax = AdviceSyntax {
    dot: sql::DOT,
    space: sql::SPACE,
    comma_space: sql::COMMA_SPACE,
    semicolon: sql::SEMICOLON,
    newline: sql::NEWLINE,
    single_quote: sql::SINGLE_QUOTE,
    open_paren: sql::OPEN_PAREN,
    space_open_paren: sql::SPACE_OPEN_PAREN,
    close_paren: sql::CLOSE_PAREN,
    asc: None,
    desc: sql::DESC,
    include_open: None,
    validate_constraint: None,
    rollback_prepared: None,
    end_session_note: None,
    deadlock_write_lock_hint: None,
    deadlock_rcsi: None,
    ddl: None,
};

fn table(drop_stops_others: bool) -> Partitioned {
    Partitioned {
        ordinary: &Ordinary,
        syntax: &SYNTAX,
        build: sql::INDEX_KW,
        orders_every_key: false,
        before_attaching: None,
        drop_stops_others: drop_stops_others
            .then_some(culprit_model::catalog_key!("core.engines.postgres.drop_index.partitioned")),
    }
}

fn index(table: &Partitioned, parts: &[NewIndexPart<'_>]) -> AdviceSql {
    table
        .create_index_advice(&NewIndexSpec {
            target: AdviceRelation::Qualified { schema: "public", table: "events" },
            unique: false,
            name: "ix",
            keys: AdviceIndexKeys::Catalog(&["day".into()]),
            include: &[],
            filter: None,
            online: Online::Unknown,
            parts,
        })
        .unwrap()
}

fn leaf(n: usize) -> NewIndexPart<'static> {
    NewIndexPart { schema: "public", table: "day", kind: None, name: format!("ix_{n}"), below: None }
}

#[test]
fn only_locking_steps_in_a_nested_build_give_up_soon() {
    let branch = NewIndexPart { table: "year", kind: Some(PARTITIONED_TABLE_KIND), ..leaf(0) };
    let daily = NewIndexPart { below: Some(0), ..leaf(1) };
    let sql = index(&table(true), &[branch, daily]);
    let steps = [sql::GIVE_UP_SOON, sql::WAIT_AGAIN, sql::ON_ONLY, sql::DDL_ON, sql::ATTACH_PARTITION];
    let actual: Vec<_> = sql
        .parts()
        .iter()
        .filter_map(|word| {
            steps.iter().find(|step| *word == AdvicePart::fragment(**step)).copied().map(AdviceFragment::as_str)
        })
        .collect();
    assert_eq!(
        actual,
        [
            sql::GIVE_UP_SOON,
            sql::ON_ONLY,
            sql::ON_ONLY,
            sql::ATTACH_PARTITION,
            sql::WAIT_AGAIN,
            sql::DDL_ON,
            sql::GIVE_UP_SOON,
            sql::ATTACH_PARTITION,
            sql::WAIT_AGAIN
        ]
        .map(AdviceFragment::as_str)
    );
}

#[test]
fn the_script_names_at_most_twenty_parts_and_says_when_more_work_is_needed() {
    for (count, attached, incomplete) in [(0, 0, true), (20, 20, false), (21, 20, true)] {
        let parts: Vec<_> = (0..count).map(leaf).collect();
        let sql = index(&table(false), &parts);
        let attaches = sql.parts().iter().filter(|part| **part == AdvicePart::fragment(sql::ATTACH_PARTITION));
        assert_eq!(attaches.count(), attached);
        assert_eq!(sql.parts().last() == Some(&AdvicePart::fragment(sql::OTHER_PARTS)), incomplete);
        assert!(!sql.parts().contains(&AdvicePart::fragment(sql::GIVE_UP_SOON)));
    }
}

#[test]
fn only_a_drop_that_stops_others_needs_a_bounded_wait_and_a_warning() {
    let request = NewIndex {
        target: "public.events",
        table_schema: "public",
        name: "ix",
        keys: &["day"],
        online: Online::Unknown,
    };
    for blocks in [true, false] {
        let table = table(blocks);
        let definition = table.create_index_with_keys(&request).unwrap();
        assert_eq!(definition.contains(sql::GIVE_UP_SOON.as_str()), blocks);
        assert_eq!(definition.contains(sql::WAIT_AGAIN.as_str()), blocks);
        let drop = table.drop_index_advice("public", "events", "ix");
        assert_eq!(drop.is_some(), blocks, "the ordinary dialect offers no drop");
        if let Some(drop) = drop {
            assert_eq!(drop.parts().first(), Some(&AdvicePart::fragment(sql::LOCKS_EVERY_PARTITION)));
            assert_eq!(drop.parts().last(), Some(&AdvicePart::fragment(sql::WAIT_AGAIN)));
        }
    }
}
