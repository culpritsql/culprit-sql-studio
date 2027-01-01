//! What a login needs before ClickHouse answers a read. Each name lists the system tables that the read asks.
//!
//! ClickHouse lets every login ask `system.databases`, `tables` and `columns`, and shows only what the login may see. Then
//! the right is one to see the application's objects. Without it the other lists of parts and queues are empty too, and no
//! error says so. Each name was tried on 23.8 and 26.8 with a login that had nothing else. The merges and the replicas
//! had no rows there with any right, so for these two it's only known that the server lets such a login ask.
use super::RecipeKind;
use crate::reads::shown::SHOW_TABLES;
use culprit_model::error::DeclaredRight;
use std::{collections::BTreeSet, sync::LazyLock};

/// What runs now.
pub const PROCESSES: &[DeclaredRight] = &[DeclaredRight::everywhere("SHOW DATABASES + SELECT ON system.processes")];
/// What a login needs besides if a row policy hides requests from it.
pub const EVERY_PROCESS: &[DeclaredRight] = &[DeclaredRight::everywhere("ROW POLICY ON system.processes USING 1")];

/// The first statement of every capture asks which database and server it is.
const SHOW_DATABASES: &str = "SHOW DATABASES";
const TABLES: &str = "SELECT ON system.";

/// Everything that the reads of this capture need, as one right. Each read names what it needs itself.
pub fn of_the_reads(kind: RecipeKind) -> &'static [DeclaredRight] {
    static HEALTH: LazyLock<[DeclaredRight; 1]> = LazyLock::new(|| joined(RecipeKind::Operational));
    static RECORDED_EXECUTION: LazyLock<[DeclaredRight; 1]> = LazyLock::new(|| joined(RecipeKind::RecordedExecution));
    static NODE_HEALTH: LazyLock<[DeclaredRight; 1]> = LazyLock::new(|| joined(RecipeKind::NodeHealth));
    match kind {
        RecipeKind::Operational => &*HEALTH,
        RecipeKind::RecordedExecution => &*RECORDED_EXECUTION,
        RecipeKind::NodeHealth => &*NODE_HEALTH,
        RecipeKind::Activity | RecipeKind::CurrentRequestWork => PROCESSES,
    }
}

fn joined(kind: RecipeKind) -> [DeclaredRight; 1] {
    let (mut shows, mut tables) = (BTreeSet::new(), BTreeSet::new());
    for right in kind.sent().flat_map(|saved| saved.read.source.needs) {
        for part in right.right.split(" + ") {
            match part.strip_prefix(TABLES) {
                Some(table) => tables.insert(table),
                None if part.starts_with("SHOW ") => shows.insert(part),
                None => tables.insert(part),
            };
        }
    }
    // Who may see tables sees their databases too.
    let sees = if shows.contains(SHOW_TABLES) { SHOW_TABLES } else { SHOW_DATABASES };
    let tables = tables.into_iter().collect::<Vec<_>>().join(" + ");
    [DeclaredRight::everywhere(format!("{sees} + {TABLES}{tables}").leak())]
}
