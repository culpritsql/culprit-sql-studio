use super::*;
use std::collections::BTreeMap;
use std::path::Path;

/// These functions wait for a lock while somebody changes the object that they are asked about. One such object then costs
/// a statement all of its rows.
const WAITING: [&str; 8] = [
    "dm_exec_sql_text(",
    "dm_exec_query_plan(",
    "dm_exec_text_query_plan(",
    "dm_exec_query_statistics_xml(",
    "dm_exec_query_plan_stats(",
    "OBJECT_NAME(",
    "OBJECT_SCHEMA_NAME(",
    "OBJECT_DEFINITION(",
];

/// The guard itself, and the reads behind it.
const GUARDED: [(&str, usize); 8] = [
    ("changing_modules.rs", 4),
    ("statement_texts.rs", 1),
    ("plan_cache/reads/cache_entry_memory/sql.rs", 1),
    ("request_work/progress/reads/sql.rs", 1),
    // Only names of other databases.
    ("deadlock_history/reads.rs", 2),
    // It asks only for handles that aren't those of a module.
    ("request_work/lock_proof/sql.rs", 2),
    // Commands that the answer shows to a person. Culprit doesn't send them.
    ("request_work/identity.rs", 1),
    ("activity/reads/held/blocking/locked_objects.rs", 2),
];

/// These read the catalog, the plan cache of the whole server or one kept plan. While somebody changes one of their
/// objects they end with an error after the wait for a lock, and are read again later. This list may only get shorter.
const ENDS_WITH_AN_ERROR: [(&str, usize); 6] = [
    ("catalog/sql.rs", 2),
    ("plan_cache/reads/actual/retained.rs", 1),
    ("plan_cache/reads/cached_statements.rs", 2),
    ("plan_cache/reads/cached_statements/details.rs", 2),
    ("plan_cache/reads/grants.rs", 1),
    ("plan_cache/reads/retained_definitions.rs", 1),
];

fn count(directory: &Path, root: &Path, found: &mut BTreeMap<String, usize>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let name = path.strip_prefix(root).unwrap().to_str().unwrap().replace('\\', "/");
        if name.contains("test") || name.contains("fixture") {
            continue;
        }
        if path.is_dir() {
            count(&path, root, found);
        } else if name.ends_with(".rs") || name.ends_with(".sql") {
            let source = std::fs::read_to_string(&path).unwrap();
            let shipped = source.split("#[cfg(test)]\nmod tests {").next().unwrap();
            let lines = shipped.lines().filter(|line| !line.trim_start().starts_with("//"));
            let calls = lines.map(|line| WAITING.iter().map(|call| line.matches(call).count()).sum::<usize>()).sum();
            if calls > 0 {
                found.insert(name, calls);
            }
        }
    }
}

#[test]
fn every_statement_that_can_wait_for_a_change_goes_through_the_guard_or_is_on_the_list() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = BTreeMap::new();
    count(&root, &root, &mut found);
    let known = GUARDED
        .iter()
        .chain(&ENDS_WITH_AN_ERROR)
        .map(|(name, calls)| ((*name).to_owned(), *calls))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(found, known);
}

/// SQL Server answers none of the later statements of a batch after THROW, so the wait for a lock has to be back by then.
#[test]
fn the_wait_for_a_lock_is_set_back_after_an_answer_after_a_change_and_before_any_other_error() {
    let batch = alone("SELECT 1", "SET @changing=1");
    let back = format!("SET LOCK_TIMEOUT {LOCK_WAIT_AFTER_A_GUARD_MS};");
    assert!(batch.starts_with("SET LOCK_TIMEOUT 0;\nBEGIN TRY\n SELECT 1;\nEND TRY\n"), "{batch}");
    assert!(
        batch.contains(&format!("IF ERROR_NUMBER()<>1222 BEGIN {back} THROW; END;\n SET @changing=1;\nEND CATCH;"))
    );
    assert!(batch.ends_with(&format!("END CATCH;\n{back}\n")), "{batch}");
}

#[test]
fn each_text_and_each_plan_is_read_alone() {
    let batch = bodies("SELECT 0,0x03,0x05,0,-1");
    for (function, otherwise) in
        [("sys.dm_exec_sql_text(", "text_changing=1"), ("sys.dm_exec_text_query_plan(", "plan_changing=1")]
    {
        let (before, after) = batch.split_once(function).unwrap();
        assert!(before.rsplit_once("BEGIN TRY").unwrap().1.lines().count() <= 2, "{function}");
        assert!(after.split_once("END CATCH").unwrap().0.contains(otherwise), "{function}");
    }
}
