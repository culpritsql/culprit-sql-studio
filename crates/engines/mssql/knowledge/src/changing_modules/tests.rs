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

/// The guard itself, and two places that don't need it.
const FREE: [(&str, usize); 4] = [
    ("changing_modules.rs", 1),
    ("statement_texts.rs", 1),
    // It asks only for handles that aren't those of a module.
    ("request_work/lock_proof/sql.rs", 1),
    // The catalog is read in one piece. It ends cleanly and is read again later.
    ("catalog/sql.rs", 2),
];

/// These still ask past the guard. The list may only get shorter: a read of texts goes through
/// [`statement_texts`](crate::statement_texts), and a name of the current database comes from sys.objects.
const NOT_YET: [(&str, usize); 10] = [
    ("activity/reads/held/participants/payloads.rs", 1),
    ("deadlock_history/reads.rs", 4),
    ("plan_cache/reads/actual/retained.rs", 1),
    ("plan_cache/reads/cache_entry_memory/sql.rs", 1),
    ("plan_cache/reads/cached_statements.rs", 2),
    ("plan_cache/reads/cached_statements/details.rs", 2),
    ("plan_cache/reads/grants.rs", 1),
    ("plan_cache/reads/retained_definitions.rs", 1),
    ("query_store/reads/catalog_sql/definitions.rs", 4),
    ("request_work/progress/reads/sql.rs", 3),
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
    let known =
        FREE.iter().chain(&NOT_YET).map(|(name, calls)| ((*name).to_owned(), *calls)).collect::<BTreeMap<_, _>>();
    assert_eq!(found, known);
}
