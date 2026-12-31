use super::*;

fn outside_literals(sql: &str) -> String {
    let mut chars = sql.chars().peekable();
    let mut output = String::new();
    let mut quoted = false;
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            if quoted && chars.peek() == Some(&'\'') {
                chars.next();
            } else {
                quoted = !quoted;
            }
        } else if !quoted {
            output.push(ch);
        }
    }
    assert!(!quoted, "every fixed native SQL literal is closed");
    output
}

#[test]
fn every_file_says_how_long_its_reads_and_writes_waited_in_a_queue_whatever_the_release() {
    for part in [database(), pool(), tempdb(), cache()] {
        assert!(part.contains(
            "vfs.io_stall_queued_read_ms AS queued_read_ms, vfs.io_stall_queued_write_ms AS queued_write_ms"
        ));
    }
    let sql = statement(Selection::Database);
    assert!(!sql.contains("SERVERPROPERTY('Product"), "every release that Culprit supports has these columns");
    let outer = outside_literals(&sql);
    assert_eq!(outer.matches("EXEC sys.sp_executesql @statement").count(), 1);
    assert!(
        !outer.contains("FROM sys.") && !outer.contains("SELECT"),
        "only one of the fixed statements reads anything"
    );
}

#[test]
fn targeted_database_cache_and_shared_tempdb_templates_are_tagged_and_compile_only_when_selected() {
    for (selection, shared) in [(Selection::Database, false), (Selection::DatabaseAndSharedTempdb, true)] {
        let sql = statement(selection);
        let outer = outside_literals(&sql);
        assert!(!outer.contains("tempdb.sys.database_files"), "Azure SQL cannot bind cross-database metadata");
        assert!(!outer.contains("sys.dm_io_virtual_file_stats"));
        assert_eq!(sql.contains("LEFT JOIN tempdb.sys.database_files"), shared);
        assert!(!sql.contains("sys.master_files"), "tempdb startup size is not its current size");
        assert!(!sql.contains("sys.dm_io_virtual_file_stats(NULL"));
        let branch = sql.find("IF @engine_edition = 5").unwrap();
        let otherwise = sql[branch..].find("ELSE").unwrap() + branch;
        let cache_call = sql.find("FROM sys.dm_io_virtual_file_stats(0, NULL)").unwrap();
        assert!(branch < cache_call && cache_call < otherwise, "only the positive Hyperscale branch compiles RBPEX");
        if shared {
            let shared_call = sql.find("FROM sys.dm_io_virtual_file_stats(2, NULL)").unwrap();
            let shared_guard = sql.find("IF @engine_edition IN (2,3,4,8) AND DB_ID() <> 2").unwrap();
            assert!(otherwise < shared_guard && shared_guard < shared_call);
            assert!(sql.contains("WHERE vfs.database_id = 2 AND DB_ID() <> 2"));
        }
        assert!(database().starts_with("SELECT /* culprit */ "));
        assert!(tempdb().starts_with("SELECT /* culprit */ "));
        assert!(cache().starts_with("SELECT /* culprit */ "));
        assert!(sql.contains("OPTION(MAXDOP 1)"));
        assert!(sql.contains("df.size AS logical_pages, df.max_size AS maximum_pages"));
        assert!(sql.contains("CAST(NULL AS int) AS logical_pages, CAST(NULL AS int) AS maximum_pages"));
    }
}
