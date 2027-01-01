use super::*;

#[test]
fn a_statement_needs_the_rights_of_the_views_that_it_names() {
    for (sql, rights) in [
        ("SELECT * FROM pg_stat_activity", vec![ALL_STATS]),
        ("SELECT * FROM pg_shmem_allocations", vec![ALL_STATS]),
        ("SELECT * FROM pg_sequences", vec![SEQUENCES]),
        ("SELECT * FROM pg_stat_io", vec![OPEN]),
        // An entry with `_` at its end stands for every name that goes on after it.
        ("SELECT * FROM pg_stat_progress_vacuum", vec![ALL_STATS]),
        ("SELECT pg_stat_get_last_vacuum_time(oid) FROM pg_class", vec![OPEN]),
        // A name ends where a character comes that no name has.
        ("SELECT * FROM pg_catalog.pg_stats", vec![TABLES]),
        ("SELECT (pg_stat_get_activity(1)).pid", vec![ALL_STATS]),
        ("SELECT * FROM pg_stat_activity,pg_stat_io JOIN pg_stats", vec![ALL_STATS, OPEN, TABLES]),
        ("SELECT culprit.read_log(name, 0, 1) FROM pg_catalog.pg_ls_logdir()", vec![READS_LOG, LISTS_LOG]),
        ("SELECT pg_catalog.pg_read_binary_file('postgresql.json')", vec![READS_LOG]),
        // Nothing here is a view that has to be sorted.
        ("SELECT now(), stat FROM pg_class", vec![]),
        ("SELECT * FROM pg_shmem_allocations_numa, my_pg_sequences", vec![]),
        ("SELECT to_regclass('pg_stat_activity')", vec![]),
    ] {
        assert_eq!(of_statement(sql), Ok(rights), "{sql}");
    }
}

#[test]
fn a_view_of_the_statistics_that_nobody_sorted_is_named() {
    for name in ["pg_stat_activities", "pg_stat_io_2", "pg_stat_progress", "pg_statistic", "pg_stats_ext"] {
        assert_eq!(of_statement(&format!("SELECT * FROM {name}")), Err(name.to_owned()));
    }
}
