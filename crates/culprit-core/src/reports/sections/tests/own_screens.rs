//! A section that is only labels and values is declared as a `GenericDecl` and needs nothing else. One that shows more
//! has a type, a text and a screen of its own, and is listed here with what labels and values can't show.
use super::super::NativeDetail;

const OWN_SCREENS: &[(&str, &str)] = &[
    ("counter_ratios", "to be declared"),
    ("configured_log_rates", "to be declared"),
    ("index_configuration", "a bounded history of reads per table, with nested partitions"),
    ("indexed_views", "a bounded history of reads per table, with nested columns"),
    ("numa_nodes", "a bounded history of reads, with nested nodes"),
    ("runtime_fragments", "links to the statement and its plan"),
    ("query_wait_fragments", "links to the statement and its plan"),
    ("table_full_text", "sits with its table"),
    ("table_temporal", "sits with its table"),
    ("instance_resources", "charts of the instance's own history"),
    ("storage", "nested volumes, files and filegroups"),
    ("performance_counters", "a list of reads, each with its counters"),
    ("memory_clerks", "to be declared"),
    ("tempdb_metadata_memory", "to be declared"),
    ("table_memory", "a bounded history of reads per table"),
    ("group_replication", "the shared replication entries"),
    ("galera", "the shared replication entries"),
    ("full_text_populations", "to be declared"),
    ("database_properties", "to be declared"),
    ("pool_settings", "to be declared"),
    ("managed_instance_resources", "to be declared"),
    ("completed_spills", "links to the statement"),
    ("page_server_reads", "links to the statement"),
    ("memory_failures", "links to the failed statement"),
    ("request_memory", "links to the request and its statement"),
    ("session_memory", "links to the session"),
    ("page_waits", "links to the waiting requests"),
    ("task_space", "links to the requests that hold the space"),
    ("query_compilation", "links to the statement"),
    ("compiler_admission", "links to the waiting requests"),
    ("cdc", "a bounded history of reads"),
    ("change_feed", "a bounded history of reads"),
];

#[test]
fn a_section_is_labels_and_values_or_says_why_it_has_its_own_screen() {
    let listed = OWN_SCREENS.iter().map(|(id, _)| *id).collect::<Vec<_>>();
    assert_eq!(
        NativeDetail::IDS,
        listed,
        "declare a section as a `GenericDecl`, or list it with what it shows besides"
    );
}
