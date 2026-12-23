//! A section that is only labels and values is declared as a `GenericDecl` and needs nothing else. One that shows more
//! has a type, a text and a screen of its own, and is listed here with what labels and values can't show.
use super::super::{NativeDetail, SharedDetail};

const OWN_SCREENS: &[(&str, &str)] = &[
    ("source_acquisitions", "a list of reads, each with what its connection and its queries cost"),
    ("provider_acquisition", "belongs to one attempt to read an archive, and splits its work by reader"),
    ("wait_counters", "an agent reads each wait's reset, checked difference and contradictions by name"),
    ("statement_work", "each entry is joined to its recorded statement"),
    ("native_failures", "each entry is joined to its recorded failure"),
    ("maintenance_progress", "the command and the phase of each entry"),
    ("replication", "each entry has the condition, the scope and the source of its member"),
    ("connection_outcomes", "each value has the engine's own key, a meaning and a reset"),
    ("cleanup", "each entry is joined to what holds the cleanup back"),
    ("job_history", "the context that a comparison of two scans needs"),
    ("counter_ratios", "also shown inside the performance counters"),
    ("configured_log_rates", "to be declared"),
    ("index_configuration", "each entry sits with its index or heap, and lists its partitions"),
    ("indexed_views", "a list of reads, whose entries hold usage, columns and an index configuration"),
    ("numa_nodes", "a list of reads, each with several kinds of nodes"),
    ("runtime_fragments", "a list of reads, joined to the statement and its plan"),
    ("query_wait_fragments", "a list of reads, joined to the statement and its plan"),
    ("table_full_text", "each entry is a tag on its table"),
    ("table_temporal", "each entry is a tag on its table"),
    ("instance_resources", "schedulers, nodes and processor use, each with its own read time"),
    ("storage", "a second block that counts the files, with its own source and limits"),
    ("performance_counters", "each entry has a second level of native details, and the ratios come below"),
    ("table_memory", "a list of reads, one per table"),
    ("group_replication", "a list of reads, with the entries replication shares"),
    ("galera", "a list of reads, with the entries replication shares"),
    ("full_text_populations", "a list of reads, each with its own entries"),
    ("database_properties", "each meaning stands beside the engine's own code and description"),
    ("pool_settings", "to be declared"),
    ("managed_instance_resources", "a history of intervals with decimals, and why a value is missing"),
    ("completed_spills", "the statement of each entry"),
    ("page_server_reads", "the statement of each entry, and several measures per entry"),
    ("memory_failures", "the engine's own documents of each failure"),
    ("request_memory", "each entry is joined to its recorded request"),
    ("session_memory", "each entry is joined to its recorded session"),
    ("page_waits", "each entry is joined to its recorded request and page"),
    ("task_space", "each entry is joined to its recorded task and shows the statement"),
    ("query_compilation", "the statement of each entry, and what changed since the read before"),
    ("compiler_admission", "each entry is joined to its recorded request or gateway"),
    ("cdc", "a list of reads, each with its own entries"),
    ("change_feed", "a list of reads, each with its own entries"),
];

#[test]
fn a_section_is_labels_and_values_or_says_why_it_has_its_own_screen() {
    let listed = OWN_SCREENS.iter().map(|(id, _)| *id).collect::<Vec<_>>();
    assert_eq!(
        [SharedDetail::IDS, NativeDetail::IDS].concat(),
        listed,
        "declare a section as a `GenericDecl`, or list it with what it shows besides"
    );
}
