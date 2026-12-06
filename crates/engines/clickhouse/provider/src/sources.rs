//! Expose the declarations through the workspace's source inventory API.
use culprit_clickhouse_knowledge::reads::{DeclaredRead, READS, Tables};
use culprit_model::Source;

pub const TABLES: Source = Tables::READ.source;

pub const ALL: &[Source] = &{
    let mut sources = [TABLES; READS.len()];
    let mut index = 0;
    while index < READS.len() {
        sources[index] = READS[index].source;
        index += 1;
    }
    sources
};
