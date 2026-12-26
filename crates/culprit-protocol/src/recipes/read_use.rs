use culprit_model::LimitedResource;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// What a read adds to while it runs, as its engine declares it. A server that has too little of a resource stops only
/// the reads that take more of it.
///
/// Every read uses the processor and the memory of its server. They have no field, so no declaration can say otherwise.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReadUse {
    pub workers: bool,
    pub data_reads: bool,
    pub log_writes: bool,
    pub memory_grants: bool,
}

impl ReadUse {
    /// For a read whose use nobody has measured. Too little of anything stops it.
    pub const EVERYTHING: Self = Self { workers: true, data_reads: true, log_writes: true, memory_grants: true };

    pub fn adds_to(self, resource: LimitedResource) -> bool {
        match resource {
            LimitedResource::Cpu | LimitedResource::ServerMemory => true,
            LimitedResource::Workers => self.workers,
            LimitedResource::DataReads => self.data_reads,
            LimitedResource::LogWrites => self.log_writes,
            LimitedResource::MemoryGrants => self.memory_grants,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use LimitedResource::{Cpu, DataReads, LogWrites, MemoryGrants, ServerMemory, Workers};

    #[test]
    fn a_read_adds_to_what_it_declares_and_always_to_the_processor_and_the_memory_of_its_server() {
        const NOTHING: ReadUse = ReadUse { workers: false, data_reads: false, log_writes: false, memory_grants: false };
        let added = |uses: ReadUse| {
            let every = [Cpu, ServerMemory, Workers, DataReads, LogWrites, MemoryGrants];
            every.into_iter().filter(|resource| uses.adds_to(*resource)).collect::<Vec<_>>()
        };
        assert_eq!(added(NOTHING), [Cpu, ServerMemory]);
        assert_eq!(added(ReadUse { workers: true, ..NOTHING }), [Cpu, ServerMemory, Workers]);
        assert_eq!(added(ReadUse { data_reads: true, ..NOTHING }), [Cpu, ServerMemory, DataReads]);
        assert_eq!(added(ReadUse { log_writes: true, ..NOTHING }), [Cpu, ServerMemory, LogWrites]);
        assert_eq!(added(ReadUse { memory_grants: true, ..NOTHING }), [Cpu, ServerMemory, MemoryGrants]);
        assert_eq!(added(ReadUse::EVERYTHING), [Cpu, ServerMemory, Workers, DataReads, LogWrites, MemoryGrants]);
    }
}
