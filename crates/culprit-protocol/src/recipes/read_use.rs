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
    /// Whether it goes out while the other reads wait for a busy processor. Only for the read that says what keeps it
    /// busy, and only if it was measured on a busy server. A check of the load before the read still stops it.
    pub may_run_at_high_cpu: bool,
}

/// What a read does when its server is too busy for it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WhenBusy {
    /// Its source looks at the load first and refuses the read while that is too high.
    #[default]
    WaitsForRoom,
    /// It has waited for so long that the schedule sends it all the same. Its source still looks at the load and says
    /// what it found. The read keeps every limit that it has, and the server itself can still refuse it.
    GoesAnyway,
}

impl ReadUse {
    /// For a read whose use nobody has measured. Too little of anything stops it.
    pub const EVERYTHING: Self =
        Self { workers: true, data_reads: true, log_writes: true, memory_grants: true, may_run_at_high_cpu: false };

    pub fn adds_to(self, resource: LimitedResource) -> bool {
        match resource {
            LimitedResource::Cpu | LimitedResource::ServerMemory => true,
            LimitedResource::Workers => self.workers,
            LimitedResource::DataReads => self.data_reads,
            LimitedResource::LogWrites => self.log_writes,
            LimitedResource::MemoryGrants => self.memory_grants,
        }
    }

    /// Whether it rests with the others after one of them was refused for this.
    pub fn waits_for(self, resource: LimitedResource) -> bool {
        self.adds_to(resource) && !(self.may_run_at_high_cpu && resource == LimitedResource::Cpu)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use LimitedResource::{Cpu, DataReads, LogWrites, MemoryGrants, ServerMemory, Workers};

    #[test]
    fn a_read_adds_to_what_it_declares_and_always_to_the_processor_and_the_memory_of_its_server() {
        const NOTHING: ReadUse = ReadUse {
            workers: false,
            data_reads: false,
            log_writes: false,
            memory_grants: false,
            may_run_at_high_cpu: false,
        };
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

    #[test]
    fn a_read_that_may_run_at_high_cpu_adds_to_it_all_the_same_and_waits_for_everything_else_that_it_adds_to() {
        let every = [Cpu, ServerMemory, Workers, DataReads, LogWrites, MemoryGrants];
        let explains = ReadUse { may_run_at_high_cpu: true, ..ReadUse::EVERYTHING };
        assert!(every.into_iter().all(|resource| explains.adds_to(resource)));
        assert!(every.into_iter().all(|resource| ReadUse::EVERYTHING.waits_for(resource)));
        let waits = every.into_iter().filter(|resource| explains.waits_for(*resource));
        assert_eq!(waits.collect::<Vec<_>>(), [ServerMemory, Workers, DataReads, LogWrites, MemoryGrants]);
        assert!(!ReadUse { workers: false, ..explains }.waits_for(Workers));
    }
}
