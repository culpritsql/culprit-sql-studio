//! Engine-owned wire records. Native reads, admission and interpretation live in Knowledge.
pub mod admission;
pub mod cache_memory;
pub mod capacity;
pub mod catalog;
pub mod change_capture;
pub mod columnstore;
pub mod compilation;
pub mod full_text;
pub mod instance;
pub mod managed_instance;
pub mod memory;
pub mod performance;
pub mod statements;
pub mod storage;
pub mod table_memory;
pub mod task_space;
