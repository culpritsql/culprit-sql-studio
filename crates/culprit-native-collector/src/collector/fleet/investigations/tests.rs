//! Runtime tests use sealed fixture evidence; no production source or native SQL is executed.
mod chain;
mod compiler_admission;
mod current_request_work;
pub(in crate::collector::fleet::investigations) mod page_tasks;
pub(in crate::collector::fleet::investigations) mod page_writers;
mod receipts;
mod recorded;
mod request_memory;
mod runtime;
mod shared;
mod source_reads;
pub(in crate::collector::fleet::investigations) mod support;
mod broken_rules;
mod three_servers;
mod unasked;

pub(in crate::collector::fleet::investigations) mod page_task_holders;
