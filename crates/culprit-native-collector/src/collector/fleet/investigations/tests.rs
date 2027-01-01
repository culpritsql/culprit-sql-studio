//! Runtime tests use sealed fixture evidence; no production source or native SQL is executed.
mod broken_rules;
mod chain;
mod compiler_admission;
mod crowded;
mod current_request_work;
mod every_question;
mod no_route;
mod opened_answers;
pub(in crate::collector::fleet::investigations) mod page_tasks;
pub(in crate::collector::fleet::investigations) mod page_writers;
mod public_copies;
mod receipts;
mod recorded;
mod request_memory;
mod runtime;
mod shared;
mod source_reads;
pub(in crate::collector::fleet::investigations) mod support;
mod three_servers;
mod unasked;
mod unobserved;
mod unusable;

pub(in crate::collector::fleet::investigations) mod page_task_holders;
