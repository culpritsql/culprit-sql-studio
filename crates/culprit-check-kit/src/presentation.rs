//! How a front door shows a recorded observation: bounded, without a password, and with the SQL its reader may see.
//! An engine's own reports use the same words and limits as the shared ones.

pub mod activity;
pub mod entries;
pub mod few;
pub mod mask;
pub mod memory_participants;
pub mod metadata_queue;
pub mod participant;
pub mod request_labels;
pub mod retained_failures;
pub mod section;
pub mod statement;
pub mod text;
pub mod work_summary;
