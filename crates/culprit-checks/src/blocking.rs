//! Who holds the locks everyone else waits for, decided from edges each engine has already classified.

mod activity;
mod focus;
#[cfg(test)]
mod made_up_engine;
mod output;
mod participants;
mod queue;
pub use activity::from_activity;
pub(crate) use focus::focused_root;
pub use output::output_blocking;
pub(crate) use participants::with_blocking_roles;
pub use queue::metadata_queue;
