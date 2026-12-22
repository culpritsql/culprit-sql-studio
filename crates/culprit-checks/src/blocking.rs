//! Who holds the locks everyone else waits for, decided from edges each engine has already classified.

mod focus;
#[cfg(test)]
mod made_up_engine;
mod participants;
pub(crate) use focus::focused_root;
pub(crate) use participants::with_blocking_roles;
