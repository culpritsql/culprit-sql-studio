//! Explicit desktop capabilities; command registration and window routing remain in run_app.
pub(crate) mod activity;
pub(crate) mod approvals;
pub(crate) mod authentication;
pub(crate) mod connections;
pub(crate) mod discovery;
pub(crate) mod editor;
pub(crate) mod files;
pub(crate) mod localization;
pub(crate) mod native_events;
mod operation_error;
pub(crate) mod plans;
mod presentation;
pub(crate) mod reports;
pub(crate) mod timeline;
pub(crate) mod updates;
pub(crate) mod workspace;

pub(crate) mod warehouses;

#[cfg(test)]
mod tests;
