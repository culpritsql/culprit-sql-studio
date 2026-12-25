//! Source-independent telemetry capture and durable delivery. Credential selection belongs to the embedding runtime; capture receives authenticated sources.
mod admission;
pub mod blocking_state;
pub mod capture;
pub mod capture_binding;
pub mod capture_read;
#[doc(hidden)]
pub mod clock;
#[doc(hidden)]
pub mod collection_files;
#[doc(hidden)]
pub mod failure;
#[doc(hidden)]
pub mod journal_open;
#[doc(hidden)]
pub mod quarantine;
use culprit_admission::durable_fs;
#[doc(hidden)]
pub mod record_file;

pub mod delivery;
pub mod diagnostics;
pub mod ending;
pub mod failing;
pub mod health;
pub mod onboarding;
pub mod runs;
pub mod service;
pub mod synthesis_health;

pub mod analytical;
pub mod lifecycle;
