//! Driver fixtures exercise the declared reader using the same scripted native session as the wire tests.
use culprit_model::{NativeIdentity, snapshot_options::SnapshotOptions};
use culprit_mssql_knowledge::scan::fixtures::acquire;
use culprit_protocol::{CollectionStop, SourceShutdown};
mod acquisition_tests;
mod tests;
