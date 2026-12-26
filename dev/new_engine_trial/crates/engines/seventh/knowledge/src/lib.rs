//! One read and one fact with a customer's value in it.

use culprit_check_kit::engine_policy::EngineAnalysisPolicy;
use culprit_model::{catalog_key, coverage::Source};
use culprit_protocol::recipes::{DeclaredReads, Questions};
use culprit_protocol::scan_sources::{ArchiveSources, OptionalSources, ScanSources};

pub mod facts;
mod own_answers;
pub mod own_catalog;
pub mod own_policies;
mod own_rows;
mod own_scans;

pub use culprit_seventh_portable::ID;

pub const CACHE_FILE: &str = "seventh-cache-file";
pub const SOURCES: &[Source] =
    &[Source { name: CACHE_FILE, reads: catalog_key!("common.metric.size"), delivers: &[], needs: &[] }];
/// The one read is a file, and a file has no login.
pub const DECLARED_READS: DeclaredReads =
    DeclaredReads { sources: SOURCES, rights: |_| &[], questions: Questions::NONE };
const ARCHIVE: ArchiveSources = ArchiveSources { scan: SOURCES, independent: &[], additional: &[] };
pub const SCAN_SOURCES: ScanSources = ScanSources {
    described: SOURCES,
    archive: &ARCHIVE.names::<{ ARCHIVE.count() }>(),
    others: &[],
    retained_plans: None,
    query_history: None,
    optional: OptionalSources::NONE,
    in_app: &[],
};
pub static ANALYSIS_POLICY: EngineAnalysisPolicy =
    EngineAnalysisPolicy::default_for(culprit_seventh_portable::PROFILE.id);
