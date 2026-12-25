//! Host registrations for admitted analysis policies and native evidence.

use culprit_model::key;

// List only the policies the engine implements itself. Shared implementations
// and policies constructed for each request use explicit methods.
macro_rules! provide_policies {
    ($($selector:ident: $policy:ident),+ $(,)?) => {
        $(
            fn $selector(&self) -> &dyn $crate::engines::$policy {
                self
            }
        )+
    };
}
use provide_policies;

/// What this engine has nothing of its own for. Shared code then treats it like an engine Culprit has no code for.
macro_rules! decline_policies {
    ($($selector:ident: $policy:ident),+ $(,)?) => {
        $(
            fn $selector(&self) -> &dyn $crate::engines::$policy {
                &$crate::engines::native::Portable
            }
        )+
    };
}
use decline_policies;

/// The answer of an engine for its saved captures. Its name is the one in Core's unions of facts and datasets.
macro_rules! saved_captures {
    ($engine:ident, $facts:ty) => {
        saved_captures!(@answer $engine, $facts, |_| None, |_| None);
    };
    ($engine:ident, $facts:ty, datasets) => {
        saved_captures!(@answer $engine, $facts, |dataset| {
            if let crate::telemetry::NativeDataset::$engine(own) = dataset { Some(own) } else { None }
        }, |question| {
            if let crate::telemetry::SourceReadQuestion::$engine(own) = question { Some(own) } else { None }
        });
    };
    (@answer $engine:ident, $facts:ty, $dataset:expr, $question:expr) => {
        fn saved_captures(&self) -> &'static dyn crate::retained_synthesis::collected_evidence::own::SavedCaptures {
            const CAPTURES: &crate::retained_synthesis::collected_evidence::own::Host<$facts> =
                &crate::retained_synthesis::collected_evidence::own::Host {
                    fact: |fact| if let crate::facts::EngineFact::$engine(own) = fact { Some(own) } else { None },
                    dataset: $dataset,
                    question: $question,
                };
            CAPTURES
        }
    };
}

pub(crate) mod clickhouse;
pub(crate) use clickhouse::CLICKHOUSE_OPERATIONAL_READ;
mod inputs;
#[cfg(test)]
mod lookup_observer;
pub(crate) mod mssql;
pub(crate) mod mysql;
mod native;
pub(crate) mod place;
pub(crate) mod postgres;
mod postgres_family;
pub(crate) mod sqlite;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod value_admission_tests;
pub(crate) mod yugabyte;

pub(crate) use culprit_portable_roster::PlanView;
pub use inputs::{ResolvedReport, ResolvedSnapshot};
pub use native::{
    CommitLogIncreases, DigestEventComparer, NativeCachedPlans, NativeCatalogPolicy, NativeCensus, NativeCheckEvidence,
    NativeChecks, NativeCleanup, NativeCommitPipeline, NativeDiagnosticInputs, NativeDigest, NativeDigestIndexes,
    NativeEngineSpec, NativeHistory, NativeIncidentReports, NativeOperationalPublication, NativeOperationalReports,
    NativePageSummarizer, NativePressure, NativeQueryHistory, NativeReplication, NativeRequests,
    NativeRetainedSettings, NativeSamples, NativeScan, NativeSections, NativeSettings, NativeSnapshotRedaction,
    NativeSourceScope, NativeSourceVocabulary, NativeStatementCounters, PreparedSettings, QualifiedDiagnosticInput,
    ReplicationDetails, RetainedJobContext, RetainedStatements, SharingGap, native_spec,
};
pub(crate) use native::{native_spec_for_id, recorded_capability_label};

/// Native projection for a plain snapshot that does not carry a settings-format header.
pub type PlainSettingProjection =
    fn(&culprit_protocol::settings::SettingObservation) -> Option<culprit_model::catalog::Setting>;

/// Open registry of built-in engine plan-analysis and brief policies. Callers with out-of-tree engines
/// can extend this set with [`culprit_check_kit::engine_policy::AnalysisPolicies::with_entry`] or build their own.
pub fn builtin_analysis_policies() -> &'static culprit_check_kit::engine_policy::AnalysisPolicies {
    native::analysis_policies()
}

pub(crate) mod admission_ids {
    pub(crate) use culprit_portable_roster::engine_ids::CLICKHOUSE;
    pub(crate) use culprit_portable_roster::engine_ids::{MSSQL, MYSQL, POSTGRES, YUGABYTE};
}

/// Native presentations receive the snapshot, its measurements and findings together.
/// Core constructs this input only from the report's admitted engine.
#[non_exhaustive]
pub struct OperationalDashboard<'a> {
    pub source: &'a crate::ResolvedSnapshot<'a>,
    pub readings: culprit_checks::views::dashboard::evidence::DashboardReadings<'a>,
    pub findings: culprit_checks::views::dashboard::evidence::DashboardFindings<'a>,
}
