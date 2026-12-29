//! Explanations reference exact captured populations; native bucket rows remain in the evidence once.

use culprit_model::{Metric, NativeIdentity, ResetMarker, SourceOutcome, i18n::ReportText};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct RuntimeDistributionReport {
    pub sources: Vec<SourceOutcome>,
    pub title: ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<RuntimeDistributionExplanation>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct RuntimeDistributionExplanation {
    pub observation_key: String,
    pub identity: NativeIdentity,
    pub observed_at: String,
    pub reset: ResetMarker,
    pub title: String,
    pub explanation: String,
    pub metrics: Vec<Metric>,
    pub investigation: String,
    pub verify: String,
}

#[cfg(test)]
#[test]
fn runtime_distribution_report_fixes_mysql_owner() {
    use culprit_model::{EngineId, engine_owners::EngineOwners};
    assert_eq!(<RuntimeDistributionReport as EngineOwners<EngineId>>::FIXED_OWNER, Some(crate::ID));
    assert_eq!(<RuntimeDistributionExplanation as EngineOwners<EngineId>>::FIXED_OWNER, Some(crate::ID));
}

#[cfg(test)]
#[ts_rs::writer]
#[test]
fn export_bindings_reports() {
    let Some(directory) = std::env::var_os("TS_RS_EXPORT_DIR") else { return };
    let config = ts_rs::Config::from_env().with_out_dir(directory);
    RuntimeDistributionExplanation::export(&config).unwrap();
    RuntimeDistributionReport::export(&config).unwrap();
}
