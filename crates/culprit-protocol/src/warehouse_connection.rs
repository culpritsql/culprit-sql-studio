//! Archive connections are read-only warehouse/recovery routes, independent of analyzed-engine connections.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseAzureProfile {
    pub name: String,
    /// Explicit CLI tenant selection, or the CLI's selected tenant when absent. No device-code fallback.
    pub tenant: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseAwsProfile {
    pub name: String,
    pub profile: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum WarehouseEndpoint {
    Adx { endpoint: String, database: String, authentication: WarehouseAzureProfile },
    Clickhouse { endpoint: String, database: String, username: String, credential_name: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum WarehouseRecovery {
    AzureBlob { account: String, container: String, prefix: String, authentication: WarehouseAzureProfile },
    S3 { bucket: String, region: String, prefix: String, expected_owner: String, authentication: WarehouseAwsProfile },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseConnectionSettings {
    pub pipeline: String,
    pub shard: String,
    pub warehouse: WarehouseEndpoint,
    pub recovery: WarehouseRecovery,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseConnectionRef {
    pub name: String,
    /// A consistency binding to one saved archive revision, never native identity or authorization by itself.
    pub revision: String,
}

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseConnectionInfo {
    pub reference: WarehouseConnectionRef,
    pub settings: WarehouseConnectionSettings,
    /// Recorded keychain persistence, not proof that the operating system will allow a later password read.
    pub password_saved: bool,
}

/// A write-only command input. Rust cannot serialize the supplied password into metadata, reports or errors.
#[derive(Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct SaveWarehouseConnection {
    pub name: String,
    pub settings: WarehouseConnectionSettings,
    #[ts(as = "Option<String>")]
    pub password: Option<culprit_model::Secret>,
}

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseAnalysisLimitations {
    pub observed_from: String,
    pub observed_until: String,
    pub reasons: Vec<String>,
}

/// The canonical incident result plus existing source-owned explanation text for a desktop reader.
#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
#[ts(rename = "WarehouseIncidentViewFields", export_to = "protocol/")]
pub struct WarehouseIncidentView<Incident> {
    pub report: crate::IncidentReadReport<
        Incident,
        crate::derived_diagnosis::DerivedDiagnosisDescription,
        crate::reports::incident_history_report::IncidentHistoryReport,
        crate::DiagnosticAncestryRole,
        culprit_model::derived_diagnosis::DerivedCatalogProvenance,
    >,
    pub analysis_limitations: Vec<WarehouseAnalysisLimitations>,
}

impl<Q, C> WarehouseIncidentView<crate::derived_diagnosis::DerivedIncident<Q, C>> {
    pub fn new(
        mut report: crate::IncidentReadReport<
            crate::derived_diagnosis::DerivedIncident<Q, C>,
            crate::derived_diagnosis::DerivedDiagnosisDescription,
            crate::reports::incident_history_report::IncidentHistoryReport,
            crate::DiagnosticAncestryRole,
            culprit_model::derived_diagnosis::DerivedCatalogProvenance,
        >,
    ) -> Self {
        let analysis_limitations = prepare_incident_report(&mut report);
        Self { report, analysis_limitations }
    }
}

pub fn prepare_incident_report<Q, C, History, Role, Catalog>(
    report: &mut crate::IncidentReadReport<
        crate::derived_diagnosis::DerivedIncident<Q, C>,
        crate::derived_diagnosis::DerivedDiagnosisDescription,
        History,
        Role,
        Catalog,
    >,
) -> Vec<WarehouseAnalysisLimitations> {
    let analysis_limitations = report
        .analyses
        .iter()
        .map(|analysis| WarehouseAnalysisLimitations {
            observed_from: analysis.description.observed_from.clone(),
            observed_until: analysis.description.observed_until.clone(),
            reasons: analysis.description.limitations(),
        })
        .collect();
    for incident in &mut report.incidents {
        for query in incident
            .affected_queries
            .iter_mut()
            .chain(&mut incident.culprit_queries)
            .chain(&mut incident.candidate_queries)
        {
            if let Some(role) = &mut query.causal_role {
                role.explanation.render();
            }
        }
    }
    analysis_limitations
}
