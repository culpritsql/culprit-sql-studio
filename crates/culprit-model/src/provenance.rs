//! Stable identity of a component that produced retained evidence.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ComponentVersion {
    pub component: String,
    pub version: Option<String>,
    pub revision: Option<String>,
}

impl ComponentVersion {
    pub fn package(component: &str, version: &str, revision: Option<&str>) -> Self {
        Self {
            component: component.into(),
            version: Some(version.into()),
            revision: revision.filter(|v| !v.trim().is_empty()).map(str::to_string),
        }
    }

    pub fn unknown(component: &str) -> Self {
        Self { component: component.into(), version: None, revision: None }
    }
}
