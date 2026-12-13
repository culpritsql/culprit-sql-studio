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

    /// A native cost measurement identifies one build, including the revision used by private builds.
    pub fn identifies_build(&self) -> bool {
        let identified = |value: &str| crate::ids::valid_evidence_key(value) && !value.trim().is_empty();
        identified(&self.component)
            && self.version.as_deref().is_some_and(identified)
            && self.revision.as_deref().is_some_and(identified)
    }

    pub fn unknown(component: &str) -> Self {
        Self { component: component.into(), version: None, revision: None }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_qualification_needs_a_complete_build_identity() {
        let known = ComponentVersion::package("reader", "1.2", Some("revision"));
        assert!(known.identifies_build());
        assert!(!ComponentVersion::unknown("reader").identifies_build());
        for bad in ["", "  ", "rev\n2", &"x".repeat(513)] {
            assert!(!ComponentVersion { component: bad.into(), ..known.clone() }.identifies_build());
            assert!(!ComponentVersion { version: Some(bad.into()), ..known.clone() }.identifies_build());
            assert!(!ComponentVersion { revision: Some(bad.into()), ..known.clone() }.identifies_build());
        }
    }
}
