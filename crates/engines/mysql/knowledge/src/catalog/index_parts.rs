//! The columns of an index, the way its one saved row has them.
use super::index_key_part;
use crate::label;
use culprit_model::{Counter, EngineOwners};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// One column or expression of an index.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct IndexPart {
    /// Its place in the index, from 1.
    pub ordinal: u32,
    /// Absent for an expression. Only a scan that somebody starts reads what the expression says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub column: Option<String>,
    /// Absent if the index has no order, as one for full text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub descending: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub prefix_length: Option<Counter>,
}

impl IndexPart {
    pub(super) fn is_valid(&self) -> bool {
        self.ordinal > 0 && self.column.as_deref().is_none_or(label)
    }

    /// The columns as an index names them. `None` if one of them is missing, because then nobody knows what the index
    /// covers.
    pub(super) fn keys(saved: &str, index: &str) -> Option<Vec<String>> {
        let parts = serde_json::from_str::<Vec<Self>>(saved).ok()?;
        let every = !parts.is_empty() && parts.iter().zip(1..).all(|(part, place)| part.ordinal == place);
        (every && parts.iter().all(Self::is_valid)).then(|| parts.iter().map(|part| part.key(index)).collect())
    }

    fn key(&self, index: &str) -> String {
        index_key_part(
            self.column.as_deref(),
            None,
            self.prefix_length.map(|length| length.get()),
            self.descending == Some(true),
            &format!("(expr:{index}:{})", self.ordinal),
        )
    }
}
