use super::BTreeMap;
use crate::{AlertCategory, deterministic_dedup_key};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentIdentity {
    pub target_id: String,
    pub original_scope_id: String,
    pub original_source: String,
    pub episode_id: String,
    pub controller_version: i64,
}

impl IncidentIdentity {
    pub(crate) fn valid(&self) -> bool {
        // An empty component is a value (for example, an incident without a narrower scope).
        [&self.target_id, &self.original_scope_id, &self.original_source, &self.episode_id]
            .into_iter()
            .all(|id| !id.contains(char::is_control))
    }

    pub fn dedup_key(&self) -> String {
        deterministic_dedup_key(
            AlertCategory::Incident,
            &[
                &self.target_id,
                &self.original_scope_id,
                &self.original_source,
                &self.episode_id,
                &self.controller_version.to_string(),
            ],
        )
    }
}

// JSON object keys must be strings. Save the ordered map as (identity, record) pairs instead.
type Episodes<T> = BTreeMap<IncidentIdentity, T>;

pub(super) fn serialize<T: Serialize, S: Serializer>(episodes: &Episodes<T>, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(episodes.iter())
}

pub(super) fn deserialize<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Episodes<T>, D::Error> {
    let pairs = Vec::<(IncidentIdentity, T)>::deserialize(deserializer)?;
    let mut episodes = Episodes::new();
    for (identity, record) in pairs {
        if episodes.insert(identity, record).is_some() {
            return Err(de::Error::custom("duplicate incident identity"));
        }
    }
    Ok(episodes)
}
