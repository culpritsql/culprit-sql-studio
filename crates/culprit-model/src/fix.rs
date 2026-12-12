use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
#[serde(deny_unknown_fields)]
pub struct Fix {
    pub summary: String,
    #[ts(as = "Option<String>")]
    pub sql: Option<crate::SuggestedSql>,
    pub cost: Option<String>,
}
