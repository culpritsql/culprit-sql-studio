use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct Fix {
    pub summary: String,
    pub sql: Option<String>,
    pub cost: Option<String>,
}
