use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum MeasurementScope {
    Database,
    Pool,
    Node,
    Cluster,
    Server,
    Session,
    File,
    Unknown,
}
