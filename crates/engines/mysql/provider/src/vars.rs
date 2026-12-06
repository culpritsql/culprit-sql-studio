//! Portable, allowlisted native variable/status reads. SHOW does not depend on performance_schema being enabled.

use std::collections::HashMap;

use crate::{read::QueryRead, rows::Rec};
use culprit_model::Result;
pub(crate) use culprit_mysql_knowledge::settings::VariableSet;

/// `(name, value)` with lower-case names; names the server doesn't know are absent.
pub(crate) async fn records<R: QueryRead>(reader: &mut R, set: VariableSet, names: &[&str]) -> Result<Vec<Rec>> {
    reader.read(&set.query(names)?, vec![], names.len() + 1).await
}

pub(crate) async fn variables<R: QueryRead>(reader: &mut R, names: &[&str]) -> Result<Vec<(String, String)>> {
    let rows = records(reader, VariableSet::Configuration, names).await?;
    culprit_mysql_knowledge::settings::decode_variables(&rows)
}

/// Numeric status counters by their documented (capitalized) names.
pub(crate) async fn status<R: QueryRead>(reader: &mut R, names: &[&str]) -> Result<HashMap<String, f64>> {
    let rows = records(reader, VariableSet::Status, names).await?;
    Ok(culprit_mysql_knowledge::settings::decode_status(&rows, names))
}
