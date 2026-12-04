use super::*;
pub(super) mod timescale;

impl crate::facts::PostgresFact {
    pub(crate) fn failure_context(&self) -> Option<(u32, DefinitionPayload, Option<ActivityClient>)> {
        Some(match self {
            crate::facts::PostgresFact::PostgresLog(row) => (row.position, row.statement.clone(), None),
            _ => return None,
        })
    }
}
