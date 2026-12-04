use super::*;

impl crate::facts::MysqlFact {
    pub(crate) fn failure_context(&self) -> Option<(u32, DefinitionPayload, Option<ActivityClient>)> {
        Some(match self {
            crate::facts::MysqlFact::MysqlErrorLog(row) => {
                (row.position, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }, None)
            }
            _ => return None,
        })
    }
}
