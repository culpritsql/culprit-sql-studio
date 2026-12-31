//! Which statements had the most of a node, asked only while the node is in a trouble that they can be named for.
use culprit_model::Result;

use super::{
    CapturedRows, Effort, Identity, NodeStatementRow, Read, Session, Window, decode_response, invalid_response,
    query_log::whole_texts,
};
use crate::evidence::{ClickHouseNodeStatement, ClickHouseObservation, NODE_WORK_MINUTES};

/// Which of the two reads a statement comes from.
pub(super) type NodeWorkRow = fn(ClickHouseNodeStatement) -> ClickHouseObservation;

impl Read {
    pub(super) async fn capture_work(
        &self,
        session: &impl Session,
        owner: &Identity,
        limit: u32,
        effort: &mut Effort,
        observed: NodeWorkRow,
    ) -> Result<CapturedRows> {
        let wanted = Window::ending(owner.clock()?, NODE_WORK_MINUTES)?;
        let parameters = |window: &Window| {
            let mut parameters = window.parameters(limit.min(self.row_limit));
            parameters.extend(whole_texts());
            parameters
        };
        let (answer, window) = effort.read(session, self, &wanted, parameters).await?;
        let rows = decode_response::<NodeStatementRow>(&answer)?;
        if rows.iter().any(|row| row.node != owner.node) {
            return Err(invalid_response());
        }
        let rows = rows.into_iter().map(|row| Ok(observed(row.statement()?))).collect::<Result<_>>()?;
        Ok(CapturedRows { unread_log: window.unread_of(&wanted), ..CapturedRows::new(rows, None) })
    }
}
