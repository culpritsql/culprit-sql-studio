//! Asks for whom everybody waits who waits for a row, also if there are hundreds of them.
use crate::{
    lock_capture::{
        RowLockList,
        queues::{AheadOf, MAX_ROWS, decode},
    },
    reads::{
        Flavor,
        session::{QueryRead, Value},
    },
};
use culprit_model::Result;
use std::collections::BTreeMap;

/// Who is in front of each of those who were asked about, by the number that the server's list has for them.
#[derive(Default)]
pub(crate) struct Queues {
    pub ahead: BTreeMap<u64, Vec<AheadOf>>,
    /// One of the answers was full, so somebody can have more in front than it says.
    pub cut: bool,
}

impl Queues {
    /// One statement after the other until everybody who is `waiting` has an answer. If one of them fails, what the ones
    /// before it said stays. Begin with whoever waited longest: the fewest are in front.
    pub async fn read<R: QueryRead>(
        &mut self,
        reader: &mut R,
        list: RowLockList,
        flavor: Flavor,
        mut waiting: Vec<u64>,
    ) -> Result<()> {
        for asked in list.rounds() {
            if waiting.is_empty() {
                break;
            }
            // Nobody is asked about twice. Whoever isn't in the answer waits no more, or an answer has no room for them.
            let asked: Vec<_> = waiting.drain(..waiting.len().min(*asked)).collect();
            let sql = list.queues_sql(flavor, asked.len());
            let rows = reader.read(&sql, asked.into_iter().map(Value::UInt).collect(), MAX_ROWS).await?;
            self.cut |= rows.len() >= MAX_ROWS;
            self.ahead.extend(decode(&rows)?);
            waiting.retain(|waiter| !self.ahead.contains_key(waiter));
        }
        Ok(())
    }
}
