//! Rows whose owner is easy to misread in the server's lists. A row that somebody inserted has no lock in them before
//! somebody else waits for it. A transaction that was prepared for a two-phase commit has no session any more.
use super::*;

/// What the transaction did to the row that others wait for.
pub enum LeftRow {
    Changed,
    Inserted,
}

impl BlockingFixture {
    /// An idle session inserted a row that so many others wait for.
    pub async fn prepare_inserted_row(&mut self, waiters: usize) {
        self.prepare_instruments().await;
        self.prepare_table().await.unwrap();
        self.holder.execute(&format!("INSERT INTO `{}` VALUES(2,0)", self.table)).await.unwrap();
        for _ in 1..waiters {
            self.crowd.push(Box::pin(Actor::open(&self.connector, &self.owner, "crowd")).await.unwrap());
        }
        self.wait_for_row(2);
    }

    /// A client prepared its transaction for a two-phase commit and left. Two others wait for its row. Gives back the name of
    /// that transaction. The holder of the other cases has a transaction open as well, without the row.
    pub async fn prepare_left_transaction(&mut self, row: LeftRow) -> String {
        self.prepare_instruments().await;
        self.prepare_table().await.unwrap();
        let name = format!("order-{}", &self.owner[..8]);
        let (id, sql) = match row {
            LeftRow::Changed => (1, self.row_update()),
            LeftRow::Inserted => (2, format!("INSERT INTO `{}` VALUES(2,0)", self.table)),
        };
        let mut client = Box::pin(Actor::open(&self.connector, &self.owner, "client")).await.unwrap();
        client.execute(&format!("XA START '{name}'")).await.unwrap();
        client.execute(&sql).await.unwrap();
        client.execute(&format!("XA END '{name}'")).await.unwrap();
        self.prepared = Some(name.clone());
        client.execute(&format!("XA PREPARE '{name}'")).await.unwrap();
        client.leave().await.unwrap();
        self.crowd.push(Box::pin(Actor::open(&self.connector, &self.owner, "crowd")).await.unwrap());
        self.wait_for_row(id);
        name
    }

    /// Whoever waits, beginning with the first.
    pub fn waiter_ids(&self) -> Vec<u32> {
        std::iter::once(&self.waiter).chain(&self.crowd).map(|waiting| waiting.id).collect()
    }

    fn wait_for_row(&mut self, id: u32) {
        let waiters = 1 + self.crowd.len();
        self.oracle = format!(
            "SELECT IF(COUNT(*)={waiters},1,0),COALESCE(MIN(TIMESTAMPDIFF(SECOND,trx_wait_started,NOW())),0) FROM information_schema.INNODB_TRX WHERE trx_state='LOCK WAIT'"
        );
        for waiting in std::iter::once(&mut self.waiter).chain(&mut self.crowd) {
            let sql = format!("UPDATE `{}` SET value=value+1 WHERE id={id}", self.table);
            waiting.start_workload(sql).unwrap();
        }
    }

    pub(super) async fn end_prepared(&mut self) -> Result<()> {
        let Some(name) = &self.prepared else { return Ok(()) };
        self.admin.execute(&format!("XA ROLLBACK '{name}'")).await?;
        self.prepared = None;
        Ok(())
    }
}
