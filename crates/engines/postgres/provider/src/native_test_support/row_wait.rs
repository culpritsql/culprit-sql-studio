//! One session has a row and another one waits for it. A test decides what the collector may see of them, and when the wait
//! is over.
use super::{LOCK_WAITED_MS, actor::Actor, case, connection_spec, owner, specification};
use crate::rows::quote_ident;
use culprit_model::Result;
use culprit_protocol::{CollectionBudget, connection::ConnectionSpec};
use futures_util::{FutureExt, future::LocalBoxFuture};
use std::{panic::AssertUnwindSafe, time::Duration};
use tokio_util::sync::CancellationToken;

const CASE_TIMEOUT: Duration = Duration::from_secs(240);

/// Whom the collector's login sees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Watcher {
    Everybody,
    /// It belongs to the role of the session that waits, and not to the role of the one that has the row. The server then
    /// shows neither what that session does nor what it ran.
    OnlyWhoWaits,
}

pub struct RowWaitFixture {
    /// How the collector logs in.
    pub specification: ConnectionSpec,
    pub cancellation: CancellationToken,
    schema: String,
    roles: Vec<String>,
    admin: Actor,
    holder: Actor,
    waiter: Actor,
    waits: bool,
    holder_runs: bool,
}

impl RowWaitFixture {
    pub async fn run(watcher: Watcher, body: for<'a> fn(&'a mut Self) -> LocalBoxFuture<'a, ()>) {
        let mut fixture = Box::new(Box::pin(Self::open(watcher)).await);
        let cancellation = fixture.cancellation.clone();
        let body = AssertUnwindSafe(Box::pin(body(&mut fixture))).catch_unwind();
        let completed = case::finish(CASE_TIMEOUT, &cancellation, body).await;
        // The end of a case cancels what is new. The cleanup is of the case itself.
        let settled = !cancellation.is_cancelled() && Box::pin(fixture.cleanup()).await;
        if let Err(panic) = completed.value {
            std::panic::resume_unwind(panic);
        }
        assert!(!completed.deadline_reached, "the case took too long; cleaned up: {settled}");
        assert!(settled, "both sessions have to end before their table goes");
    }

    async fn open(watcher: Watcher) -> Self {
        let cancellation = CancellationToken::new();
        let nonce = owner();
        let everybody = connection_spec();
        let database = everybody.database.clone().unwrap();
        specification(&database, CollectionBudget::default()).await;
        let mut admin = session(&everybody, "fixture-admin", &cancellation).await;

        let schema = format!("culprit_row_{nonce}");
        let roles = match watcher {
            Watcher::Everybody => vec![],
            Watcher::OnlyWhoWaits => {
                ["shop", "nightly", "watcher"].map(|role| format!("culprit_{role}_{nonce}")).to_vec()
            }
        };
        let password = everybody.password.as_ref().unwrap().expose_secret();
        assert!(!password.contains('\''));
        for role in &roles {
            admin.execute(&format!("CREATE ROLE {} LOGIN PASSWORD '{password}'", quote_ident(role))).await.unwrap();
        }
        let table = format!("{}.items", quote_ident(&schema));
        let create = format!(
            "CREATE SCHEMA {};CREATE TABLE {table}(id integer PRIMARY KEY,value integer NOT NULL);INSERT INTO {table} VALUES(1,0)",
            quote_ident(&schema)
        );
        admin.execute(&create).await.unwrap();
        let logs_in_as = |role: Option<&String>| {
            let mut specification = connection_spec();
            specification.user = role.cloned().or(specification.user);
            specification
        };
        if let [shop, nightly, watcher] = roles.as_slice() {
            let [shop, nightly, watcher] = [shop, nightly, watcher].map(|role| quote_ident(role));
            let grant = format!(
                "GRANT USAGE ON SCHEMA {} TO {shop},{nightly};GRANT SELECT,UPDATE ON {table} TO {shop},{nightly};GRANT {shop} TO {watcher}",
                quote_ident(&schema)
            );
            admin.execute(&grant).await.unwrap();
        }
        let waiter = session(&logs_in_as(roles.first()), "fixture-shop", &cancellation).await;
        let holder = session(&logs_in_as(roles.get(1)), "fixture-nightly", &cancellation).await;
        Self {
            specification: logs_in_as(roles.get(2)),
            cancellation,
            schema,
            roles,
            admin,
            holder,
            waiter,
            waits: false,
            holder_runs: false,
        }
    }

    pub fn holder(&self) -> &str {
        &self.holder.identity.id
    }

    /// The login of the one that has the row, if the collector's login may not see what that session does.
    pub fn hidden_login(&self) -> Option<&str> {
        self.roles.get(1).map(String::as_str)
    }

    pub fn waiter(&self) -> &str {
        &self.waiter.identity.id
    }

    fn update(&self) -> String {
        format!("UPDATE {}.items SET value=value+1 WHERE id=1", quote_ident(&self.schema))
    }

    /// Its last statement changed the row, and its transaction is still open.
    pub async fn hold_idle(&mut self) {
        self.holder.execute("BEGIN").await.unwrap();
        let sql = self.update();
        self.holder.execute(&sql).await.unwrap();
    }

    /// A statement changes the row and goes on. It is a transaction of its own, so no other statement can have taken the lock.
    pub async fn hold_while_running(&mut self) {
        self.holder.execute("SET statement_timeout='200s'").await.unwrap();
        let sql =
            format!("WITH changed AS ({} RETURNING id) SELECT id,pg_catalog.pg_sleep(180) FROM changed", self.update());
        self.holder.start_workload(sql).unwrap();
        self.holder_runs = true;
        let holder = self.holder().parse::<i32>().unwrap();
        let sleeps = "SELECT COALESCE(wait_event='PgSleep',false) FROM pg_catalog.pg_stat_activity WHERE pid=$1";
        while !self.admin.one(sleeps, &[&holder]).await.unwrap().get::<_, bool>(0) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// Returns once the server itself shows that the other session has waited for so long.
    pub async fn wait_for_the_row(&mut self, limit: Duration) {
        self.waiter.execute("SET statement_timeout='200s'").await.unwrap();
        let sql = self.update();
        self.waiter.start_workload(sql).unwrap();
        self.waits = true;
        let waiter = self.waiter().parse::<i32>().unwrap();
        loop {
            let waited = self.admin.one(LOCK_WAITED_MS, &[&waiter]).await.unwrap().get(0);
            let Some(left) = case::left_of(limit, waited) else { return };
            tokio::time::sleep(left).await;
        }
    }

    /// The holder gives the row back, and the other session goes on.
    pub async fn release(&mut self) {
        self.let_go().await.unwrap();
    }

    async fn let_go(&mut self) -> Result<()> {
        if std::mem::take(&mut self.holder_runs) {
            self.holder.cancel_and_rollback().await?;
        } else {
            self.holder.execute("ROLLBACK").await?;
        }
        if std::mem::take(&mut self.waits) {
            self.waiter.settle().await?;
        }
        Ok(())
    }

    async fn cleanup(&mut self) -> bool {
        let went_on = Box::pin(self.let_go()).await.is_ok();
        let settled = Box::pin(self.waiter.retire()).await & Box::pin(self.holder.retire()).await;
        let schema = quote_ident(&self.schema);
        let mut dropped = self.admin.execute(&format!("DROP SCHEMA {schema} CASCADE")).await.is_ok();
        for role in &self.roles {
            dropped &= self.admin.execute(&format!("DROP ROLE {}", quote_ident(role))).await.is_ok();
        }
        went_on && settled && dropped && Box::pin(self.admin.retire()).await
    }
}

async fn session(as_who: &ConnectionSpec, application: &str, cancellation: &CancellationToken) -> Actor {
    let roster = crate::DRIVER.roster();
    let engine = roster.require(&culprit_postgres_knowledge::ID).unwrap();
    let connector = crate::wire::connector(as_who, engine).unwrap();
    let marker = format!("culprit_owned_{}", owner());
    let database = as_who.database.as_ref().unwrap();
    Box::pin(Actor::open(&connector, database, &marker, application, cancellation)).await.unwrap()
}
