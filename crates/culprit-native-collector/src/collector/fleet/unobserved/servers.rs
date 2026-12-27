//! Which server answers for each database. After a failover another one does, and no read asks the one before it any
//! more. Nothing proves that the new one took over, so the incidents of the old one can't be over with that.

use super::*;
use culprit_model::UtcInstant;

mod connection;
use connection::Reads;
pub(super) use connection::Turn;

/// Who can read a database at the time of a look.
pub(super) struct Readers {
    pub targets: BTreeSet<String>,
    pub now: Duration,
}

#[derive(Default)]
pub(super) struct Servers {
    /// By `diagnostic_checkpoint_key`.
    databases: BTreeMap<String, Answers>,
    /// By target.
    connections: BTreeMap<String, Reads>,
}

/// The servers of one database.
struct Answers {
    /// The one that answered last, and when.
    server: String,
    last: Duration,
    /// Those that answered before it, each since the first answer of another one.
    before: BTreeMap<String, Duration>,
    /// Each server that hasn't answered this collector yet, since the first answer of another one. None once their
    /// incidents have ended.
    others: Option<Duration>,
}

impl Answers {
    fn first(server: String, now: Duration) -> Self {
        Self { server, last: now, before: BTreeMap::new(), others: Some(now) }
    }

    fn heard(&mut self, server: String, now: Duration) {
        if self.server != server {
            self.before.remove(&server);
            let replaced = std::mem::replace(&mut self.server, server);
            self.before.insert(replaced, now);
        }
        self.last = now;
    }

    /// Only an answer of another server shows that this one wasn't read, so a time without any answer ends nothing.
    fn is_long(&self, since: Duration) -> bool {
        self.last.saturating_sub(since) >= UNSEEN_FOR
    }

    fn unread_since(&self, server: &str) -> Option<Duration> {
        if self.server == server {
            return None;
        }
        self.before.get(server).copied().or(self.others).filter(|since| self.is_long(*since))
    }
}

impl Servers {
    /// A read that says which server it reached was read there, also if it brought only a part. The answer to a question
    /// isn't a planned read, so it has no turn.
    pub fn answered(
        &mut self,
        (target, turn): (&str, Option<&Turn>),
        source: &CollectionDescription,
        now: Duration,
    ) -> Result<()> {
        let Some(server) = source.partition.member() else { return Ok(()) };
        let database = diagnostic_checkpoint_key(&source.target, DIAGNOSTIC_CONTROLLER_VERSION)?;
        self.reached((target, turn), database, server.telemetry_id()?, now);
        Ok(())
    }

    fn reached(&mut self, (target, turn): (&str, Option<&Turn>), database: String, server: String, now: Duration) {
        let reads = self.connections.entry(target.to_owned()).or_insert_with(|| Reads::new(now));
        reads.reached(turn, &server, now);
        match self.databases.get_mut(&database) {
            Some(answers) => answers.heard(server, now),
            None => _ = self.databases.insert(database, Answers::first(server, now)),
        }
    }

    /// No server answered this planned read.
    pub fn missed(&mut self, target: &str, turn: &Turn, now: Duration) {
        self.connections.entry(target.to_owned()).or_insert_with(|| Reads::new(now)).missed(turn, now);
    }

    /// Whether the database has a server that nobody has read for long, although another one answers.
    pub fn is_due(&self, database: &str, readers: &Readers) -> bool {
        let Some(answers) = self.databases.get(database) else { return false };
        let known = answers.before.iter().map(|(server, since)| (Some(server.as_str()), *since));
        let mut all = known.chain(answers.others.map(|since| (None, since)));
        all.any(|(server, since)| answers.is_long(since) && !readers.reach(server, &self.connections))
    }

    /// The incidents of these servers that still go on, and since when nobody has read their server.
    pub fn unread(
        &self,
        (database, readers): (&str, &Readers),
        checkpoint: &DiagnosticCheckpoint,
    ) -> Result<BTreeMap<String, UtcInstant>> {
        let mut unread = BTreeMap::new();
        let clock = culprit_collector::clock::now();
        let at = UtcInstant::from_datetime(clock)?;
        for episode in &checkpoint.episodes {
            let Some(server) = episode.scope.partition.member() else { continue };
            let Some(since) = self.unread_since((database, readers), &server.telemetry_id()?) else { continue };
            let since = UtcInstant::from_datetime(clock - readers.now.saturating_sub(since))?;
            // One that breaks a rule here stays, so that the step itself says which.
            if !matches!(episode.lose_server(&since, &at), Ok(None)) {
                unread.insert(episode.id.clone(), since);
            }
        }
        Ok(unread)
    }

    fn unread_since(&self, (database, readers): (&str, &Readers), server: &str) -> Option<Duration> {
        let since = self.databases.get(database)?.unread_since(server)?;
        (!readers.reach(Some(server), &self.connections)).then_some(since)
    }

    /// Nothing of them is left to end. A server that answers again counts anew.
    pub fn settle(&mut self, database: &str, readers: &Readers) {
        let Self { databases, connections } = self;
        let Some(answers) = databases.get_mut(database) else { return };
        let last = answers.last;
        let is_open = |server: Option<&str>, since: Duration| {
            last.saturating_sub(since) < UNSEEN_FOR || readers.reach(server, connections)
        };
        answers.before.retain(|server, since| is_open(Some(server.as_str()), *since));
        answers.others = answers.others.filter(|since| is_open(None, *since));
    }
}

impl Readers {
    /// Whether a connection still leads to this server. One that had no read yet can lead to any.
    fn reach(&self, server: Option<&str>, connections: &BTreeMap<String, Reads>) -> bool {
        let leads_there = |reads: &Reads| reads.leads_to(server, self.now);
        self.targets.iter().any(|target| connections.get(target).is_none_or(leads_there))
    }
}

#[cfg(test)]
mod tests;
