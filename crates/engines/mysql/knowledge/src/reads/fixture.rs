//! What a declaration records for the tests: a server and what it answered.
use super::{
    DeclaredRecipe, TRIED,
    session::{Rec, Value},
    testing::server::{Moment, Server, Troubles},
};
use culprit_protocol::declared_reads::OnStandby;

type Row = Vec<(&'static str, Value)>;

/// A server whose answers to the read are known. Everything that the recording doesn't say itself, such as which server this
/// is, comes from the scripted [`Server`].
#[derive(Clone, Debug)]
pub struct Recording {
    pub server: Server,
    answers: Vec<(String, Vec<Row>)>,
}

impl Recording {
    /// On a primary with this release, where nothing is wrong.
    pub fn on(version: &'static str) -> Self {
        Self { server: Server { version, is_replica: false, troubles: Troubles::None }, answers: vec![] }
    }

    /// The rows that it gives to each statement with this part in it.
    pub fn says<const COLUMNS: usize>(
        mut self,
        part: impl Into<String>,
        rows: impl IntoIterator<Item = [(&'static str, Value); COLUMNS]>,
    ) -> Self {
        self.answers.push((part.into(), rows.into_iter().map(Vec::from).collect()));
        self
    }

    /// `None` if nobody has said what the server answers.
    pub fn answer(&self, sql: &str, at: Moment) -> Option<Vec<Rec>> {
        self.said(sql).or_else(|| self.server.answer(sql, at))
    }

    fn said(&self, sql: &str) -> Option<Vec<Rec>> {
        let (_, rows) = self.answers.iter().find(|(part, _)| sql.contains(part.as_str()))?;
        Some(rows.iter().map(|row| Rec::from_values(row.clone()).selected_by(sql)).collect())
    }
}

/// What some read of the table recorded for this statement. So a new read needs no answer in the scripted servers.
pub(crate) fn recorded(sql: &str) -> Option<Vec<Rec>> {
    TRIED.iter().flat_map(|read| (read.recordings)()).find_map(|recording| recording.said(sql))
}

/// A read without its type, for the tests.
pub struct Tried {
    pub id: &'static str,
    pub on_standby: OnStandby,
    pub recordings: fn() -> Vec<Recording>,
    pub saves: fn() -> serde_json::Value,
}

impl Tried {
    pub(super) const fn of<R: DeclaredRecipe>() -> Self {
        let on_standby = R::RECIPE.on_standby;
        Self { id: R::RECIPE.id.name(), on_standby, recordings: R::recordings, saves: R::saves }
    }
}
