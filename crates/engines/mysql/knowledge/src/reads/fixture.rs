//! What a declaration records for the tests: a server and what it answered.
use super::{
    DeclaredRecipe, TRIED,
    session::{Rec, Value},
    testing::server::{Moment, Server, Troubles},
};
use culprit_protocol::declared_reads::OnStandby;
use std::sync::LazyLock;

type Row = Vec<(String, Value)>;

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
        Server { version, is_replica: false, troubles: Troubles::None }.into()
    }

    /// The same, but it has the trouble that opens this kind of incident. A read that only an incident asks for needs one.
    pub fn in_trouble(version: &'static str, kind: &'static str) -> Self {
        Server { version, is_replica: false, troubles: Troubles::One(kind) }.into()
    }

    /// The same answers from both products.
    pub fn of_both(answers: impl Fn(Self) -> Self) -> Vec<Self> {
        ["8.4.6", "11.8.9-MariaDB"].map(|version| answers(Self::on(version))).into()
    }

    /// The rows that it gives to each statement with this part in it. Their `observed_at` is always the server's own time.
    /// A column that only some of the rows have is `NULL` in the others, as in a `UNION`.
    pub fn says<const COLUMNS: usize>(
        self,
        part: impl Into<String>,
        rows: impl IntoIterator<Item = [(&'static str, Value); COLUMNS]>,
    ) -> Self {
        self.gives(part, rows.into_iter().map(|row| Rec::from_values(row.into())))
    }

    /// The same with rows that other tests have too.
    pub fn gives(mut self, part: impl Into<String>, rows: impl IntoIterator<Item = Rec>) -> Self {
        let rows: Vec<Rec> = rows.into_iter().collect();
        let mut columns: Row = vec![];
        for (column, _) in rows.iter().flat_map(Rec::cells) {
            if !columns.iter().any(|(known, _)| known == column) {
                columns.push((column.to_owned(), Value::Null));
            }
        }
        let of_row = |row: &Rec| {
            let value = |column: &String| row.cells().find(|(name, _)| name == column).map(|(_, value)| value.clone());
            columns.iter().map(|(column, none)| (column.clone(), value(column).unwrap_or(none.clone()))).collect()
        };
        self.answers.push((part.into(), rows.iter().map(of_row).collect()));
        self
    }

    /// The same server without a row for the read.
    pub fn without_rows(mut self) -> Self {
        self.answers.iter_mut().for_each(|(_, rows)| rows.clear());
        self
    }

    /// Whether the read itself sends this statement.
    pub fn is_of_its_read(&self, sql: &str) -> bool {
        self.answers.iter().any(|(part, _)| sql.contains(part.as_str()))
    }

    /// `None` if nobody has said what the server answers.
    pub fn answer(&self, sql: &str, at: Moment) -> Option<Vec<Rec>> {
        self.said(sql, &at.text()).or_else(|| self.server.answer(sql, at))
    }

    fn said(&self, sql: &str, now: &str) -> Option<Vec<Rec>> {
        let (_, rows) = self.answers.iter().find(|(part, _)| sql.contains(part.as_str()))?;
        let row = |cells: &Row| {
            let own = |(column, value): &(String, Value)| match (column.as_str(), value) {
                (_, Value::Null) => Value::Null,
                ("observed_at", _) => now.into(),
                _ => value.clone(),
            };
            Rec::from_values(cells.iter().map(|cell| (cell.0.as_str(), own(cell))).collect()).selected_by(sql)
        };
        Some(rows.iter().map(row).collect())
    }
}

impl From<Server> for Recording {
    fn from(server: Server) -> Self {
        Self { server, answers: vec![] }
    }
}

/// What some read of the table recorded for this statement. So a new read needs no answer in the scripted servers.
pub(crate) fn recorded(sql: &str, now: &str) -> Option<Vec<Rec>> {
    static RECORDINGS: LazyLock<Vec<Recording>> =
        LazyLock::new(|| TRIED.iter().flat_map(|read| (read.recordings)()).collect());
    RECORDINGS.iter().find_map(|recording| recording.said(sql, now))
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
