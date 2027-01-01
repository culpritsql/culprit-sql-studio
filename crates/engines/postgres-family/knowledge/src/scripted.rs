//! What a server answered to the statements of a read. Each engine's tests play its reads against these answers.
use culprit_protocol::text_query::Row;

/// Knows each statement by parts of its text, because a statement also has numbers in it that a test doesn't choose.
#[derive(Clone, Debug, Default)]
pub struct Answers(Vec<Answer>);

#[derive(Clone, Debug)]
struct Answer {
    parts: Vec<String>,
    rows: Vec<Row>,
}

impl Answers {
    /// These rows are for the statements that have all of the parts.
    pub fn to<Part: Into<String>>(
        mut self,
        parts: impl IntoIterator<Item = Part>,
        rows: impl IntoIterator<Item = Row>,
    ) -> Self {
        let parts: Vec<_> = parts.into_iter().map(Into::into).collect();
        assert!(!parts.is_empty(), "every statement would get this answer");
        self.0.push(Answer { parts, rows: rows.into_iter().collect() });
        self
    }

    /// The answers of `others` come after these.
    pub fn or(mut self, others: Self) -> Self {
        self.0.extend(others.0);
        self
    }

    /// The first answer that fits. `None` if nobody recorded one for this statement.
    pub fn rows(&self, sql: &str) -> Option<&[Row]> {
        let fits = |answer: &&Answer| answer.parts.iter().all(|part| sql.contains(part));
        self.0.iter().find(fits).map(|answer| answer.rows.as_slice())
    }
}

/// A row as the server sends it: a text for each column, or NULL.
pub fn row(fields: &[(&str, Option<&str>)]) -> Row {
    Row::from_fields(fields.iter().map(|(name, value)| ((*name).to_owned(), value.map(str::to_owned))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_statement_gets_the_first_answer_that_has_all_of_its_parts() {
        let of = |name: &str| [row(&[("name", Some(name))])];
        let answers = Answers::default().to(["FROM pg_class", "relkind='S'"], of("a sequence"));
        let answers = answers.or(Answers::default().to(["FROM pg_class"], of("a table")).to(["pg_locks"], []));
        let name = |sql: &str| answers.rows(sql).map(|rows| rows.first().and_then(|row| row.text("name")));
        assert_eq!(name("SELECT 1 FROM pg_class WHERE relkind='S'"), Some(Some("a sequence".into())));
        assert_eq!(name("SELECT 1 FROM pg_class WHERE relkind='r'"), Some(Some("a table".into())));
        assert_eq!(name("SELECT 1 FROM pg_locks"), Some(None), "the server has no such row");
        assert_eq!(name("SELECT 1"), None, "nobody recorded it");
    }
}
