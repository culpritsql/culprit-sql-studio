//! The statement that `pg_stat_activity` shows for a session. The server keeps only its beginning, as many bytes as
//! `track_activity_query_size` says, and doesn't mark a text that it has cut.
//!
//! https://www.postgresql.org/docs/current/runtime-config-statistics.html
use super::{activity::optional_counter, statements::NativeStatementText};
use culprit_model::Result;
use culprit_protocol::{CollectionStop, NativeRow};

/// The columns that one read gives a text.
pub struct TextColumns {
    pub text: &'static str,
    pub bytes: &'static str,
    pub cut: &'static str,
}

/// The server uses one byte of its room for the end of the text, and leaves out a character of up to four bytes that
/// doesn't fit. So a cut text is at most four bytes shorter than the room. A whole one of that length counts as cut too.
/// PostgreSQL 14 and 18 kept 1,023 bytes of plain letters, 1,022 of `é` and 1,020 of an emoji in a room of 1,024.
///
/// Before version 16, `pg_size_bytes` can't read a size such as `1500B`.
const SHORTEST_CUT_TEXT: &str = r"(pg_catalog.pg_size_bytes(pg_catalog.regexp_replace(pg_catalog.current_setting('track_activity_query_size'),'^([0-9]+)B$','\1'))-4)";

impl TextColumns {
    /// Of the sessions `a`, those for which `asked` is true send their text if it has at most `max_bytes`.
    pub fn select(&self, asked: &str, max_bytes: usize) -> String {
        const BYTES: &str = "pg_catalog.octet_length(a.query)";
        let Self { text, bytes, cut } = self;
        format!(
            "CASE WHEN {asked} AND {BYTES}<={max_bytes} THEN a.query END AS {text},
             CASE WHEN {asked} THEN {BYTES}::text END AS {bytes},
             CASE WHEN {asked} THEN ({BYTES}>={SHORTEST_CUT_TEXT})::text END AS {cut}"
        )
    }

    /// `None` if the read didn't ask this session, or if the server has no text for it.
    pub fn read(&self, row: &impl NativeRow, max_bytes: usize) -> Result<Option<NativeStatementText>> {
        let Some(bytes) = optional_counter(row, self.bytes)? else { return Ok(None) };
        let cut = match row.value(self.cut).flatten() {
            Some("true") => true,
            Some("false") => false,
            _ => return Err(CollectionStop::InvalidPage.error()),
        };
        let text = row.value(self.text).flatten().map(str::to_owned);
        Ok(Some(NativeStatementText::definition(text, Some(bytes), max_bytes)?.with_cut(cut)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
    use std::collections::BTreeMap;

    const COLUMNS: TextColumns = TextColumns { text: "sql", bytes: "sql_bytes", cut: "sql_cut" };

    struct Row<'a>(BTreeMap<&'static str, Option<&'a str>>);

    impl NativeRow for Row<'_> {
        fn value(&self, name: &str) -> Option<Option<&str>> {
            self.0.get(name).copied()
        }
    }

    fn read(
        text: Option<&'static str>,
        bytes: Option<&'static str>,
        cut: Option<&'static str>,
    ) -> Result<Option<DefinitionPayload>> {
        let row = Row([("sql", text), ("sql_bytes", bytes), ("sql_cut", cut)].into());
        let grammar = culprit_yugabyte_portable::PROFILE.grammar();
        Ok(COLUMNS.read(&row, 40)?.map(|text| text.payload(grammar)))
    }

    #[test]
    fn a_text_says_whether_the_server_had_room_for_all_of_it() {
        const BEGINNING: Option<&str> = Some("SELECT total FROM invo");
        for (cut, expected) in [("true", true), ("false", false)] {
            let text = read(BEGINNING, Some("22"), Some(cut)).unwrap().unwrap();
            assert!(text.is_available());
            assert_eq!(text.is_cut(), expected);
        }
        for unknown in [None, Some("maybe")] {
            assert!(read(BEGINNING, Some("22"), unknown).is_err(), "nobody may take it for whole");
        }
        assert_eq!(read(None, None, None).unwrap(), None, "nobody asked for it");
        let too_long = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized };
        assert_eq!(read(None, Some("41"), Some("true")).unwrap(), Some(too_long));
    }

    /// The end of the room can be anywhere, so also between the quotes of a value.
    #[test]
    fn a_value_that_the_server_has_cut_stays_hidden() {
        const HIDDEN: &str = "Berta";
        for start in ["'", "E'", "U&'", "B'", "$$", "$tag$", "'It''s ", "4711, '", "/* ", "-- "] {
            let text = format!("SELECT total FROM orders WHERE customer = {start}{HIDDEN}");
            let bytes = text.len().to_string();
            let row =
                Row([("sql", Some(text.as_str())), ("sql_bytes", Some(bytes.as_str())), ("sql_cut", Some("true"))]
                    .into());
            let payload =
                COLUMNS.read(&row, 100).unwrap().unwrap().payload(culprit_yugabyte_portable::PROFILE.grammar());
            let shown = payload.shown_text().unwrap();
            assert!(shown.starts_with("SELECT total FROM orders"), "the beginning says which statement it is: {shown}");
            assert!(!shown.contains(HIDDEN) && !shown.contains("4711"), "{start}: {shown}");
            assert!(shown.ends_with('…') && !shown.ends_with("……"), "{start}: {shown}");
        }
    }

    /// Without the name after it, a dot makes the whole text look like something else.
    #[test]
    fn a_text_that_the_server_has_cut_within_a_name_keeps_its_beginning() {
        for end in ["orders.", "orders.cust", "orders"] {
            let text = format!("SELECT orders.total, {end}");
            let bytes = text.len().to_string();
            let row =
                Row([("sql", Some(text.as_str())), ("sql_bytes", Some(bytes.as_str())), ("sql_cut", Some("true"))]
                    .into());
            let text = COLUMNS.read(&row, 100).unwrap().unwrap().payload(culprit_yugabyte_portable::PROFILE.grammar());
            assert_eq!(text.shown_text().unwrap(), "SELECT orders.total, …", "{end}");
        }
    }

    #[test]
    fn a_session_sends_its_text_only_if_it_is_asked() {
        let sql = COLUMNS.select("a.state='active'", 40);
        assert_eq!(sql.matches("CASE WHEN a.state='active'").count(), 3, "{sql}");
        assert!(sql.contains("<=40 THEN a.query END AS sql,"), "{sql}");
        assert_eq!(sql.matches("a.query END").count(), 1, "{sql}");
        assert!(sql.contains(r"'^([0-9]+)B$','\1'))-4))::text END AS sql_cut"), "{sql}");
    }

    #[test]
    fn a_cut_statement_is_no_known_template_of_the_collector() {
        let grammar = culprit_yugabyte_portable::PROFILE.grammar();
        let template = culprit_model::plan::digest(b"SELECT 1");
        let text = format!("SELECT 1 /* culprit:monitor */ /* culprit:template:{template} */ /* culprit */");
        let own = || NativeStatementText::Present { text: text.clone(), cut: false };
        let (origin, template) = own().origin(grammar);
        assert!(origin.is_culprit() && template.is_some());
        let (cut_origin, cut_template) = own().with_cut(true).origin(grammar);
        assert_eq!((cut_origin, cut_template), (origin, None));
    }
}
