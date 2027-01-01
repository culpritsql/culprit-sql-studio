//! The SQL of the digests that lead a read of the counters.
//!
//! The server keeps it beside the counters, with a mark in place of each value. Most digests never lead a read, so the
//! list goes without their texts. Once it's there, it says which ones lead, and only their texts are asked for.
use super::Statement;
use crate::{
    digest_history::DigestDefinition,
    paged_capture::MysqlSnapshotRow,
    reads::{
        native::{self, statements::Layout},
        session::{Rec, Value},
    },
};
use culprit_model::{GrammarProfile, NativeQueryIdentity, Result, coverage::UnreadAnswer};
use std::time::Duration;

/// Of a longer text the server says only how long it is.
pub(super) const MAX_TEXT_BYTES: usize = 16 * 1024;
/// What one read carries. The texts of all its leading digests rarely need as much.
const MAX_SHOWN_BYTES: usize = 32 * 1024;

#[derive(Default)]
pub(super) enum DigestTexts {
    /// Nobody knows yet which digests lead.
    #[default]
    Later,
    Asked {
        leading: Vec<NativeQueryIdentity>,
        found: Vec<DigestDefinition>,
        /// Why one of them can't be read.
        unread: Option<UnreadAnswer>,
    },
    /// The counters are whole without the texts, so a failure only costs these.
    Over(Option<UnreadAnswer>),
}

impl DigestTexts {
    /// Whether there is something to ask for. A read asks once.
    pub(super) fn ask(&mut self, leading: Vec<NativeQueryIdentity>) -> bool {
        let is_first = matches!(self, Self::Later);
        if is_first {
            *self = if leading.is_empty() {
                Self::Over(None)
            } else {
                Self::Asked { leading, found: vec![], unread: None }
            };
        }
        is_first && self.are_asked_for()
    }

    pub(super) fn are_asked_for(&self) -> bool {
        matches!(self, Self::Asked { .. })
    }

    /// None if no text is asked for now.
    pub(super) fn statement(&self, layout: &Layout, database: &str) -> Option<Statement> {
        let Self::Asked { leading, .. } = self else { return None };
        let digests = leading.iter().map(|identity| Value::from(identity.query_id.as_str()));
        Some(Statement {
            sql: layout.texts_query(leading.len(), MAX_TEXT_BYTES),
            parameters: native::statements::parameters(database).into_iter().chain(digests).collect(),
            row_limit: leading.len(),
            pause: Duration::ZERO,
        })
    }

    /// The record comes with the last rows. The first digests come first, and a text that doesn't fit stays out.
    pub(super) fn record(
        &mut self,
        rows: &[Rec],
        last: bool,
        database: &str,
        grammar: &GrammarProfile,
    ) -> Result<Option<MysqlSnapshotRow>> {
        let Self::Asked { leading, found, unread } = self else { return Err(native::invalid()) };
        for row in rows {
            match native::statements::definition(row, database, MAX_TEXT_BYTES, grammar) {
                Ok(definition) => found.push(definition),
                Err(error) => *unread = Some(UnreadAnswer::because_of(&error)),
            }
        }
        if !last {
            return Ok(None);
        }
        let mut left = MAX_SHOWN_BYTES;
        let shown = leading.iter().filter_map(|identity| {
            // Somebody can have emptied the table since the list. Then the same digest began anew and is another entry.
            let at = found.iter().position(|definition| definition.identity == *identity)?;
            let definition = found.swap_remove(at);
            left = left.checked_sub(definition.sql.shown_text().map_or(0, |text| text.len()))?;
            Some(definition)
        });
        let shown: Vec<_> = shown.collect();
        Ok((!shown.is_empty()).then_some(MysqlSnapshotRow::ShownStatements(shown)))
    }

    pub(super) fn end(&mut self, result: Result<()>) {
        let unread = if let Self::Asked { unread, .. } = self { unread.take() } else { None };
        *self = Self::Over(result.err().map(|error| UnreadAnswer::because_of(&error)).or(unread));
    }

    /// Why the read has no texts.
    pub(super) fn unread(&self) -> Option<&UnreadAnswer> {
        if let Self::Over(unread) = self { unread.as_ref() } else { None }
    }
}
