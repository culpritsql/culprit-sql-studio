//! The declared source order drives both SQL dispatch and final coverage.
//! A statement is issued once, even when its native result spans several batches.
use super::{MysqlSnapshotRow, PagedRead, Recipe, Statement};
use crate::reads::{
    native::{self, metadata::Metadata},
    session::{Rec, ended_at_time_limit, statement_limit},
};
use culprit_model::{Error, GrammarProfile, Result, SourceFailure};
use culprit_protocol::{SnapshotRecord, SnapshotScope};
use std::{collections::VecDeque, time::Duration};

pub(super) struct NativeStreams {
    pending: VecDeque<Recipe>,
    current: Option<Recipe>,
    /// The current statement has delivered rows.
    has_rows: bool,
    /// How long the server works on one statement.
    limit: Duration,
    scopes: Vec<SnapshotScope>,
}
impl NativeStreams {
    fn new(recipes: &[Recipe], meta: &Metadata, limit: Duration) -> Self {
        let mut pending = VecDeque::new();
        let scopes = recipes
            .iter()
            .map(|&recipe| {
                let scope = recipe.scope(meta);
                if matches!(scope, SnapshotScope::Available { .. }) {
                    pending.push_back(recipe);
                }
                scope
            })
            .collect();
        Self { pending, current: None, has_rows: false, limit, scopes }
    }

    fn active(&self) -> Result<Recipe> {
        self.current.ok_or_else(native::invalid)
    }

    /// Why this one source has no rows. Any other error ends the whole read.
    fn unread(&self, recipe: Recipe, error: Error) -> Result<SourceFailure> {
        if recipe.accepts_partial(error.code) {
            Ok(SourceFailure::of(&error, recipe.rights()))
        } else if recipe.can_be_too_slow() && !self.has_rows && ended_at_time_limit(&error) {
            Ok(SourceFailure::not_in_time(self.limit))
        } else {
            Err(error)
        }
    }

    fn finish(&mut self, result: Result<()>) -> Result<bool> {
        let recipe = self.active()?;
        if let Err(error) = result {
            let failure = self.unread(recipe, error)?;
            let scope =
                self.scopes.iter_mut().find(|scope| scope.source() == recipe.source()).ok_or_else(native::invalid)?;
            *scope = SnapshotScope::Unavailable { source: recipe.source().into(), failure };
        }
        self.current = None;
        Ok(self.pending.is_empty())
    }
}

impl PagedRead {
    pub fn begin(&mut self) -> Result<()> {
        if self.streams.is_some() {
            return Err(native::invalid());
        }
        self.streams = Some(NativeStreams::new(&self.declared, self.metadata()?, statement_limit(&self.budget)));
        Ok(())
    }

    fn streams_mut(&mut self) -> Result<&mut NativeStreams> {
        self.streams.as_mut().ok_or_else(native::invalid)
    }

    /// None means the driver must continue polling the already opened result.
    pub fn next_statement(&mut self) -> Result<Option<Statement>> {
        let streams = self.streams_mut()?;
        if streams.current.is_some() {
            return Ok(None);
        }
        let recipe = streams.pending.pop_front().ok_or_else(native::invalid)?;
        (streams.current, streams.has_rows) = (Some(recipe), false);
        self.statement(recipe).map(Some)
    }

    /// The records of these rows. `last` says that no more rows of this statement follow.
    pub fn decode(
        &mut self,
        rows: &[Rec],
        last: bool,
        grammar: &GrammarProfile,
    ) -> Result<Vec<SnapshotRecord<MysqlSnapshotRow>>> {
        let streams = self.streams.as_mut().ok_or_else(native::invalid)?;
        streams.has_rows |= !rows.is_empty();
        let recipe = streams.active()?;
        let meta = self.metadata.as_ref().ok_or_else(native::invalid)?;
        if recipe.reads_digests() {
            self.digests.as_mut().ok_or_else(native::invalid)?.count(rows)?;
        }
        if let (Recipe::Catalog(_), None, Some(row)) = (recipe, self.all_rows, rows.first()) {
            self.all_rows = crate::catalog::all_rows(row)?;
        }
        let records = if recipe == Recipe::Statements {
            let (layout, read) = self.layout.as_ref().zip(self.digests.as_mut()).ok_or_else(native::invalid)?;
            read.counters(rows, last, layout, &meta.connection.database_name)?
        } else {
            rows.iter().map(|row| recipe.decode(row, meta, &self.budget, grammar)).collect::<Result<_>>()?
        };
        let complete_scope = recipe.complete_scope(meta);
        let record = |record| SnapshotRecord { source: recipe.source().into(), record, complete_scope };
        Ok(records.into_iter().map(record).collect())
    }

    /// A permission refusal or a time limit can leave a source unavailable only where its declaration allows it.
    pub fn finish_stream(&mut self, result: Result<()>) -> Result<bool> {
        self.streams_mut()?.finish(result)
    }

    pub(super) fn completed_scopes(&mut self) -> Result<Vec<SnapshotScope>> {
        let streams = self.streams_mut()?;
        if streams.current.is_some() || !streams.pending.is_empty() || streams.scopes.is_empty() {
            return Err(native::invalid());
        }
        Ok(std::mem::take(&mut streams.scopes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{Error, ErrorCode, MissingRight, StateSourceCoverage};
    use native::{catalog::Kind, operational::Kind as Operational};

    const LIMIT: Duration = Duration::from_millis(900);

    fn started(recipe: Recipe) -> NativeStreams {
        let mut streams = NativeStreams::new(&[recipe], &native::activity::test_support::metadata(), LIMIT);
        streams.current = streams.pending.pop_front();
        streams
    }

    /// The server answers with its number, and only then the session goes on.
    #[test]
    fn a_source_that_took_too_long_is_not_read_and_says_how_long_it_was_allowed_to_take() {
        use culprit_model::error::{DatabaseCode, DatabaseFailure};
        let ended = |number: Option<u32>| {
            Error::database(ErrorCode::Timeout, DatabaseFailure::Timeout, number.map(DatabaseCode::Number))
        };
        let tables = Recipe::Catalog(Kind::Tables);
        for number in [3024, 1969] {
            let mut streams = started(tables);
            assert!(streams.finish(Err(ended(Some(number)))).unwrap());
            let [SnapshotScope::Unavailable { source, failure }] = streams.scopes.as_slice() else { panic!("unread") };
            assert_eq!(failure, &SourceFailure::not_in_time(LIMIT));
            let coverage = StateSourceCoverage::unavailable(source.clone(), failure.clone(), None);
            assert!(coverage.is_valid());
            let said = coverage.failure_message(|_| unreachable!("the limit says more")).unwrap().render();
            assert!(said.contains("more than 900 ms for information_schema.tables"), "{said}");
        }
        // A lock, a lost connection and the client's own limit end the read. So does a list that had begun to come.
        for number in [Some(1205), None] {
            assert!(started(tables).finish(Err(ended(number))).is_err());
        }
        let mut begun = started(tables);
        begun.has_rows = true;
        assert!(begun.finish(Err(ended(Some(3024)))).is_err());
        assert!(started(Recipe::Statements).finish(Err(ended(Some(3024)))).is_err());
    }

    #[test]
    fn a_denied_source_names_the_right_that_it_needs_and_not_those_of_the_whole_read() {
        let after = |recipe: Recipe, error: Error| {
            let mut streams = started(recipe);
            assert!(streams.finish(Err(error)).unwrap());
            let [SnapshotScope::Unavailable { failure, .. }] = streams.scopes.as_slice() else {
                panic!("one unread source")
            };
            failure.clone()
        };
        let denied = || Error::new(ErrorCode::PermissionDenied, "native permission denied");
        for (recipe, right) in [
            (Recipe::Operational(Operational::InnoDb), "PROCESS"),
            (Recipe::Operational(Operational::Files), "SELECT ON performance_schema.*"),
            (Recipe::Catalog(Kind::Histograms), "SELECT"),
        ] {
            assert_eq!(after(recipe, denied()), SourceFailure::missing(&[right]), "{}", recipe.source());
        }
        // Every login may read the server's own counters, so nobody can say what this one lacks.
        let unnamed = after(Recipe::Operational(Operational::Status), denied());
        let coverage = StateSourceCoverage::unavailable("status".into(), unnamed, None);
        assert_eq!(coverage.missing_right, Some(MissingRight::NotKnown));
    }
}
