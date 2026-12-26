//! The declared source order drives both SQL dispatch and final coverage.
//! A statement is issued once, even when its native result spans several batches.
use super::{MysqlSnapshotRow, PagedRead, Recipe, Statement};
use crate::reads::{
    native::{self, metadata::Metadata},
    session::Rec,
};
use culprit_model::{GrammarProfile, Result, SourceFailure};
use culprit_protocol::{SnapshotRecord, SnapshotScope};
use std::collections::VecDeque;

pub(super) struct NativeStreams {
    pending: VecDeque<Recipe>,
    current: Option<Recipe>,
    scopes: Vec<SnapshotScope>,
}
impl NativeStreams {
    fn new(recipes: &[Recipe], meta: &Metadata) -> Self {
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
        Self { pending, current: None, scopes }
    }

    fn active(&self) -> Result<Recipe> {
        self.current.ok_or_else(native::invalid)
    }

    fn finish(&mut self, result: Result<()>) -> Result<bool> {
        let recipe = self.active()?;
        if let Err(error) = result {
            if !recipe.accepts_partial(error.code) {
                return Err(error);
            }
            let scope =
                self.scopes.iter_mut().find(|scope| scope.source() == recipe.source()).ok_or_else(native::invalid)?;
            let failure = SourceFailure::of(&error, recipe.rights());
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
        self.streams = Some(NativeStreams::new(&self.declared, self.metadata()?));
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
        streams.current = Some(recipe);
        self.statement(recipe).map(Some)
    }

    /// The records of these rows. `last` says that no more rows of this statement follow.
    pub fn decode(
        &mut self,
        rows: &[Rec],
        last: bool,
        grammar: &GrammarProfile,
    ) -> Result<Vec<SnapshotRecord<MysqlSnapshotRow>>> {
        let recipe = self.streams.as_ref().ok_or_else(native::invalid)?.active()?;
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

    /// A permission refusal can leave a source unavailable only where its declaration allows it.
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

    #[test]
    fn a_denied_source_names_the_right_that_it_needs_and_not_those_of_the_whole_read() {
        let meta = native::activity::test_support::metadata();
        let after = |recipe: Recipe, error: Error| {
            let mut streams = NativeStreams::new(&[recipe], &meta);
            streams.current = streams.pending.pop_front();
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
