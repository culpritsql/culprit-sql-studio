//! The declared source order drives both SQL dispatch and final coverage.
//! A statement is issued once, even when its native result spans several batches.
use super::{MysqlSnapshotRow, PagedRead, Recipe, Statement};
use crate::reads::{
    native::{self, metadata::Metadata},
    session::Rec,
};
use culprit_model::{GrammarProfile, Result};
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
            *scope = SnapshotScope::Unavailable { source: recipe.source().into(), error_code: error.code };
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

    pub fn decode(&self, row: &Rec, grammar: &GrammarProfile) -> Result<SnapshotRecord<MysqlSnapshotRow>> {
        let recipe = self.streams.as_ref().ok_or_else(native::invalid)?.active()?;
        let meta = self.metadata()?;
        Ok(SnapshotRecord {
            source: recipe.source().into(),
            record: recipe.decode(row, meta, self.layout.as_ref(), &self.budget, grammar)?,
            complete_scope: recipe.complete_scope(meta),
        })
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
