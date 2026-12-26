//! The declared source order drives both SQL dispatch and final coverage.
//! A statement is issued once, even when its native result spans several batches.
use super::{
    MysqlSnapshotRow, PagedRead, Recipe, Statement,
    joined::{Ends, JoinedRows},
};
use crate::reads::{
    native::{self, metadata::Metadata},
    session::{Rec, ended_at_time_limit, statement_limit},
};
use culprit_model::{Error, GrammarProfile, Result, SourceFailure, coverage::SourcePart};
use culprit_protocol::{CollectionBudget, SnapshotRecord, SnapshotScope};
use std::{collections::VecDeque, time::Duration};

pub(super) struct NativeStreams {
    pending: VecDeque<Recipe>,
    current: Option<Recipe>,
    /// How many rows the current statement has delivered.
    rows: usize,
    /// How many objects its list has, if the server could count them.
    all: Option<u64>,
    joined: JoinedRows,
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
        Self { pending, current: None, rows: 0, all: None, joined: JoinedRows::default(), limit, scopes }
    }

    fn active(&self) -> Result<Recipe> {
        self.current.ok_or_else(native::invalid)
    }

    /// Why this one source has no rows. Any other error ends the whole read.
    fn unread(&self, recipe: Recipe, error: Error) -> Result<SourceFailure> {
        if recipe.accepts_partial(error.code) {
            Ok(SourceFailure::of(&error, recipe.rights()))
        } else if recipe.can_be_too_slow() && self.rows == 0 && ended_at_time_limit(&error) {
            Ok(SourceFailure::not_in_time(self.limit))
        } else {
            Err(error)
        }
    }

    fn begin(&mut self) -> Result<Recipe> {
        let recipe = self.pending.pop_front().ok_or_else(native::invalid)?;
        (self.current, self.rows, self.all) = (Some(recipe), 0, None);
        Ok(recipe)
    }

    /// The saved row of each object of a catalog that these rows complete.
    fn objects(
        &mut self,
        rows: Vec<Rec>,
        last: bool,
        database: &str,
        budget: &CollectionBudget,
    ) -> Result<Vec<MysqlSnapshotRow>> {
        let Recipe::Catalog(kind) = self.active()? else { return Err(native::invalid()) };
        if let (None, Some(row)) = (self.all, rows.first()) {
            self.all = crate::catalog::all_rows(row)?;
        }
        let ends = match last {
            false => Ends::Later,
            true if self.rows < self.active()?.row_limit(budget) => Ends::Complete,
            true => Ends::Cut,
        };
        let objects = if kind.joins_rows() {
            self.joined.objects(rows, ends)?
        } else {
            rows.into_iter().map(|row| vec![row]).collect()
        };
        let saved = |rows: &Vec<Rec>| native::catalog::retained(kind, rows, database);
        objects.iter().map(|rows| saved(rows).map(|row| MysqlSnapshotRow::Catalog(kind, row))).collect()
    }

    /// What the list of a catalog lacks.
    fn part(&self, recipe: Recipe, budget: &CollectionBudget) -> Option<SourcePart> {
        let saved = u64::from(budget.max_snapshot_rows);
        let more = self.rows >= recipe.row_limit(budget) || self.all.is_some_and(|all| all > saved);
        (matches!(recipe, Recipe::Catalog(_)) && more).then_some(SourcePart::FirstRows { of: self.all })
    }

    fn finish(&mut self, result: Result<()>, budget: &CollectionBudget) -> Result<bool> {
        let recipe = self.active()?;
        let ended = match result {
            Ok(()) => Ok(self.part(recipe, budget)),
            Err(error) => Err(self.unread(recipe, error)?),
        };
        let scope =
            self.scopes.iter_mut().find(|scope| scope.source() == recipe.source()).ok_or_else(native::invalid)?;
        match ended {
            Ok(lacks) => {
                let SnapshotScope::Available { part, .. } = scope else { return Err(native::invalid()) };
                *part = lacks;
            }
            Err(failure) => *scope = SnapshotScope::Unavailable { source: recipe.source().into(), failure },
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
        let recipe = streams.begin()?;
        self.statement(recipe).map(Some)
    }

    /// The records of these rows. `last` says that no more rows of this statement follow.
    pub fn decode(
        &mut self,
        rows: Vec<Rec>,
        last: bool,
        grammar: &GrammarProfile,
    ) -> Result<Vec<SnapshotRecord<MysqlSnapshotRow>>> {
        let streams = self.streams.as_mut().ok_or_else(native::invalid)?;
        streams.rows += rows.len();
        let recipe = streams.active()?;
        let meta = self.metadata.as_ref().ok_or_else(native::invalid)?;
        if recipe.reads_digests() {
            self.digests.as_mut().ok_or_else(native::invalid)?.count(&rows)?;
        }
        let database = &meta.connection.database_name;
        let records = match recipe {
            Recipe::Statements => {
                let (layout, read) = self.layout.as_ref().zip(self.digests.as_mut()).ok_or_else(native::invalid)?;
                read.counters(&rows, last, layout, database)?
            }
            Recipe::Catalog(_) => streams.objects(rows, last, database, &self.budget)?,
            _ => rows.iter().map(|row| recipe.decode(row, meta, &self.budget, grammar)).collect::<Result<_>>()?,
        };
        let complete_scope = recipe.complete_scope(meta);
        let record = |record| SnapshotRecord { source: recipe.source().into(), record, complete_scope };
        Ok(records.into_iter().map(record).collect())
    }

    /// A permission refusal or a time limit can leave a source unavailable only where its declaration allows it.
    pub fn finish_stream(&mut self, result: Result<()>) -> Result<bool> {
        self.streams.as_mut().ok_or_else(native::invalid)?.finish(result, &self.budget)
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
    use culprit_model::{Error, ErrorCode, MissingRight, StateSourceCoverage, catalog::CatalogEvidence};
    use native::{catalog::Kind, operational::Kind as Operational};

    const LIMIT: Duration = Duration::from_millis(900);

    /// Two saved rows, so twelve of the server for the indexes.
    fn budget() -> CollectionBudget {
        CollectionBudget { max_snapshot_rows: 2, ..Default::default() }
    }

    fn started(recipe: Recipe) -> NativeStreams {
        let mut streams = NativeStreams::new(&[recipe], &native::activity::test_support::metadata(), LIMIT);
        streams.begin().unwrap();
        streams
    }

    fn index_column(table: &str, index: &str, seq: u32, all: Option<u32>) -> Rec {
        let mut row = vec![
            ("table_name", table.into()),
            ("index_name", index.into()),
            ("non_unique", "1".into()),
            ("seq", seq.to_string().as_str().into()),
            ("column_name", format!("column_{seq}").as_str().into()),
            ("collation", "A".into()),
            ("sub_part", crate::reads::session::Value::Null),
            ("index_type", "BTREE".into()),
            ("visible", "YES".into()),
            ("cardinality", (10 * seq).into()),
        ];
        row.extend(all.map(|all| ("all_rows", all.into())));
        Rec::from_values(row)
    }

    /// Each saved index as its table, its name and the number of its columns.
    fn saved(streams: &mut NativeStreams, rows: Vec<Rec>, last: bool) -> Vec<(String, String, usize)> {
        streams.rows += rows.len();
        let rows = streams.objects(rows, last, "shop", &budget()).unwrap();
        rows.iter()
            .map(|row| {
                let MysqlSnapshotRow::Catalog(Kind::Indexes, CatalogEvidence::Counters(row)) = row else { panic!() };
                let said = |key: &str| row.catalog.properties[key].clone();
                (said("table_name"), said("index_name"), row.counters.counters.len())
            })
            .collect()
    }

    #[test]
    fn an_index_is_one_saved_row_also_if_its_columns_come_in_two_batches() {
        let mut streams = started(Recipe::Catalog(Kind::Indexes));
        let row = |table, index, seq| index_column(table, index, seq, Some(2));
        let named = |table: &str, index: &str, columns| (table.to_owned(), index.to_owned(), columns);
        // The name of an index is unique only in its table, and two tables can differ only in the case of their names.
        let first = vec![row("Orders", "by_day", 1), row("orders", "by_day", 1), row("orders", "by_day", 2)];
        assert_eq!(saved(&mut streams, first, false), [named("Orders", "by_day", 1)]);
        assert_eq!(saved(&mut streams, vec![row("orders", "by_day", 3)], true), [named("orders", "by_day", 3)]);
        assert!(streams.finish(Ok(()), &budget()).unwrap());
        assert!(matches!(&streams.scopes[..], [SnapshotScope::Available { part: None, complete: true, .. }]));
    }

    #[test]
    fn a_list_that_ends_at_the_limit_of_rows_leaves_out_the_index_that_it_cuts_and_says_how_many_there_are() {
        for all in [Some(3), None] {
            let mut streams = started(Recipe::Catalog(Kind::Indexes));
            let columns = |index, columns| (1..=columns).map(move |seq| index_column("orders", index, seq, all));
            let rows: Vec<_> = columns("by_customer", 5).chain(columns("by_day", 7)).collect();
            assert_eq!(rows.len(), Recipe::Catalog(Kind::Indexes).row_limit(&budget()));
            assert_eq!(saved(&mut streams, rows, true), [("orders".into(), "by_customer".into(), 5)]);
            assert!(streams.finish(Ok(()), &budget()).unwrap());
            let [SnapshotScope::Available { part, .. }] = &streams.scopes[..] else { panic!("one source") };
            assert_eq!(part, &Some(SourcePart::FirstRows { of: all.map(u64::from) }));
        }
    }

    #[test]
    fn rows_of_one_index_that_contradict_each_other_are_no_answer() {
        let mut streams = started(Recipe::Catalog(Kind::Indexes));
        let other = index_column("orders", "by_day", 2, None).with_fields(&[("non_unique", "0".into())]);
        assert!(
            streams.objects(vec![index_column("orders", "by_day", 1, None), other], true, "shop", &budget()).is_err()
        );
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
            assert!(streams.finish(Err(ended(Some(number))), &budget()).unwrap());
            let [SnapshotScope::Unavailable { source, failure }] = streams.scopes.as_slice() else { panic!("unread") };
            assert_eq!(failure, &SourceFailure::not_in_time(LIMIT));
            let coverage = StateSourceCoverage::unavailable(source.clone(), failure.clone(), None);
            assert!(coverage.is_valid());
            let said = coverage.failure_message(|_| unreachable!("the limit says more")).unwrap().render();
            assert!(said.contains("more than 900 ms for information_schema.tables"), "{said}");
        }
        // A lock, a lost connection and the client's own limit end the read. So does a list that had begun to come.
        for number in [Some(1205), None] {
            assert!(started(tables).finish(Err(ended(number)), &budget()).is_err());
        }
        let mut begun = started(tables);
        begun.rows = 1;
        assert!(begun.finish(Err(ended(Some(3024))), &budget()).is_err());
        assert!(started(Recipe::Statements).finish(Err(ended(Some(3024))), &budget()).is_err());
    }

    #[test]
    fn a_denied_source_names_the_right_that_it_needs_and_not_those_of_the_whole_read() {
        let after = |recipe: Recipe, error: Error| {
            let mut streams = started(recipe);
            assert!(streams.finish(Err(error), &budget()).unwrap());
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
