//! The declared source order drives both SQL dispatch and final coverage.
//! A statement is issued once, even when its native result spans several batches.
use super::{
    MysqlSnapshotRow, PagedRead, Recipe, Statement,
    folded_tables::FoldedTables,
    joined::{Ends, JoinedRows},
    list_limits,
    table_list::{Schema, TableList},
    unopened::{self, Unopened},
};
use crate::catalog::HeldTables;
use crate::innodb_transactions::lists;
use crate::reads::{
    Flavor,
    capture::recipes::rights,
    native::{
        self,
        metadata::Metadata,
        operational::{Kind as Operational, Unanswered, Way},
    },
    server_lists,
    session::{FOUND_LOCKED, Rec, ended_at_time_limit, error_of_warning, statement_limit},
};
use culprit_model::{
    Error, ErrorCode, GrammarProfile, Result, SourceFailure,
    coverage::{HiddenRows, SourcePart, WhyPartial},
};
use culprit_protocol::{CollectionBudget, SnapshotRecord, SnapshotScope, list_parts::Took};
use std::{collections::VecDeque, time::Duration};

/// The source that is being read.
struct Source {
    recipe: Recipe,
    /// Whether its last statement has rows to send.
    is_open: bool,
    /// How many rows that statement has delivered.
    rows: usize,
    joined: JoinedRows,
    unopened: Unopened,
    /// The server says only in its warnings that it left out a row.
    only_warns: bool,
    /// The server may have left out rows of the last statement, so it's asked for its warnings about it. The time is that of
    /// the statement.
    ended: Option<Took>,
    /// The codes of these warnings.
    warnings: Vec<u32>,
    /// Only for a source that needs more than one statement.
    list: Option<TableList>,
    way: Way,
    /// The server did without a list that holds up everybody.
    left_out: bool,
    /// Only if the server has the tables of this list in lower case, and those of the catalog as somebody wrote them.
    folded: Option<FoldedTables>,
}

impl Source {
    fn new(recipe: Recipe, flavor: Flavor, version: &str, way: Way, budget: &CollectionBudget) -> Self {
        let only_warns = unopened::only_warns(flavor, version);
        let list = recipe.list_in_parts(flavor).map(|kind| TableList::new(kind, only_warns, list_limits(budget)));
        let (joined, unopened, ended, warnings) = Default::default();
        let (left_out, folded) = (false, None);
        Self {
            recipe,
            is_open: false,
            rows: 0,
            joined,
            unopened,
            only_warns,
            ended,
            warnings,
            list,
            way,
            left_out,
            folded,
        }
    }

    /// These rows with the tables that the catalog has.
    fn of_the_catalog(&mut self, rows: Vec<Rec>) -> Result<Vec<Rec>> {
        match &mut self.folded {
            Some(folded) => folded.matched(rows),
            None => Ok(rows),
        }
    }

    /// Whether the server may have left out a row of the statement without another word.
    fn may_lack_rows(&self) -> bool {
        let looks_so = match (&self.list, self.recipe) {
            (Some(list), _) => list.may_lack_tables(),
            (None, Recipe::Catalog(_)) => self.rows == 0,
            (None, _) => false,
        };
        self.only_warns && looks_so
    }

    /// The error that should have ended the statement, but is only a warning.
    fn unsaid_error(&self) -> Option<Error> {
        // A list in parts counts the tables that the server found locked.
        let counts = |code: &u32| self.list.is_some() && *code == FOUND_LOCKED;
        self.warnings.iter().filter(|code| !counts(code)).find_map(|&code| error_of_warning(code))
    }

    /// Take these rows if they are the names of the catalog's tables.
    fn takes_names(&mut self, rows: &[Rec]) -> Result<bool> {
        self.folded.as_mut().map_or(Ok(false), |folded| folded.takes(rows))
    }

    /// Take these rows if they are the warnings that the server was asked for.
    fn takes_warnings(&mut self, rows: &[Rec]) -> Result<bool> {
        if self.ended.is_some() {
            self.warnings.extend(unopened::codes(rows)?);
        }
        Ok(self.ended.is_some())
    }

    fn has_rows(&self) -> bool {
        self.list.as_ref().map_or(self.rows > 0, TableList::has_rows)
    }

    /// The saved row of each object of a catalog that these rows complete.
    fn objects(
        &mut self,
        rows: Vec<Rec>,
        last: bool,
        database: &str,
        budget: &CollectionBudget,
    ) -> Result<Vec<MysqlSnapshotRow>> {
        if let Some(list) = &mut self.list {
            return list.rows(rows, last, database);
        }
        let Recipe::Catalog(kind) = self.recipe else { return Err(native::invalid()) };
        let rows = self.of_the_catalog(rows)?;
        let ends = match last {
            false => Ends::Later,
            true if self.rows < self.recipe.row_limit(budget) => Ends::Complete,
            true => Ends::Cut,
        };
        let objects = if kind.joins_rows() {
            self.joined.objects(rows, ends)?
        } else {
            let mut opened = Vec::with_capacity(rows.len());
            for row in rows {
                match native::catalog::unopened(kind, &row, database)? {
                    Some(table) => self.unopened.name([table]),
                    None => opened.push(vec![row]),
                }
            }
            opened
        };
        let saved = |rows: &Vec<Rec>| native::catalog::retained(kind, rows, database);
        objects.iter().map(|rows| saved(rows).map(|row| MysqlSnapshotRow::Catalog(kind, row))).collect()
    }

    /// The rows of one of the server's own counters or lists.
    fn operational(
        &mut self,
        mut rows: Vec<Rec>,
        meta: &Metadata,
        budget: &CollectionBudget,
    ) -> Result<Vec<MysqlSnapshotRow>> {
        let Recipe::Operational(kind) = self.recipe else { return Err(native::invalid()) };
        let (server, mut saved) = (&meta.connection, Vec::with_capacity(rows.len()));
        // `self.rows` counts these as well.
        let too_many = self.rows.saturating_sub(self.recipe.most_rows(budget)).min(rows.len());
        rows.truncate(rows.len() - too_many);
        for row in &self.of_the_catalog(rows)? {
            let (set, left_out) =
                kind.answer(row, &server.database_name, server.flavor, meta.member.as_ref(), self.way)?;
            saved.extend(set.map(MysqlSnapshotRow::Operational));
            self.left_out |= left_out;
        }
        Ok(saved)
    }

    /// Whether the source is asked once more in another way.
    fn asks_again(&mut self, result: &Result<()>, flavor: Flavor) -> bool {
        let Recipe::Operational(kind) = self.recipe else { return false };
        let why = match result {
            Err(error) if error.code == ErrorCode::PermissionDenied => Unanswered::Refused,
            Err(error) if server_lists::cannot_show_a_statement(error) => Unanswered::Unshown,
            Ok(()) if self.left_out => Unanswered::LeftOut,
            _ => return false,
        };
        let Some(way) = kind.next_way(flavor, self.way, why) else { return false };
        (self.way, self.left_out) = (way, false);
        true
    }

    /// What the list lacks.
    fn part(&self, budget: &CollectionBudget) -> Option<SourcePart> {
        let part = match (&self.list, self.recipe) {
            (Some(list), _) => list.part(),
            (None, Recipe::Catalog(_)) => {
                let is_cut = self.rows >= self.recipe.row_limit(budget);
                self.unopened.part(is_cut.then_some(SourcePart::FirstRows { of: None }))
            }
            (None, Recipe::Operational(_)) if self.rows > self.recipe.most_rows(budget) => {
                Some(SourcePart::FirstRows { of: None })
            }
            (None, Recipe::Operational(_)) => {
                (self.way == Way::OtherLists).then_some(SourcePart::Because(WhyPartial::LeftOut))
            }
            (None, _) => None,
        };
        match &self.folded {
            Some(folded) => folded.part(part),
            None => part,
        }
    }

    /// Why this one source has no rows. Any other error ends the whole read.
    fn unread(&self, error: Error, limit: Duration) -> Result<SourceFailure> {
        let is_unshown = server_lists::cannot_show_a_statement(&error);
        if self.left_out || is_unshown || self.recipe.accepts_partial(error.code) {
            Ok(SourceFailure::of(&error, self.recipe.rights()))
        } else if self.recipe.can_be_too_slow() && !self.has_rows() && ended_at_time_limit(&error) {
            Ok(SourceFailure::not_in_time(limit))
        } else {
            Err(error)
        }
    }
}

pub(super) struct NativeStreams {
    flavor: Flavor,
    version: String,
    /// The database in the catalog, if most lists have its tables in lower case.
    folds_tables_of: Option<String>,
    /// The login may see who holds a table, as long as the server hasn't refused it.
    held: HeldTables,
    performance_schema: bool,
    /// What the process list leaves out for this login.
    hidden_sessions: Option<HiddenRows>,
    pending: VecDeque<Recipe>,
    current: Option<Source>,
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
        let (flavor, version) = (meta.connection.flavor, meta.connection.version.clone());
        let performance_schema = meta.connection.performance_schema;
        let hidden_sessions =
            HiddenRows::of(rights::EVERY_SESSION, flavor.platforms(), |right| meta.grants.held(right));
        let held = HeldTables::LeftOut;
        let names = meta.connection.names();
        let folds_tables_of = names.tables_are_folded().then(|| names.database.to_owned());
        Self {
            flavor,
            version,
            folds_tables_of,
            held,
            performance_schema,
            hidden_sessions,
            pending,
            current: None,
            scopes,
        }
    }

    /// The process list shows a login without a right only its own sessions, and `performance_schema` shows all.
    fn leaves_out_sessions(&mut self) -> Result<()> {
        let Some(source) = &self.current else { return Err(native::invalid()) };
        let Recipe::Operational(kind @ Operational::Clients) = source.recipe else { return Ok(()) };
        if source.way == Way::WithoutInstruments {
            let scope = self.scopes.iter_mut().find(|scope| scope.source() == kind.source());
            *scope.ok_or_else(native::invalid)? =
                SnapshotScope::complete(kind.source().to_owned()).without_hidden(self.hidden_sessions);
        }
        Ok(())
    }

    /// Whether the login sees every row of this source.
    fn shows_every_row(&self, recipe: Recipe) -> bool {
        let of_recipe = |scope: &&SnapshotScope| scope.source() == recipe.source();
        self.scopes.iter().find(of_recipe).is_some_and(SnapshotScope::is_whole)
    }

    fn active(&mut self) -> Result<&mut Source> {
        self.current.as_mut().filter(|source| source.is_open).ok_or_else(native::invalid)
    }

    /// The source of the next statement. None while the last one still has rows to send.
    fn begin(&mut self, budget: &CollectionBudget) -> Result<Option<&Source>> {
        if self.current.as_ref().is_some_and(|source| source.is_open) {
            return Ok(None);
        }
        if self.current.is_none() {
            let recipe = self.pending.pop_front().ok_or_else(native::invalid)?;
            let way = if let Recipe::Operational(kind) = recipe {
                kind.first_way(self.performance_schema)
            } else {
                Way::Usual
            };
            let mut source = Source::new(recipe, self.flavor, &self.version, way, budget);
            let folded = recipe.column_of_folded_tables().zip(self.folds_tables_of.as_ref());
            let limit = budget.max_snapshot_rows as usize;
            source.folded = folded.map(|(column, database)| FoldedTables::new(column, database, limit));
            self.current = Some(source);
            self.leaves_out_sessions()?;
        }
        let source = self.current.as_mut().ok_or_else(native::invalid)?;
        source.is_open = true;
        Ok(Some(source))
    }

    /// Whether every source has ended.
    fn finish(&mut self, result: Result<()>, took: Took, budget: &CollectionBudget) -> Result<bool> {
        let result = result.map_err(server_lists::without_the_text);
        let (flavor, version, held) = (self.flavor, self.version.clone(), self.held);
        let source = self.active()?;
        source.is_open = false;
        if let Some(folded) = source.folded.as_mut().filter(|folded| folded.statement().is_some()) {
            folded.ended(result)?;
            return Ok(false);
        }
        let may_not_see_them = matches!(&result, Err(error) if error.code == ErrorCode::PermissionDenied);
        if may_not_see_them && held == HeldTables::LeftOut && source.recipe.leaves_out_held(flavor, &version) {
            self.held = HeldTables::Asked;
            return Ok(false);
        }
        if source.asks_again(&result, flavor) {
            self.leaves_out_sessions()?;
            return Ok(false);
        }
        let result = result.and_then(|()| if source.left_out { Err(lists::left_out()) } else { Ok(()) });
        let (result, took) = match source.ended.take() {
            Some(took) => (result.and_then(|()| source.unsaid_error().map_or(Ok(()), Err)), took),
            None if result.is_ok() && source.may_lack_rows() => {
                source.ended = Some(took);
                return Ok(false);
            }
            None => (result, took),
        };
        let warnings = std::mem::take(&mut source.warnings);
        let result = match (&mut source.list, result) {
            (Some(list), Ok(())) => {
                list.complete(took, &warnings);
                Ok(())
            }
            (Some(list), Err(error)) => list.stop(error),
            (None, result) => result,
        };
        if result.is_ok() && source.list.as_ref().is_some_and(|list| !list.has_ended()) {
            return Ok(false);
        }
        let ended = match result {
            Ok(()) => Ok(source.part(budget)),
            Err(error) => Err(source.unread(error, statement_limit(budget))?),
        };
        let recipe = source.recipe;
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
        self.streams = Some(NativeStreams::new(self.declared, self.metadata()?));
        Ok(())
    }

    /// None means the driver must continue polling the already opened result.
    pub fn next_statement(&mut self) -> Result<Option<Statement>> {
        let streams = self.streams.as_mut().ok_or_else(native::invalid)?;
        let held = streams.held;
        let Some(source) = streams.begin(&self.budget)? else { return Ok(None) };
        if let Some(names) = source.folded.as_ref().and_then(FoldedTables::statement) {
            return Ok(Some(names));
        }
        if source.ended.is_some() {
            return Ok(Some(unopened::warnings()));
        }
        if let Some(list) = &source.list {
            let meta = &self.metadata.as_ref().ok_or_else(native::invalid)?.connection;
            let schema = Schema { flavor: meta.flavor, version: &meta.version, name: &meta.database_name, held };
            return list.statement(schema).map(Some);
        }
        let (recipe, way) = (source.recipe, source.way);
        if let Some((layout, digests)) = self.layout.as_ref().zip(self.digests.as_ref())
            && digests.texts.are_asked_for()
        {
            let database = recipe.database(&self.metadata()?.connection)?;
            return Ok(digests.texts.statement(layout, database));
        }
        self.statement(recipe, held, way).map(Some)
    }

    /// The records of these rows. `last` says that no more rows of this statement follow.
    pub fn decode(
        &mut self,
        mut rows: Vec<Rec>,
        last: bool,
        grammar: &GrammarProfile,
    ) -> Result<Vec<SnapshotRecord<MysqlSnapshotRow>>> {
        let source = self.streams.as_mut().ok_or_else(native::invalid)?.active()?;
        if source.takes_names(&rows)? || source.takes_warnings(&rows)? {
            return Ok(Vec::new());
        }
        source.rows += rows.len();
        let recipe = source.recipe;
        let meta = self.metadata.as_ref().ok_or_else(native::invalid)?;
        if recipe.reads_digests() {
            self.digests.as_mut().ok_or_else(native::invalid)?.count(&rows)?;
        }
        meta.connection.names().as_in_the_catalog(&mut rows, &["schema_name"])?;
        let database = &meta.connection.database_name;
        let records = match recipe {
            Recipe::Statements => {
                let (layout, read) = self.layout.as_ref().zip(self.digests.as_mut()).ok_or_else(native::invalid)?;
                read.records(&rows, last, layout, database, grammar)?
            }
            Recipe::Catalog(_) => source.objects(rows, last, database, &self.budget)?,
            Recipe::Operational(_) => source.operational(rows, meta, &self.budget)?,
            _ => rows.iter().map(|row| recipe.decode(row, meta, &self.budget, grammar)).collect::<Result<_>>()?,
        };
        let complete_scope = self.streams.as_ref().is_some_and(|streams| streams.shows_every_row(recipe));
        let record = |record| SnapshotRecord { source: recipe.source().into(), record, complete_scope };
        Ok(records.into_iter().map(record).collect())
    }

    /// A permission refusal or a time limit can leave a source unavailable only where its declaration allows it. Says
    /// whether that was the last statement.
    pub fn finish_stream(&mut self, mut result: Result<()>, took: Took) -> Result<bool> {
        let streams = self.streams.as_mut().ok_or_else(native::invalid)?;
        if let Some(digests) = &mut self.digests {
            if digests.texts.are_asked_for() {
                // If the server is gone, the recheck at the end finds out.
                digests.texts.end(std::mem::replace(&mut result, Ok(())));
            } else if result.is_ok() && digests.asks_for_texts() {
                streams.active()?.is_open = false;
                return Ok(false);
            }
        }
        streams.finish(result, took, &self.budget)
    }

    pub(super) fn completed_scopes(&mut self) -> Result<Vec<SnapshotScope>> {
        let streams = self.streams.as_mut().ok_or_else(native::invalid)?;
        if streams.current.is_some() || !streams.pending.is_empty() || streams.scopes.is_empty() {
            return Err(native::invalid());
        }
        Ok(std::mem::take(&mut streams.scopes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{MissingRight, StateSourceCoverage, catalog::CatalogEvidence};
    use culprit_model::{
        coverage::{ListedTables, UnopenedTables},
        error_detail::CollectionStop,
    };
    use native::catalog::Kind;

    const TOOK: Took = Took { statement: Duration::from_millis(1), read: Duration::from_millis(10) };
    const INDEXES: Recipe = Recipe::Catalog(Kind::Indexes);

    /// Two saved rows, so twelve of the server for the indexes.
    fn budget() -> CollectionBudget {
        CollectionBudget {
            max_snapshot_rows: 2,
            ..CollectionBudget::upper_limits().intersection(&super::super::CATALOG_LIMIT)
        }
    }

    fn started(recipe: Recipe) -> NativeStreams {
        started_on(Flavor::Mysql, recipe)
    }

    fn started_on(flavor: Flavor, recipe: Recipe) -> NativeStreams {
        started_at((flavor, "8.4.0"), recipe)
    }

    fn started_at((flavor, version): (Flavor, &str), recipe: Recipe) -> NativeStreams {
        let mut meta = native::activity::test_support::metadata();
        (meta.connection.flavor, meta.connection.version) = (flavor, version.into());
        let mut streams = NativeStreams::new(&[recipe], &meta);
        assert!(streams.begin(&budget()).unwrap().is_some());
        streams
    }

    /// The server has already said which tables there are, and works on their rows.
    fn listing(recipe: Recipe, tables: &[&str]) -> NativeStreams {
        listing_on(Flavor::Mysql, recipe, tables)
    }

    fn listing_on(flavor: Flavor, recipe: Recipe, tables: &[&str]) -> NativeStreams {
        with_names(started_on(flavor, recipe), tables)
    }

    fn with_names(mut streams: NativeStreams, tables: &[&str]) -> NativeStreams {
        let names = tables.iter().map(|&name| Rec::from_values(vec![("name", name.into())])).collect();
        assert!(objects(&mut streams, names, true).unwrap().is_empty());
        assert!(!streams.finish(Ok(()), TOOK, &budget()).unwrap());
        assert!(streams.begin(&budget()).unwrap().is_some());
        streams
    }

    fn objects(streams: &mut NativeStreams, rows: Vec<Rec>, last: bool) -> Result<Vec<MysqlSnapshotRow>> {
        let source = streams.active().unwrap();
        if source.takes_warnings(&rows)? {
            return Ok(Vec::new());
        }
        source.rows += rows.len();
        source.objects(rows, last, "shop", &budget())
    }

    fn index_column(table: &str, index: &str, seq: u32) -> Rec {
        Rec::from_values(vec![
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
        ])
    }

    /// Each saved index as its table, its name and the number of its columns.
    fn saved(streams: &mut NativeStreams, rows: Vec<Rec>, last: bool) -> Vec<(String, String, usize)> {
        let rows = objects(streams, rows, last).unwrap();
        rows.iter()
            .map(|row| {
                let MysqlSnapshotRow::Catalog(Kind::Indexes, CatalogEvidence::Counters(row)) = row else { panic!() };
                let said = |key: &str| row.catalog.properties[key].clone();
                (said("table_name"), said("index_name"), row.counters.counters.len())
            })
            .collect()
    }

    fn named(table: &str, index: &str, columns: usize) -> (String, String, usize) {
        (table.into(), index.into(), columns)
    }

    fn part(streams: &NativeStreams) -> Option<&SourcePart> {
        let [SnapshotScope::Available { part, .. }] = &streams.scopes[..] else { panic!("one source") };
        part.as_ref()
    }

    /// The name of an index is unique only in its table, and two tables can differ only in the case of their names.
    #[test]
    fn an_index_is_one_saved_row_also_if_its_columns_come_in_two_batches() {
        let mut streams = listing(INDEXES, &["orders", "Orders"]);
        let first = ["Orders", "orders", "orders"].into_iter().zip([1, 1, 2]);
        let first = first.map(|(table, seq)| index_column(table, "by_day", seq)).collect();
        assert_eq!(saved(&mut streams, first, false), [named("Orders", "by_day", 1)]);
        let last = vec![index_column("orders", "by_day", 3)];
        assert_eq!(saved(&mut streams, last, true), [named("orders", "by_day", 3)]);
        assert!(streams.finish(Ok(()), TOOK, &budget()).unwrap());
        assert!(
            matches!(&streams.scopes[..], [scope @ SnapshotScope::Available { part: None, .. }] if scope.is_whole())
        );
    }

    #[test]
    fn a_list_that_ends_at_the_limit_of_rows_leaves_out_what_it_cuts_and_says_how_many_tables_it_has() {
        let columns = |table, index, columns| (1..=columns).map(move |seq| index_column(table, index, seq));
        let cut = |rows: Vec<Rec>| {
            let mut streams = listing(INDEXES, &["customers", "orders"]);
            let saved = saved(&mut streams, rows, true);
            assert!(streams.finish(Ok(()), TOOK, &budget()).unwrap());
            let first = ListedTables::First { read: 1, of: 2, stopped: CollectionStop::RowLimit };
            assert_eq!(part(&streams), Some(&SourcePart::Tables(first)));
            saved
        };
        // The statement ends at its own limit of rows, in the middle of an index.
        let rows: Vec<_> = columns("customers", "by_name", 5).chain(columns("orders", "by_day", 7)).collect();
        assert_eq!(rows.len(), Kind::Indexes.native_rows(3));
        assert_eq!(cut(rows), [named("customers", "by_name", 5)]);
        // The statement is whole, but the capture has no place for its last index.
        let rows = columns("customers", "by_name", 2);
        let rows = rows.chain(columns("orders", "by_day", 1)).chain(columns("orders", "by_id", 1)).collect();
        assert_eq!(cut(rows), [named("customers", "by_name", 2), named("orders", "by_day", 1)]);
    }

    #[test]
    fn rows_of_one_index_that_contradict_each_other_are_no_answer() {
        let mut streams = listing(INDEXES, &["orders"]);
        let other = index_column("orders", "by_day", 2).with_fields(&[("non_unique", "0".into())]);
        assert!(objects(&mut streams, vec![index_column("orders", "by_day", 1), other], true).is_err());
    }

    fn ended(number: Option<u32>) -> Error {
        use culprit_model::error::{DatabaseCode, DatabaseFailure};
        Error::database(ErrorCode::Timeout, DatabaseFailure::Timeout, number.map(DatabaseCode::Number))
    }

    /// The server answers with its number, and only then the session goes on.
    #[test]
    fn a_source_that_took_too_long_is_not_read_and_says_how_long_it_was_allowed_to_take() {
        for number in [3024, 1969] {
            for mut streams in
                [started(INDEXES), listing(INDEXES, &["orders"]), started(Recipe::Catalog(Kind::Columns))]
            {
                assert!(streams.finish(Err(ended(Some(number))), TOOK, &budget()).unwrap());
                let [SnapshotScope::Unavailable { source, failure }] = &streams.scopes[..] else { panic!("unread") };
                assert_eq!(failure, &SourceFailure::not_in_time(Duration::from_millis(900)));
                let coverage = StateSourceCoverage::unavailable(source.clone(), failure.clone(), None);
                assert!(coverage.is_valid());
                let said = coverage.failure_message(|_| unreachable!("the limit says more")).unwrap().render();
                assert!(said.contains(&format!("more than 900 ms for {source}")), "{said}");
            }
        }
        // A lock, a lost connection and the client's own limit end the read. So does one statement that had begun to answer.
        for number in [Some(1205), None] {
            assert!(started(INDEXES).finish(Err(ended(number)), TOOK, &budget()).is_err());
        }
        let mut begun = started(Recipe::Catalog(Kind::Columns));
        begun.active().unwrap().rows = 1;
        assert!(begun.finish(Err(ended(Some(3024))), TOOK, &budget()).is_err());
        assert!(started(Recipe::Statements).finish(Err(ended(Some(3024))), TOOK, &budget()).is_err());
    }

    /// MySQL 5.7 opens the tables for its lists one after the other. A change can hold the first of them until the time of the
    /// statement is over. With a row, its sort says so.
    #[test]
    fn a_list_without_a_row_is_an_empty_one_only_if_no_warning_says_that_the_server_gave_up() {
        for recipe in [Kind::Indexes, Kind::Sequences, Kind::Columns].map(Recipe::Catalog) {
            let answer = |codes: &[u64]| {
                let mut streams = started_at((Flavor::Mysql, "5.7.44"), recipe);
                if recipe.list_in_parts(Flavor::Mysql).is_some() {
                    streams = with_names(streams, &["orders"]);
                }
                assert!(objects(&mut streams, vec![], true).unwrap().is_empty());
                assert!(!streams.finish(Ok(()), TOOK, &budget()).unwrap(), "it asks for the warnings");
                assert!(streams.begin(&budget()).unwrap().is_some());
                assert!(objects(&mut streams, warnings(codes), true).unwrap().is_empty());
                assert!(streams.finish(Ok(()), TOOK, &budget())?);
                Ok::<_, Error>(streams.scopes.remove(0))
            };
            for codes in [&[3024][..], &[1356, 1969]] {
                let SnapshotScope::Unavailable { failure, .. } = answer(codes).unwrap() else { panic!("{codes:?}") };
                assert_eq!(failure, SourceFailure::not_in_time(Duration::from_millis(900)));
            }
            for codes in [&[][..], &[1356]] {
                assert!(matches!(answer(codes), Ok(SnapshotScope::Available { part: None, .. })), "{codes:?}");
            }
            assert!(answer(&[1317]).is_err(), "somebody stopped it");
        }
    }

    fn table(name: &str, engine: Option<&str>, has_key: bool) -> Rec {
        use crate::reads::session::Value;
        Rec::from_values(vec![
            ("name", name.into()),
            ("engine", engine.map_or(Value::Null, Value::from)),
            ("row_estimate", Value::Null),
            ("data_bytes", Value::Null),
            ("index_bytes", Value::Null),
            ("table_type", "BASE TABLE".into()),
            ("has_pk", if has_key { "1" } else { "0" }.into()),
        ])
    }

    fn warnings(codes: &[u64]) -> Vec<Rec> {
        codes.iter().map(|&code| Rec::from_values(vec![("Code", code.into())])).collect()
    }

    /// What the list lacks after these rows and, if it asks for them, the warnings of the server.
    fn lacks(mut streams: NativeStreams, rows: Vec<Rec>, codes: Option<&[u64]>) -> (usize, Option<SourcePart>) {
        let saved = objects(&mut streams, rows, true).unwrap().len();
        let has_ended = streams.finish(Ok(()), TOOK, &budget()).unwrap();
        assert_eq!(has_ended, codes.is_none(), "it asks for the warnings only if a table may be missing");
        if let Some(codes) = codes {
            assert!(streams.begin(&budget()).unwrap().unwrap().ended.is_some());
            assert!(objects(&mut streams, warnings(codes), true).unwrap().is_empty());
            assert!(streams.finish(Ok(()), TOOK, &budget()).unwrap());
        }
        (saved, part(&streams).cloned())
    }

    fn unopened(count: u64, names: &[&str]) -> Option<SourcePart> {
        let tables = UnopenedTables::new(count, names.iter().map(ToString::to_string));
        Some(SourcePart::WithoutUnopened { tables, rest: None })
    }

    /// The server warns once for each view that couldn't open a table, and about views whose tables are gone.
    #[test]
    fn a_locked_table_of_mariadb_costs_only_itself_and_is_named() {
        const TABLES: Recipe = Recipe::Catalog(Kind::Tables);
        let tables = || listing_on(Flavor::Mariadb, TABLES, &["customers", "orders"]);
        let keyed = |name| table(name, Some("InnoDB"), true);
        let locked = || table("orders", None, false);
        assert_eq!(lacks(tables(), vec![keyed("customers"), keyed("orders")], None), (2, None));
        assert_eq!(lacks(tables(), vec![keyed("customers"), locked()], None), (1, unopened(1, &["orders"])));
        // A table without a key next to a locked one has no key. If the lock came or went between the two views, nobody knows.
        let without_key = || vec![table("customers", Some("InnoDB"), false), locked()];
        assert_eq!(lacks(tables(), without_key(), Some(&[1205, 1356, 1205])), (1, unopened(1, &["orders"])));
        let both = unopened(2, &["customers", "orders"]);
        assert_eq!(lacks(tables(), without_key(), Some(&[1205, 1205, 1205])), (1, both));
        // MySQL has the whole dictionary at hand.
        let mysql = listing(TABLES, &["customers"]);
        assert_eq!(lacks(mysql, vec![table("customers", Some("InnoDB"), false)], None), (1, None));
    }

    #[test]
    fn a_list_of_indexes_says_how_many_tables_of_mariadb_were_locked() {
        let listing = |tables| listing_on(Flavor::Mariadb, INDEXES, tables);
        let customers = || vec![index_column("customers", "by_name", 1)];
        assert_eq!(lacks(listing(&["customers"]), customers(), None), (1, None));
        let two = ["customers", "orders"];
        assert_eq!(lacks(listing(&two), customers(), Some(&[])), (1, None), "it has no index");
        assert_eq!(lacks(listing(&two), customers(), Some(&[1356])), (1, None), "that is about a view");
        assert_eq!(lacks(listing(&two), customers(), Some(&[1205])), (1, unopened(1, &["orders"])));
        let three = ["customers", "lines", "orders"];
        assert_eq!(lacks(listing(&three), customers(), Some(&[1205])), (1, unopened(1, &[])), "it's one of two");
        assert_eq!(lacks(listing(&three), customers(), Some(&[1205; 2])), (1, unopened(2, &["lines", "orders"])));
    }

    #[test]
    fn a_locked_table_of_mariadb_keeps_no_other_column_that_counts_up_from_being_read() {
        use crate::reads::session::Value;
        let row = |table: &str, unopened: Option<&str>| {
            let text = |text: &str| if unopened.is_some() { Value::Null } else { text.into() };
            Rec::from_values(vec![
                ("name", text(&format!("shop.{table}.id"))),
                ("table_name", format!("shop.{table}").as_str().into()),
                ("next_value", text("7")),
                ("column_type", text("int(11)")),
                ("step", "1".into()),
                ("unopened", unopened.map_or(Value::Null, Value::from)),
            ])
        };
        let listing =
            || listing_on(Flavor::Mariadb, Recipe::Catalog(Kind::Sequences), &["customers", "lines", "orders"]);
        let customers = || row("customers", None);
        assert_eq!(lacks(listing(), vec![customers()], None), (1, None), "the others have no such column");
        assert_eq!(
            lacks(listing(), vec![customers(), row("orders", Some("orders"))], None),
            (1, unopened(1, &["orders"]))
        );
        assert_eq!(lacks(listing(), vec![], Some(&[])), (0, None));

        let mut late = listing();
        assert_eq!(objects(&mut late, vec![customers()], false).unwrap().len(), 1);
        assert!(late.finish(Err(ended(Some(1969))), TOOK, &budget()).unwrap());
        let first = ListedTables::First { read: 0, of: 3, stopped: CollectionStop::TimedOut };
        assert_eq!(part(&late), Some(&SourcePart::Tables(first)), "it says how far it came");
    }

    /// These are rows of MySQL 8.4 for tables that a change began to hold while the server listed them. It warns as well, but
    /// its answer ends like any other.
    #[test]
    fn a_table_that_mysql_could_not_open_is_named_and_its_numbers_are_none() {
        use crate::reads::session::Value;
        let orders = || unopened(1, &["orders"]);
        let numbers = |table: &str, [rows, data]: [u64; 2]| {
            let numbers = [("row_estimate", rows.into()), ("data_bytes", data.into()), ("index_bytes", 0u64.into())];
            self::table(table, Some("InnoDB"), true).with_fields(&numbers)
        };
        let tables = vec![numbers("customers", [0, 16_384]), numbers("orders", [4_294_967_295, 0])];
        assert_eq!(
            lacks(listing(Recipe::Catalog(Kind::Tables), &["customers", "orders"]), tables, None),
            (1, orders())
        );

        let sequence = |table: &str, next: Value| {
            Rec::from_values(vec![
                ("name", format!("shop.{table}.id").as_str().into()),
                ("table_name", format!("shop.{table}").as_str().into()),
                ("next_value", next),
                ("column_type", "int".into()),
                ("step", "1".into()),
                ("unopened", Value::Null),
            ])
        };
        let sequences = vec![sequence("customers", "253".into()), sequence("orders", Value::Null)];
        assert_eq!(lacks(started(Recipe::Catalog(Kind::Sequences)), sequences, None), (1, orders()));

        let estimate = |seq, cardinality: u64| {
            index_column("orders", "by_day", seq).with_fields(&[("cardinality", cardinality.into())])
        };
        let estimates = |of: [u64; 2]| {
            saved(&mut listing(INDEXES, &["orders"]), vec![estimate(1, of[0]), estimate(2, of[1])], true)
        };
        assert_eq!(estimates([4_294_967_295, 0]), [named("orders", "by_day", 0)], "the index is there without them");
        assert_eq!(estimates([7, 0]), [named("orders", "by_day", 2)]);
    }

    fn asked(flavor: Flavor, version: &str, kind: Operational, performance_schema: bool) -> (NativeStreams, Metadata) {
        let mut meta = native::activity::test_support::metadata();
        (meta.connection.flavor, meta.connection.version) = (flavor, version.into());
        meta.connection.performance_schema = performance_schema;
        meta.grants = crate::grants::test_support::login("SELECT");
        let mut streams = NativeStreams::new(&[Recipe::Operational(kind)], &meta);
        assert!(streams.begin(&budget()).unwrap().is_some());
        (streams, meta)
    }

    /// A server with many tables has as many files. Without a limit of its own, the first of the two lists would take every
    /// place that an answer has, and the read would end before the other.
    #[test]
    fn a_long_list_of_files_leaves_room_for_the_tables_and_says_that_it_was_cut() {
        let budget = super::super::ordinary_budget(&CollectionBudget::upper_limits());
        let most = Operational::Files.most_rows();
        assert_eq!(most, Operational::Tables.most_rows());
        assert!(2 * most + 1_500 < budget.max_snapshot_rows as usize, "the counters and the waits need places too");
        let file = |at: usize| {
            let numbers = ["read_count", "read_ps", "read_bytes", "write_count", "write_ps", "write_bytes"];
            Rec::from_values(vec![
                ("file_name", format!("./shop/t_{at}.ibd").as_str().into()),
                ("event_name", "wait/io/file/innodb/innodb_data_file".into()),
            ])
            .with_fields(&numbers.map(|name| (name, 1u64.into())))
        };
        for (sent, lacks) in [(most, None), (most + 1, Some(SourcePart::FirstRows { of: None }))] {
            let (mut streams, meta) = asked(Flavor::Mysql, "8.4.0", Operational::Files, true);
            let source = streams.active().unwrap();
            assert_eq!(source.recipe.row_limit(&budget), most + 1);
            let mut kept = 0;
            for batch in (0..sent).collect::<Vec<_>>().chunks(250) {
                source.rows += batch.len();
                let rows = batch.iter().copied().map(file).collect();
                kept += source.operational(rows, &meta, &budget).unwrap().len();
            }
            assert_eq!(kept, most);
            assert!(streams.finish(Ok(()), TOOK, &budget).unwrap());
            let [SnapshotScope::Available { part, .. }] = &streams.scopes[..] else { panic!("the list is there") };
            assert_eq!(*part, lacks);
        }
    }

    /// Without `performance_schema`, the process list has the sessions, but it shows a login without PROCESS only its own.
    #[test]
    fn the_connections_are_asked_for_without_performance_schema_if_it_is_off_or_refused() {
        let denied = || Error::new(ErrorCode::PermissionDenied, "SELECT command denied for table 'threads'");
        let whole = |streams: &NativeStreams| match &streams.scopes[..] {
            [scope @ SnapshotScope::Available { .. }] => scope.is_whole(),
            _ => panic!("the list is there"),
        };
        let (mut streams, _) = asked(Flavor::Mysql, "8.4.0", Operational::Clients, true);
        assert_eq!((streams.active().unwrap().way, whole(&streams)), (Way::Usual, true));
        assert!(!streams.finish(Err(denied()), TOOK, &budget()).unwrap());
        assert!(streams.begin(&budget()).unwrap().is_some_and(|source| source.way == Way::WithoutInstruments));
        assert!(!whole(&streams), "this login lacks the right");
        assert!(streams.finish(Ok(()), TOOK, &budget()).unwrap());

        let (mut streams, _) = asked(Flavor::Mariadb, "11.8.9-MariaDB", Operational::Clients, false);
        assert_eq!((streams.active().unwrap().way, whole(&streams)), (Way::WithoutInstruments, false));
        assert!(streams.finish(Err(denied()), TOOK, &budget()).unwrap(), "there is no third way");
        assert!(matches!(&streams.scopes[..], [SnapshotScope::Unavailable { .. }]));
    }

    #[test]
    fn a_long_queue_costs_the_oldest_transaction_only_where_no_text_has_it() {
        let queue = || {
            let nobody = crate::reads::session::Value::Null;
            vec![Rec::from_values(vec![("id", nobody), ("row_waits_now", 1_000u64.into())])]
        };
        let left_out = |flavor, version| {
            let (mut streams, meta) = asked(flavor, version, Operational::ReadViews, true);
            assert!(streams.active().unwrap().operational(queue(), &meta, &budget()).unwrap().is_empty());
            let is_over = streams.finish(Ok(()), TOOK, &budget()).unwrap();
            (streams, meta, is_over)
        };
        let (streams, _, is_over) = left_out(Flavor::Mysql, "5.7.44");
        let [SnapshotScope::Unavailable { failure, .. }] = &streams.scopes[..] else { panic!("nobody is known") };
        assert_eq!((is_over, failure), (true, &SourceFailure::of(&lists::left_out(), rights::PROCESS)));

        let (mut streams, meta, is_over) = left_out(Flavor::Mariadb, "11.8.9-MariaDB");
        assert!(!is_over);
        assert!(streams.begin(&budget()).unwrap().is_some_and(|source| source.way == Way::StatusText));
        let text = vec![Rec::from_values(vec![("Status", "LIST OF TRANSACTIONS FOR EACH SESSION:".into())])];
        assert!(streams.active().unwrap().operational(text, &meta, &budget()).unwrap().is_empty());
        assert!(streams.finish(Ok(()), TOOK, &budget()).unwrap());
        assert!(matches!(&streams.scopes[..], [scope] if scope.is_whole()));
    }

    /// MySQL 9.7 refuses its lists while somebody runs a statement with an image in it. The Performance Schema has the
    /// transactions too, but not how many rows they have locked.
    #[test]
    fn a_source_whose_list_is_refused_comes_from_the_other_lists_and_says_that_it_lacks_something() {
        let marked = || {
            let code = Some(culprit_model::error::DatabaseCode::Number(3854));
            Error::database(ErrorCode::QueryFailed, culprit_model::error::DatabaseFailure::Other, code)
                .with_message("Cannot convert string 'MARKED' from utf8mb4 to utf8mb3")
        };
        for kind in [Operational::ReadViews, Operational::Transactions] {
            let (mut streams, _) = asked(Flavor::Mysql, "9.7.4", kind, true);
            assert!(!streams.finish(Err(marked()), TOOK, &budget()).unwrap(), "{kind:?} is asked again");
            let source = streams.begin(&budget()).unwrap().expect("it is asked again");
            assert_eq!(source.way, Way::OtherLists);
            assert!(streams.finish(Ok(()), TOOK, &budget()).unwrap());
            assert_eq!(part(&streams), Some(&SourcePart::Because(WhyPartial::LeftOut)));

            // Without the Performance Schema it costs only this one source, and nobody reads what the server couldn't show.
            let (mut streams, _) = asked(Flavor::Mysql, "9.7.4", kind, true);
            assert!(!streams.finish(Err(marked()), TOOK, &budget()).unwrap());
            assert!(streams.begin(&budget()).unwrap().is_some());
            assert!(streams.finish(Err(marked()), TOOK, &budget()).unwrap(), "there is no third way");
            let [SnapshotScope::Unavailable { failure, .. }] = &streams.scopes[..] else { panic!("nobody has it") };
            assert_eq!(failure, &SourceFailure::of(&server_lists::refusal(), rights::PROCESS));
            assert!(!format!("{failure:?}").contains("MARKED"));
        }
    }

    /// Only a login that may read `performance_schema` learns who holds a table. Any other one still gets its list.
    #[test]
    fn a_login_that_may_not_see_who_holds_a_table_is_answered_without_it() {
        let denied = || Error::new(ErrorCode::PermissionDenied, "SELECT command denied for table 'metadata_locks'");
        for recipe in [Kind::Tables, Kind::Indexes, Kind::Sequences].map(Recipe::Catalog) {
            let mut streams =
                if recipe == Recipe::Catalog(Kind::Sequences) { started(recipe) } else { listing(recipe, &["orders"]) };
            assert_eq!(streams.held, HeldTables::LeftOut);
            assert!(!streams.finish(Err(denied()), TOOK, &budget()).unwrap(), "{} asks again", recipe.source());
            assert_eq!(streams.held, HeldTables::Asked);
            assert!(streams.begin(&budget()).unwrap().is_some_and(|source| source.recipe == recipe));
            assert!(streams.finish(Err(denied()), TOOK, &budget()).is_err(), "it may not read the list itself");
        }
        let of_mariadb = listing_on(Flavor::Mariadb, Recipe::Catalog(Kind::Sequences), &["orders"]);
        for mut other in [started(Recipe::Catalog(Kind::Columns)), of_mariadb] {
            assert!(other.finish(Err(denied()), TOOK, &budget()).is_err(), "it would be the same statement");
        }
    }

    /// The rows of the tables before are there, and nobody has to throw them away.
    #[test]
    fn a_list_whose_statement_took_too_long_keeps_the_tables_that_it_has() {
        let mut streams = listing(INDEXES, &["customers", "orders"]);
        let rows = vec![index_column("customers", "by_name", 1), index_column("orders", "by_day", 1)];
        assert_eq!(saved(&mut streams, rows, false), [named("customers", "by_name", 1)]);
        assert!(streams.finish(Err(ended(Some(3024))), TOOK, &budget()).unwrap());
        let first = ListedTables::First { read: 1, of: 2, stopped: CollectionStop::TimedOut };
        assert_eq!(part(&streams), Some(&SourcePart::Tables(first)));
        let mut lost = listing(INDEXES, &["customers", "orders"]);
        assert!(objects(&mut lost, vec![index_column("customers", "by_name", 1)], false).unwrap().is_empty());
        assert!(lost.finish(Err(ended(None)), TOOK, &budget()).is_err(), "the session is gone");
    }

    #[test]
    fn a_denied_source_names_the_right_that_it_needs_and_not_those_of_the_whole_read() {
        let after = |recipe: Recipe, error: Error| {
            let mut streams = started(recipe);
            assert!(streams.finish(Err(error), TOOK, &budget()).unwrap());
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
