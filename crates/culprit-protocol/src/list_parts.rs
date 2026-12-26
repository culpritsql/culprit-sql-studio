//! How a list of tables or indexes is read that is too long for one statement.
//!
//! The read first asks which tables there are. Then it asks for their rows, one part after the other, and after each part
//! the server gets a pause that is as long as the part took. At the end it asks once more which tables there are. What was
//! created meanwhile is read too. What is gone is named, because its rows are already saved, and whoever judges the list
//! leaves them out. If too many tables came or went, the parts don't make one list.
//!
//! What identifies a table is up to its engine. A number that survives a rename is better than a name. Then the rows of a
//! renamed table are left out as well: another one can have its name now, and the same index would count twice.
use culprit_model::{
    coverage::{ListedTables, SourcePart},
    error_detail::CollectionStop,
};
use std::{cmp::Ordering, collections::BTreeSet, fmt, time::Duration};

/// The names cost little and aren't saved, so a capture with fewer rows can still say how many tables there are.
const MOST_TABLES: usize = culprit_model::limits::MAX_CAPTURE_ROWS as usize;
/// So many tables go into one statement. MariaDB opens each table for its part of the list: with 20,000 tables, the slowest
/// part of 500 took 0.54 s, and one of 1,000 more than a second.
const PART: usize = 500;
/// So many new tables go into one statement. MariaDB compares the name of each of its tables with all of them: with 20,000
/// tables, 200 new ones took up to 1.8 s, and 10 took 0.1 s.
pub const NEW_PART: usize = 40;
/// The first statements about a server that loses the list with a slow one: so many names, and the rows of so many tables.
const CAREFUL_NAMES: usize = 1_000;
const CAREFUL_PART: usize = 50;
/// So much of its time may a read need for the names before it takes the rest of them for too many.
const FOR_NAMES: u32 = 4;
/// The statements of a list that aren't its first parts: its tables twice, what is new at the end, and more parts if some
/// turn out to be too slow and are halved. A list with many tables gets larger parts instead of more of them.
const OTHER_STATEMENTS: u32 = 10;
/// One table of so many may come or go while the list is read, and in a short list this many.
const ONE_CHANGES_OF: usize = 100;
const MAY_CHANGE: usize = 10;
/// At the end the read asks whether it is still the same server.
const CLOSING: Duration = Duration::from_secs(1);

/// What the read asks the server for next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask<'a, Table> {
    /// Which tables there are, in their order: at most so many, and only those behind this one.
    Tables { after: Option<&'a Table>, limit: usize },
    /// The rows of all tables. They are few enough for one statement, so these are the rows of one moment.
    Every,
    /// The rows of these two tables and of all between them.
    Between(&'a Table, &'a Table),
    /// The rows of these tables. They are new.
    New(&'a [Table]),
}

impl<'a, Table> Ask<'a, Table> {
    /// One of each kind, for whoever lists the statements that a read can send.
    pub fn of_each_kind(table: &'a Table) -> [Self; 4] {
        [
            Self::Tables { after: None, limit: MOST_TABLES + 1 },
            Self::Every,
            Self::Between(table, table),
            Self::New(std::slice::from_ref(table)),
        ]
    }
}

/// A table of a list. Its order is one that the server can follow too, and two equal ones are the same table.
pub trait ListedTable: Clone + Ord + ToString {
    /// Whether the server still has it under this name.
    fn has_name_of(&self, now: &Self) -> bool;
}

/// Nothing but the name says which table it is.
impl ListedTable for String {
    fn has_name_of(&self, _: &Self) -> bool {
        true
    }
}

/// A table with a number that survives a rename, and the name that it had. The number alone says which table it is.
#[derive(Clone, Debug)]
pub struct Numbered<Number> {
    pub number: Number,
    pub name: String,
}
impl<Number: Ord> PartialEq for Numbered<Number> {
    fn eq(&self, other: &Self) -> bool {
        self.number == other.number
    }
}
impl<Number: Ord> Eq for Numbered<Number> {}
impl<Number: Ord> PartialOrd for Numbered<Number> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl<Number: Ord> Ord for Numbered<Number> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.number.cmp(&other.number)
    }
}
impl<Number: fmt::Display> fmt::Display for Numbered<Number> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.number.fmt(f)
    }
}
impl<Number: Copy + Ord + fmt::Display> ListedTable for Numbered<Number> {
    fn has_name_of(&self, now: &Self) -> bool {
        self.name == now.name
    }
}

/// What a statement costs the read if it reaches its time limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlowStatement {
    /// The list ends there and keeps what it has. So its names come in one statement.
    EndsTheList,
    /// The server ends the session, and nobody can confirm any more what came before. So the read begins with a few names
    /// and a few tables, and asks for more only after an answer that was quick.
    LosesTheList,
}

/// How long the server may work on one statement, how long the whole read may take with its pauses, how many statements it
/// may send for the list, and how many tables or indexes a capture may save.
#[derive(Clone, Copy, Debug)]
pub struct ListLimits {
    pub statement: Duration,
    pub read: Duration,
    pub statements: u32,
    pub rows: usize,
    pub slow_statement: SlowStatement,
}

impl ListLimits {
    /// How much the next statement asks for, after one that asked for `size`.
    fn next_size(&self, size: usize, largest: usize, took: Duration) -> usize {
        if took * 2 > self.statement {
            (size / 2).max(1)
        } else if took * 16 < self.statement {
            (size * 4).min(largest)
        } else if took * 4 < self.statement {
            (size * 2).min(largest)
        } else {
            size
        }
    }
}

/// How long a statement took, and how long ago the read began when it had ended.
#[derive(Clone, Copy, Debug)]
pub struct Took {
    pub statement: Duration,
    pub read: Duration,
}

#[derive(Debug)]
enum Step {
    Tables,
    Every,
    /// Up to this table, not including it.
    Part(usize),
    TablesAgain,
    New,
    Done(Option<SourcePart>),
}

#[derive(Debug)]
pub struct ListInParts<Table> {
    limits: ListLimits,
    step: Step,
    asked: u32,
    /// Those that there were at the beginning, in their order. Each has the name that it had when its rows came.
    tables: Vec<Table>,
    /// There are more than one read lists.
    has_more: bool,
    /// Those that have come of the ones that there are now, how many the next statement asks for, and how long the server
    /// worked and rested for them.
    names: Vec<Table>,
    names_size: usize,
    to_ask: Duration,
    /// Everything about the first so many tables has come.
    read: usize,
    /// How many rows the capture has, and the table that the last one is about. Once it has no place for another row, it's
    /// the first table that lacks one.
    rows: usize,
    at: Option<Table>,
    full: Option<CollectionStop>,
    /// How many tables the next part has, and at most.
    size: usize,
    largest: usize,
    /// How long the slowest part took, and what the server rests now.
    slowest: Duration,
    pause: Duration,
    /// Tables that weren't there at the beginning and still have rows.
    came: BTreeSet<Table>,
    /// How many tables there were at the end, and which of them have no rows yet.
    at_the_end: usize,
    new: Vec<Table>,
    gone: Vec<Table>,
}

impl<Table: ListedTable> ListInParts<Table> {
    pub fn new(limits: ListLimits) -> Self {
        let (names_size, size) = match limits.slow_statement {
            SlowStatement::EndsTheList => (MOST_TABLES + 1, PART),
            SlowStatement::LosesTheList => (CAREFUL_NAMES, CAREFUL_PART),
        };
        Self {
            limits,
            step: Step::Tables,
            asked: 0,
            tables: Vec::new(),
            has_more: false,
            names: Vec::new(),
            names_size,
            to_ask: Duration::ZERO,
            read: 0,
            rows: 0,
            at: None,
            full: None,
            size,
            largest: PART,
            slowest: Duration::ZERO,
            pause: Duration::ZERO,
            came: BTreeSet::new(),
            at_the_end: 0,
            new: Vec::new(),
            gone: Vec::new(),
        }
    }

    /// None once the list has ended.
    pub fn ask(&self) -> Option<Ask<'_, Table>> {
        Some(match self.step {
            Step::Tables | Step::TablesAgain => Ask::Tables { after: self.names.last(), limit: self.names_limit() },
            Step::Every => Ask::Every,
            Step::Part(end) => Ask::Between(&self.tables[self.read], &self.tables[end - 1]),
            Step::New => Ask::New(self.next_new()),
            Step::Done(_) => return None,
        })
    }

    /// How long the server rests before the next question.
    pub fn pause(&self) -> Duration {
        self.pause
    }

    /// The answer to [`Ask::Tables`].
    pub fn tables(&mut self, names: Vec<Table>, took: Took) {
        self.answered(took);
        self.to_ask += took.statement;
        let is_last = names.len() < self.names_limit();
        self.names.extend(names);
        if !is_last && self.names.len() <= MOST_TABLES {
            // The server rests before it is asked for more names.
            self.to_ask += took.statement;
            self.names_size = self.limits.next_size(self.names_size, MOST_TABLES + 1, took.statement);
            if self.has_time_for_names(took) {
                return;
            }
            if let Step::TablesAgain = self.step {
                return self.end_at(self.read, self.tables.len(), CollectionStop::TimedOut);
            }
        }
        self.has_more |= !is_last;
        let mut tables = std::mem::take(&mut self.names);
        tables.sort_unstable();
        if let Step::TablesAgain = self.step {
            return self.compare(tables, took);
        }
        let parts = self.limits.statements.saturating_sub(OTHER_STATEMENTS).max(1);
        self.largest = PART.max(tables.len().div_ceil(parts as usize));
        if self.limits.slow_statement == SlowStatement::EndsTheList {
            self.size = self.largest;
        }
        self.tables = tables;
        if self.has_more || self.tables.len() > self.size.min(PART) {
            self.next_part(took);
        } else {
            self.step = Step::Every;
        }
    }

    /// A row about this table has come.
    pub fn row_of(&mut self, table: &Table) {
        if self.full.is_some() || self.at.as_ref().is_some_and(|at| at == table) {
            return;
        }
        match self.tables.binary_search(table) {
            Ok(known) if !self.tables[known].has_name_of(table) => self.tables[known] = table.clone(),
            Ok(_) => {}
            Err(_) => drop(self.came.replace(table.clone())),
        }
        self.at = Some(table.clone());
    }

    /// Whether the capture has a place for this table, or for this index of it.
    pub fn takes(&mut self, table: &Table) -> bool {
        if self.full.is_none() && self.rows == self.limits.rows {
            self.has_no_room_for(table, CollectionStop::RowLimit);
        }
        let takes = self.full.is_none();
        self.rows += usize::from(takes);
        takes
    }

    /// The capture is full, so it takes neither this row of the table nor any later one.
    pub fn has_no_room_for(&mut self, table: &Table, limit: CollectionStop) {
        if self.full.is_none() {
            (self.full, self.at) = (Some(limit), Some(table.clone()));
        }
    }

    /// Every row that this statement asked for has come.
    pub fn complete(&mut self, took: Took) {
        self.answered(took);
        if let Some(limit) = self.full {
            return self.cut(limit);
        }
        self.at = None;
        match self.step {
            Step::Part(end) => {
                self.read = end;
                self.slowest = self.slowest.max(took.statement);
                self.size = self.limits.next_size(self.size, self.largest, took.statement);
                self.next_part(took);
            }
            Step::Every => self.end(None),
            Step::New => {
                self.slowest = self.slowest.max(took.statement);
                self.new.drain(..self.next_new().len());
                self.ask_for_new(took);
            }
            Step::Tables | Step::TablesAgain | Step::Done(_) => {}
        }
    }

    /// The statement ended before its last row. Nobody knows whether everything about the table of the last one has come,
    /// and of those after it, nothing has.
    pub fn cut(&mut self, stopped: CollectionStop) {
        let (read, of) = match self.step {
            Step::New => (self.at_the_end - self.new.len(), self.at_the_end),
            _ => {
                let before = self.at.as_ref().map_or(0, |at| self.tables.partition_point(|table| table < at));
                (self.read.max(before), self.tables.len())
            }
        };
        self.end_at(read, of, stopped);
    }

    /// What the list lacks, or has too much of. Asked once it has ended.
    pub fn part(&self) -> Option<&SourcePart> {
        if let Step::Done(part) = &self.step { part.as_ref() } else { None }
    }

    fn answered(&mut self, took: Took) {
        self.asked += 1;
        self.pause = took.statement;
    }

    fn end(&mut self, part: Option<SourcePart>) {
        self.step = Step::Done(part);
    }

    /// `of` is only a part of the tables if there are more than one read lists.
    fn end_at(&mut self, read: usize, of: usize, stopped: CollectionStop) {
        self.end(Some(if self.has_more || of == 0 {
            SourcePart::FirstRows { of: None }
        } else {
            let (read, of) = (read.min(of - 1) as u64, of as u64);
            SourcePart::Tables(ListedTables::First { read, of, stopped })
        }));
    }

    fn end_whole(&mut self) {
        let gone: Vec<_> = self.gone.iter().map(ToString::to_string).collect();
        self.end((!gone.is_empty()).then_some(SourcePart::Tables(ListedTables::Without { gone })));
    }

    fn names_limit(&self) -> usize {
        self.names_size.min(MOST_TABLES + 1 - self.names.len())
    }

    /// Whether the read can go on asking for names. At its beginning, it needs most of its time for the rows, and as much
    /// as now for the names at its end.
    fn has_time_for_names(&self, took: Took) -> bool {
        let is_early = !matches!(self.step, Step::Tables) || took.read * FOR_NAMES <= self.limits.read;
        is_early && self.has_time(took, self.slowest.max(took.statement)) && self.asked < self.limits.statements
    }

    fn has_time(&self, took: Took, needs: Duration) -> bool {
        took.read + self.pause + needs + CLOSING <= self.limits.read
    }

    fn next_part(&mut self, took: Took) {
        if self.read < self.tables.len() {
            // The part, its pause and the question which tables there are now.
            let needs = self.slowest * 2 + self.to_ask;
            if !self.has_time(took, needs) {
                self.end_at(self.read, self.tables.len(), CollectionStop::TimedOut);
            } else if self.asked + 2 >= self.limits.statements {
                self.end_at(self.read, self.tables.len(), CollectionStop::QueryLimit);
            } else {
                self.step = Step::Part((self.read + self.size).min(self.tables.len()));
            }
        } else if self.has_more {
            self.end_at(self.read, self.tables.len(), CollectionStop::RowLimit);
        } else {
            self.to_ask = Duration::ZERO;
            self.step = Step::TablesAgain;
        }
    }

    fn compare(&mut self, now: Vec<Table>, took: Took) {
        if self.has_more {
            return self.end_at(0, now.len(), CollectionStop::RowLimit);
        }
        let is_there = |table: &Table| now.binary_search(table).is_ok_and(|known| table.has_name_of(&now[known]));
        let created: Vec<_> = now.iter().filter(|table| self.tables.binary_search(table).is_err()).cloned().collect();
        let gone: Vec<_> = self.tables.iter().filter(|table| !is_there(table)).cloned().collect();
        // A rename is one change, also if a name goes and another one comes.
        let changed = created.len().max(gone.len());
        let allowed = MAY_CHANGE.max(self.tables.len() / ONE_CHANGES_OF);
        if changed > allowed {
            let (changed, of, allowed) = (changed as u64, self.tables.len() as u64, allowed as u64);
            return self.end(Some(SourcePart::Tables(ListedTables::Changed { changed, of, allowed })));
        }
        self.at_the_end = now.len();
        // A table can also come and go between the two questions, and have rows in a part.
        self.gone = gone.into_iter().chain(self.came.iter().filter(|table| !is_there(table)).cloned()).collect();
        self.new = created.into_iter().filter(|table| !self.came.contains(table)).collect();
        self.ask_for_new(took);
    }

    fn next_new(&self) -> &[Table] {
        &self.new[..self.new.len().min(NEW_PART)]
    }

    fn ask_for_new(&mut self, took: Took) {
        let read = self.at_the_end - self.new.len();
        if self.new.is_empty() {
            self.end_whole();
        } else if !self.has_time(took, self.slowest) {
            self.end_at(read, self.at_the_end, CollectionStop::TimedOut);
        } else if self.asked >= self.limits.statements {
            self.end_at(read, self.at_the_end, CollectionStop::QueryLimit);
        } else {
            self.step = Step::New;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: fn(u64) -> Duration = Duration::from_millis;
    const LIMITS: ListLimits = ListLimits {
        statement: Duration::from_millis(900),
        read: Duration::from_millis(15_000),
        statements: 110,
        rows: 100_000,
        slow_statement: SlowStatement::EndsTheList,
    };
    const CAREFUL: ListLimits = ListLimits { slow_statement: SlowStatement::LosesTheList, ..LIMITS };

    impl ListedTable for u32 {
        fn has_name_of(&self, _: &Self) -> bool {
            true
        }
    }

    /// What happens to the tables of a server.
    type Change = fn(&mut BTreeSet<u32>);

    /// A server with numbered tables, and a clock that also counts the pauses.
    struct Server {
        tables: BTreeSet<u32>,
        now: Duration,
        /// How long one table of a part takes.
        each: Duration,
        /// How many names each question about them brought, and how many tables each part had.
        names: Vec<usize>,
        parts: Vec<usize>,
        /// Which tables have rows in the list.
        rows: Vec<u32>,
        /// What happens after so many parts.
        change: Option<(usize, Change)>,
    }

    impl Server {
        fn with(tables: u32, each: Duration) -> Self {
            let tables = (0..tables).collect();
            Self { tables, now: MS(0), each, names: vec![], parts: vec![], rows: vec![], change: None }
        }

        fn changing(tables: u32, after: usize, change: Change) -> Self {
            Self { change: Some((after, change)), ..Self::with(tables, MS(1) / 10) }
        }

        fn took(&mut self, statement: Duration) -> Took {
            self.now += statement;
            Took { statement, read: self.now }
        }

        fn list(&mut self) -> ListInParts<u32> {
            self.list_within(LIMITS)
        }

        fn list_within(&mut self, limits: ListLimits) -> ListInParts<u32> {
            let mut list = ListInParts::new(limits);
            while let Some(ask) = list.ask() {
                self.now += list.pause();
                let rows: Vec<u32> = match ask {
                    Ask::Tables { after, limit } => {
                        let behind = after.map_or(0, |after| after + 1);
                        let names: Vec<_> = self.tables.range(behind..).take(limit).copied().collect();
                        self.names.push(names.len());
                        let took = self.took(MS(10));
                        list.tables(names, took);
                        continue;
                    }
                    Ask::Every => self.tables.iter().copied().collect(),
                    Ask::Between(first, last) => self.tables.range(first..=last).copied().collect(),
                    Ask::New(tables) => tables.iter().filter(|table| self.tables.contains(table)).copied().collect(),
                };
                rows.iter().for_each(|table| list.row_of(table));
                self.parts.push(rows.len());
                let took = self.took(self.each * rows.len() as u32);
                self.rows.extend(rows);
                list.complete(took);
                if let Some((_, change)) = self.change.take_if(|(after, _)| *after == self.parts.len()) {
                    change(&mut self.tables);
                }
            }
            list
        }
    }

    fn part(list: &ListInParts<u32>) -> Option<ListedTables> {
        match list.part() {
            Some(SourcePart::Tables(tables)) => Some(tables.clone()),
            None => None,
            part => panic!("{part:?}"),
        }
    }

    #[test]
    fn a_short_list_is_one_statement_and_a_long_one_rests_after_each_part_as_long_as_the_part_took() {
        for (tables, parts) in [(0, vec![0]), (500, vec![500]), (1_200, vec![500, 500, 200])] {
            let mut server = Server::with(tables, MS(1) / 10);
            let list = server.list();
            assert_eq!((part(&list), &server.parts, server.rows.len()), (None, &parts, tables as usize));
        }
        // 40 parts of 100 ms with as much rest, and the tables before and after.
        let mut server = Server::with(20_000, MS(1) / 5);
        assert!(part(&server.list()).is_none());
        assert_eq!((server.parts.len(), server.now), (40, MS(10 + 10 + 40 * 200 + 10)));
        // The parts of a very long list are larger, so that there aren't too many statements.
        let mut server = Server::with(100_000, MS(1) / 100);
        assert!(part(&server.list()).is_none());
        assert_eq!(server.parts, vec![1_000; 100]);
    }

    #[test]
    fn a_list_that_would_need_more_than_its_time_ends_before_and_says_how_far_it_came() {
        let mut server = Server::with(20_000, MS(2) / 5);
        let list = server.list();
        let Some(ListedTables::First { read, of: 20_000, stopped: CollectionStop::TimedOut }) = part(&list) else {
            panic!("{list:?}")
        };
        assert_eq!((read, server.rows.len()), (17_000, 17_000));
        assert!(server.now + CLOSING <= LIMITS.read, "{:?}", server.now);
        // A statement that runs into its own limit ends the list as well. What it has sent may be half a table.
        let mut list = ListInParts::new(LIMITS);
        let took = Took { statement: MS(10), read: MS(10) };
        list.tables((0..2_000).collect(), took);
        list.complete(took);
        for (at, read) in [(None, 500), (Some(620), 620)] {
            let mut list = ListInParts {
                tables: list.tables.clone(),
                names: vec![],
                came: BTreeSet::new(),
                new: vec![],
                gone: vec![],
                step: Step::Part(1_000),
                ..list
            };
            at.iter().for_each(|at| list.row_of(at));
            list.cut(CollectionStop::TimedOut);
            assert_eq!(part(&list), Some(ListedTables::First { read, of: 2_000, stopped: CollectionStop::TimedOut }));
        }
    }

    #[test]
    fn a_part_that_took_too_long_makes_the_next_ones_smaller_until_they_are_fast_again() {
        let mut list = ListInParts::new(LIMITS);
        let took = |statement| Took { statement: MS(statement), read: MS(1_000) };
        list.tables((0..10_000).collect(), took(10));
        let mut size = |statement| {
            list.complete(took(statement));
            let Some(Ask::Between(first, last)) = list.ask() else { panic!("another part") };
            last - first + 1
        };
        assert_eq!([500, 451, 300, 200, 200].map(&mut size), [250, 125, 125, 250, 500]);
    }

    #[test]
    fn tables_that_come_and_go_between_two_parts_are_read_once_or_named_as_gone() {
        // An online change of a schema: the copy takes the place of the table, which gets another name.
        let renamed = |tables: &mut BTreeSet<u32>| {
            tables.remove(&10);
            tables.insert(5_000);
        };
        let mut server = Server::changing(1_200, 1, renamed);
        let list = server.list();
        assert_eq!(part(&list), Some(ListedTables::Without { gone: vec!["10".into()] }));
        assert_eq!(
            (server.rows.iter().filter(|table| **table == 5_000).count(), &server.parts[..]),
            (1, &[500, 500, 200, 1][..])
        );

        // Many new ones come in several statements.
        let mut server = Server::changing(5_000, 1, |tables| tables.extend(10_000..10_050));
        assert_eq!(part(&server.list()), None);
        assert_eq!((&server.parts[..10], &server.parts[10..]), (&[500; 10][..], &[40, 10][..]));

        // What comes into a part that is still to be read has its rows already. A second row would break the capture.
        let mut server = Server::changing(1_200, 1, |tables| {
            tables.insert(700);
        });
        server.tables.remove(&700);
        assert_eq!(part(&server.list()), None);
        assert_eq!(server.rows.iter().filter(|table| **table == 700).count(), 1);
    }

    #[test]
    fn a_read_with_few_statements_gets_larger_parts_and_ends_if_they_are_too_large_for_the_server() {
        let limits = ListLimits { statements: 30, ..LIMITS };
        let took = |statement| Took { statement, read: MS(10) };
        let first = |statement| {
            let mut list = ListInParts::new(limits);
            list.tables((0..40_000_u32).collect(), took(MS(1)));
            let mut parts = vec![];
            while let Some(Ask::Between(first, last)) = list.ask() {
                parts.push(last - first + 1);
                list.complete(took(statement));
            }
            (parts, list.part().cloned())
        };
        assert_eq!(first(MS(100)), (vec![2_000; 20], None));
        let (parts, part) = first(MS(800));
        assert_eq!((parts[..4].to_vec(), parts.len()), (vec![2_000, 1_000, 500, 250], 27));
        let Some(SourcePart::Tables(ListedTables::First { read, of: 40_000, stopped })) = part else {
            panic!("a part")
        };
        assert_eq!((read, stopped), (parts.iter().map(|part| u64::from(*part)).sum(), CollectionStop::QueryLimit));
    }

    #[test]
    fn a_capture_without_a_place_for_the_next_index_ends_at_its_table() {
        let took = Took { statement: MS(1), read: MS(10) };
        let mut list = ListInParts::new(ListLimits { rows: 3, ..LIMITS });
        list.tables((0..4).collect(), took);
        let saved = [0, 1, 1, 2, 3].map(|table| {
            list.row_of(&table);
            list.takes(&table)
        });
        assert_eq!(saved, [true, true, true, false, false]);
        list.complete(took);
        assert_eq!(part(&list), Some(ListedTables::First { read: 2, of: 4, stopped: CollectionStop::RowLimit }));
    }

    /// Two tables that swap their names have one row under the same name each. Only one of them has it now.
    #[test]
    fn rows_under_a_name_that_their_table_no_longer_has_are_left_out_although_its_number_is_the_same() {
        let took = Took { statement: MS(1), read: MS(10) };
        let table = |number, name: &str| Numbered { number, name: name.into() };
        let gone = |read: &[Numbered<u32>], now: &[Numbered<u32>]| {
            let mut list = ListInParts::new(LIMITS);
            let others = (10..700).map(|number| table(number, "other"));
            let all = |tables: &[Numbered<u32>]| tables.iter().cloned().chain(others.clone()).collect::<Vec<_>>();
            list.tables(all(&[table(1, "orders"), table(2, "orders_new")]), took);
            for row in read {
                list.row_of(row);
            }
            list.complete(took);
            list.complete(took);
            list.tables(all(now), took);
            assert!(list.ask().is_none());
            match list.part() {
                Some(SourcePart::Tables(ListedTables::Without { gone })) => gone.clone(),
                None => vec![],
                part => panic!("{part:?}"),
            }
        };
        let swapped = [table(1, "orders_old"), table(2, "orders")];
        // The first one was read before they were swapped, and the second one before or after it.
        assert_eq!(gone(&[table(1, "orders"), table(2, "orders")], &swapped), ["1"]);
        assert_eq!(gone(&[table(1, "orders"), table(2, "orders_new")], &swapped), ["1", "2"]);
        assert!(gone(&swapped, &swapped).is_empty(), "both rows have the names of now");
    }

    #[test]
    fn a_table_that_came_and_went_during_the_read_is_named_too() {
        let mut list = ListInParts::new(LIMITS);
        let took = Took { statement: MS(1), read: MS(10) };
        list.tables((0..600).map(|table| table * 2).collect(), took);
        list.row_of(&3);
        list.complete(took);
        list.complete(took);
        list.tables((0..600).map(|table| table * 2).collect(), took);
        assert!(list.ask().is_none());
        assert_eq!(part(&list), Some(ListedTables::Without { gone: vec!["3".into()] }));
    }

    #[test]
    fn a_list_whose_tables_change_too_much_says_how_many_and_how_many_may() {
        for (tables, new, allowed) in [(1_000, 11, 10), (3_000, 31, 30)] {
            for new in [new - 1, new] {
                let mut list = ListInParts::new(LIMITS);
                let took = Took { statement: MS(1), read: MS(10) };
                list.tables((0..tables).collect(), took);
                while let Some(Ask::Between(..)) = list.ask() {
                    list.complete(took);
                }
                list.tables((0..tables + new).collect(), took);
                if u64::from(new) > allowed {
                    let (changed, of) = (new.into(), tables.into());
                    assert_eq!(part(&list), Some(ListedTables::Changed { changed, of, allowed }));
                } else {
                    assert_eq!(list.ask(), Some(Ask::New(&(tables..tables + new).collect::<Vec<_>>()[..])));
                }
            }
        }
    }

    #[test]
    fn a_list_with_more_tables_than_a_read_asks_for_never_claims_to_know_how_many_there_are() {
        let mut list = ListInParts::new(LIMITS);
        let took = Took { statement: MS(1), read: MS(10) };
        list.tables((0..=MOST_TABLES as u32).collect(), took);
        while let Some(Ask::Between(..)) = list.ask() {
            list.complete(took);
        }
        assert_eq!((list.ask(), list.part()), (None, Some(&SourcePart::FirstRows { of: None })));
    }

    /// SQL Server ends the session with a statement that takes too long.
    #[test]
    fn a_read_that_a_slow_statement_would_lose_begins_with_little_and_asks_for_more_after_a_quick_answer() {
        let mut server = Server::with(6_000, MS(1) / 10);
        assert!(part(&server.list_within(CAREFUL)).is_none());
        // Before the parts, and again after them.
        assert_eq!(server.names, [1_000, 4_000, 1_000, 6_000]);
        assert_eq!((&server.parts[..4], server.parts[4..].iter().sum::<usize>()), (&[50, 200, 500, 500][..], 4_750));
        let mut server = Server::with(50, MS(1) / 10);
        assert!(part(&server.list_within(CAREFUL)).is_none());
        assert_eq!((server.names, server.parts), (vec![50], vec![50]));
        // Each table takes 4 ms, so that 200 would take almost the whole time of a statement.
        let mut server = Server::with(600, MS(4));
        assert!(part(&server.list_within(CAREFUL)).is_none());
        assert_eq!(server.parts, [50, 100, 100, 100, 100, 100, 50]);
    }

    #[test]
    fn a_read_that_needs_too_long_for_the_names_lists_the_tables_that_it_knows() {
        let mut list = ListInParts::new(CAREFUL);
        let mut now = MS(0);
        let mut took = |statement| {
            now += statement;
            Took { statement, read: now }
        };
        let mut known = 0_u32;
        while let Some(Ask::Tables { after, limit }) = list.ask() {
            assert_eq!((after.copied(), limit), (known.checked_sub(1), 1_000));
            list.tables((known..known + 1_000).collect(), took(MS(400)));
            known += 1_000;
        }
        assert_eq!(known, 10_000, "a quarter of the time is over");
        while let Some(Ask::Between(..)) = list.ask() {
            list.complete(took(MS(10)));
        }
        assert_eq!(list.part(), Some(&SourcePart::FirstRows { of: None }));

        // Every table has its rows, but the read can't find out any more which ones there still are.
        let mut list = ListInParts::new(CAREFUL);
        list.tables((0..600).collect(), took(MS(10)));
        while let Some(Ask::Between(..)) = list.ask() {
            list.complete(Took { statement: MS(100), read: MS(1_000) });
        }
        list.tables((0..1_000).collect(), Took { statement: MS(900), read: MS(13_500) });
        assert_eq!(part(&list), Some(ListedTables::First { read: 599, of: 600, stopped: CollectionStop::TimedOut }));
    }

    #[test]
    fn a_capture_without_room_for_the_bytes_of_a_row_ends_at_its_table_too() {
        let took = Took { statement: MS(1), read: MS(10) };
        let mut list = ListInParts::new(LIMITS);
        list.tables((0..4).collect(), took);
        assert!(list.takes(&0) && list.takes(&1));
        list.has_no_room_for(&2, CollectionStop::ByteLimit);
        assert!(!list.takes(&3));
        list.complete(took);
        assert_eq!(part(&list), Some(ListedTables::First { read: 2, of: 4, stopped: CollectionStop::ByteLimit }));
    }
}
