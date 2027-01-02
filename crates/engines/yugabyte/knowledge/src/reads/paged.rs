//! YSQL page selection, bounded decoding, and final identity evidence on one admitted source.
use super::{
    approval::Approval,
    declaration::{Asked, Form, FormedRead, ListRead, Whose, WithoutRows},
    members,
    native::{
        self,
        metadata::{self, Metadata},
        statements as counters,
    },
};
use crate::{
    family::{
        catalog::{Withheld, withheld_sql},
        statement_history::{StatementMemory, StatementRead},
        statement_texts,
    },
    own_node::UNNAMED,
    paged_capture::{PageHeader, PageRead, PageRow},
    probe::{Identity, KnownServer, Probe},
};
use culprit_check_kit::statement_changes::{CounterEpoch, StatementRecord, listed_within};
use culprit_model::{
    Engine, GrammarProfile, MeasurementScope, Result,
    coverage::{HiddenRows, OtherMembers, SourcePart, UnreadAnswer, WhyPartial},
    error::{DeclaredRight, Held},
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, NativeReadContext, SnapshotRecheck, SnapshotScope,
    query_definitions::seen::SeenStatements,
    text_query::{ArrayParameter, NoticeRead, Row, left_out_rows},
};
use std::{collections::BTreeSet, convert::Infallible, sync::Arc};

/// What the last complete read of the statement counters leaves for the next one.
pub struct EarlierStatements {
    metadata: Metadata,
    columns: BTreeSet<String>,
    statements: Arc<StatementMemory>,
}

/// How the pages of a read are written and read.
#[derive(Clone, Copy)]
pub enum Pages {
    /// Every node keeps its own statements, and a full one has more than a capture. The rows share a record with others.
    Counters,
    Definitions,
    List(List),
}

/// A [`ListRead`] without its type.
#[derive(Clone, Copy)]
pub struct List {
    whose: Whose,
    pub(super) without_rows: WithoutRows,
    all_rows: Option<fn(&Row) -> Result<u64>>,
    sql: fn(&Asked<'_>) -> Result<String>,
    parameter: fn() -> Option<ArrayParameter>,
    decode: fn(&Row, &Asked<'_>) -> Result<PageRow>,
}

impl List {
    const fn of<Read: ListRead>() -> Self {
        assert!(Read::RECIPE.sources.len() == 1, "a list has one source");
        Self {
            whose: Read::WHOSE,
            without_rows: Read::WITHOUT_ROWS,
            all_rows: Read::ALL_ROWS,
            sql: Read::sql,
            parameter: Read::parameter,
            decode: |row, asked| Read::decode(row, asked).map(Into::into),
        }
    }
}

impl<Read: ListRead> FormedRead for Read {
    const FORM: Form = Form::Pages(Pages::List(List::of::<Read>()));

    /// The statement of the list, and the questions that the capture asks around it.
    fn statements(limit: &CollectionBudget, server: &Probe) -> Result<Vec<String>> {
        let node = server.node.as_deref().unwrap_or(UNNAMED);
        let asked = Pages::List(List::of::<Read>()).asked(server, node, limit);
        let mut statements = Vec::new();
        statements.extend(hides_rows(Read::RECIPE.rights).then(withheld_sql));
        statements.extend((Read::WHOSE == Whose::CountedByNode).then(members::sql));
        statements.push(Read::sql(&asked)?);
        if let WithoutRows::MaybeNotKept(kept) = Read::WITHOUT_ROWS {
            statements.push(kept.sql.into());
        }
        Ok(statements)
    }
}

/// Without one of these rights the node leaves something out of a list and says nothing.
fn hides_rows(rights: &[DeclaredRight]) -> bool {
    rights.iter().any(|right| right.every_row.is_some())
}

impl Pages {
    pub(crate) fn whose(self) -> Whose {
        match self {
            Self::Counters | Self::Definitions => Whose::Node,
            Self::List(list) => list.whose,
        }
    }

    fn is_about_statements(self) -> bool {
        matches!(self, Self::Counters | Self::Definitions)
    }

    /// Which node the read asked, and since when that one runs.
    fn execution<Server: KnownServer>(
        self,
        before: &Metadata<Server>,
        after: &Metadata<Server>,
    ) -> Result<Option<NativeReadContext>> {
        let node = || before.completed_action_context(after);
        match self.whose() {
            Whose::Node => node().map(Some).ok_or_else(|| CollectionStop::SourceUnavailable.error()),
            Whose::CountedByNode | Whose::KnownToNode => Ok(node()),
            Whose::SetOnNode | Whose::Database => Ok(None),
        }
    }

    /// How many rows of the node a read takes. Only statements share a record with others.
    fn row_limit(self, budget: &CollectionBudget) -> usize {
        let rows = if matches!(self, Self::Counters) { listed_within(budget) } else { budget.max_snapshot_rows };
        rows as usize
    }

    /// One row more than a list takes says that there are more.
    fn asked<'a>(self, server: &'a Identity, node: &'a str, budget: &'a CollectionBudget) -> Asked<'a> {
        Asked { server, node, budget, rows: self.row_limit(budget) + 1 }
    }

    /// `listed` is the condition for a place in the read, if the node has more statements than it lists. Between the survey
    /// and the read another statement can exceed it, and that mustn't end a read that is full.
    pub(super) fn of_statements(
        self,
        layout: &counters::Layout,
        server: &Probe,
        listed: Option<&str>,
        budget: &CollectionBudget,
        grammar: &GrammarProfile,
    ) -> Result<String> {
        let rows = self.row_limit(budget) + usize::from(listed.is_none());
        let definitions = matches!(self, Self::Definitions);
        layout.query(server, definitions, listed, rows, budget.max_sql_bytes as usize, grammar)
    }
}

pub struct PageQuery {
    pub sql: String,
    pub parameter: Option<ArrayParameter>,
    pub limit: usize,
}

/// What a read knows about its server. Only a read of the statements asks for the instruments.
enum Server {
    Identified(Box<Metadata<Identity>>),
    Instrumented(Box<(Metadata, counters::Layout)>),
}

impl Server {
    fn counting(&self) -> Result<&(Metadata, counters::Layout)> {
        if let Self::Instrumented(counting) = self { Ok(counting) } else { Err(native::invalid()) }
    }
}

/// How the server answered at the end.
struct Ended {
    unchanged: bool,
    at: String,
    execution: Option<NativeReadContext>,
}

impl Ended {
    /// If something else answers at the end, the host drops the read with all its rows.
    fn of<Server: KnownServer>(pages: Pages, before: &Metadata<Server>, after: Metadata<Server>) -> Result<Self> {
        let unchanged = before.same_source(&after);
        let execution = if unchanged { pages.execution(before, &after)? } else { None };
        Ok(Self { unchanged, at: after.probe.borrow().now.clone(), execution })
    }
}

struct Baseline {
    server: Server,
    /// The condition for a place in the read, if the node has more statements than it lists.
    listed: Option<String>,
    notices: u64,
}

pub struct PageCapture {
    host: String,
    port: u16,
    owner: Engine,
    read: PageRead,
    budget: CollectionBudget,
    baseline: Option<Baseline>,
    rows_read: usize,
    /// How many rows the node has. Only a list of tables or indexes says so.
    all_rows: Option<u64>,
    /// Only a read of the statement counters looks at it.
    earlier: Option<Arc<EarlierStatements>>,
    /// Only for the statement counters.
    statements: Option<StatementRead>,
    unread_texts: Option<UnreadAnswer>,
    /// Only for the list of the indexes.
    others: Option<OtherMembers>,
    /// The read got to its end without leaving out a row, and it was one node with one start all the time.
    complete: bool,
}
impl PageCapture {
    pub fn new(host: String, port: u16, owner: Engine, read: PageRead, budget: CollectionBudget) -> Self {
        Self {
            host,
            port,
            owner,
            read,
            budget,
            baseline: None,
            rows_read: 0,
            all_rows: None,
            earlier: None,
            statements: None,
            unread_texts: None,
            others: None,
            complete: false,
        }
    }

    /// Compares the read with an earlier one, if the same node still counts the same way.
    pub fn after(self, earlier: Option<Arc<EarlierStatements>>) -> Self {
        Self { earlier, ..self }
    }

    /// What the node may have left out of this list for want of a right.
    async fn hidden(&self, reader: &mut impl NoticeRead) -> Option<HiddenRows> {
        let needs = self.read.read.declared.rights;
        if !hides_rows(needs) {
            return None;
        }
        let told = Withheld::read(move |sql, limit| async move { reader.query(&sql, limit).await }).await;
        HiddenRows::of(needs, &[], |right| told.as_ref().map_or(Held::NotKnown, |told| told.held(right)))
    }

    pub async fn describe(&mut self, reader: &mut impl NoticeRead, approval: Approval<'_>) -> Result<PageHeader> {
        if self.baseline.is_some() || self.owner.id() != culprit_yugabyte_portable::ID {
            return Err(native::invalid());
        }
        approval.ensure_active()?;
        // A scan has asked other things in the same session before.
        let noticed = reader.notices();
        let meta = metadata::identity(reader, &self.host, self.port).await?;
        approval.admit(reader, &meta)?;
        let pages = self.read.pages;
        if pages.whose().needs_the_name() {
            meta.named()?;
        }
        let description = PageHeader {
            read: self.read,
            target: meta.database.clone(),
            execution: pages.execution(&meta, &meta)?,
            node: meta.node.clone(),
            database_oid: meta.probe.oid,
            version: meta.probe.version.clone(),
            observed_from: meta.probe.now.clone(),
            owner: self.owner,
            max_sql_bytes: self.budget.max_sql_bytes as usize,
        };
        let mut listed = None;
        let server = if pages.is_about_statements() {
            let meta = metadata::with_instruments(reader, meta).await?;
            let layout = counters::Layout::read(reader, &meta, self.owner.spec()).await?;
            if matches!(pages, Pages::Counters) {
                let selection = layout.selection(reader, &meta.probe, listed_within(&self.budget)).await?;
                let (condition, surveyed) = selection.map(|chosen| (chosen.condition, chosen.all)).unzip();
                let earlier = self.earlier.as_ref().filter(|earlier| {
                    earlier.metadata.same_statement_counters(&meta) && earlier.columns == layout.0.columns
                });
                let earlier = earlier.map(|earlier| Arc::clone(&earlier.statements));
                let work = layout.0.selected_work();
                self.statements = Some(StatementRead::new(work, MeasurementScope::Node, earlier, surveyed));
                listed = condition;
            }
            Server::Instrumented(Box::new((meta, layout)))
        } else {
            Server::Identified(Box::new(meta))
        };
        let notices = reader.notices();
        if notices != noticed {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        if pages.whose() == Whose::CountedByNode {
            self.others = Some(members::read(reader, &description.node, |node| self.read.source_on(node)).await?);
        }
        self.baseline = Some(Baseline { server, listed, notices });
        Ok(description)
    }

    pub fn request(&self) -> Result<PageQuery> {
        let before = self.baseline.as_ref().ok_or_else(native::invalid)?;
        let (pages, budget) = (self.read.pages, &self.budget);
        let (sql, parameter) = match (pages, &before.server) {
            (Pages::List(list), Server::Identified(meta)) => {
                ((list.sql)(&pages.asked(&meta.probe, &meta.node, budget))?, (list.parameter)())
            }
            (_, server) => {
                let (meta, layout) = server.counting()?;
                let listed = before.listed.as_deref();
                (pages.of_statements(layout, &meta.probe, listed, budget, self.owner.grammar())?, None)
            }
        };
        Ok(PageQuery { sql, parameter, limit: pages.row_limit(budget) + 1 })
    }

    /// Every row at once, in a session that has other questions too. A capture has one of its own and gets them in batches.
    pub async fn rows(&self, reader: &mut impl NoticeRead) -> Result<Vec<Row>> {
        let PageQuery { sql, parameter, limit } = self.request()?;
        match parameter {
            Some(values) => reader.query_array_rows(&sql, values, limit).await,
            None => reader.query(&sql, limit).await,
        }
    }

    /// The records of these rows. `last` says that no more rows follow.
    pub fn decode(&mut self, rows: &[Row], last: bool) -> Result<Vec<PageRow>> {
        let before = self.baseline.as_ref().ok_or_else(native::invalid)?;
        self.rows_read += rows.len();
        if let Pages::List(List { all_rows: Some(all_rows), .. }) = self.read.pages
            && self.all_rows.is_none()
        {
            self.all_rows = rows.first().map(all_rows).transpose()?;
        }
        if let Some(read) = &mut self.statements {
            let (meta, layout) = before.server.counting()?;
            let samples = rows.iter().map(|row| counters::counters(row, layout, meta)).collect::<Result<_>>()?;
            // An older node says nothing about them, so its reads are never compared.
            let epoch = rows.first().map(crate::family::statements::counter_epoch).transpose()?;
            let records = read.records(epoch.unwrap_or(CounterEpoch::UNKNOWN), samples, last)?;
            let rows = records.into_iter().map(|record| match record {
                StatementRecord::Listed(block) => PageRow::StatementCounters(Box::new(block)),
                StatementRecord::All(all) => PageRow::StatementPopulation(all),
            });
            return Ok(rows.collect());
        }
        let pages = self.read.pages;
        match (pages, &before.server) {
            (Pages::List(list), Server::Identified(meta)) => {
                let asked = pages.asked(&meta.probe, &meta.node, &self.budget);
                rows.iter().map(|row| (list.decode)(row, &asked)).collect()
            }
            (Pages::Definitions, Server::Instrumented(counting)) => rows
                .iter()
                .map(|row| counters::definition(row, &counting.0).map(PageRow::StatementDefinition))
                .collect(),
            // The rows of the counters share a record, and their read has one from `describe` on.
            _ => Err(native::invalid()),
        }
    }

    /// The SQL that sessions have shown of the statements that lead this read. The caller asks after the last rows.
    pub async fn known_statements(&mut self, seen: &dyn SeenStatements) -> Option<PageRow> {
        let database = self.baseline.as_ref()?.server.counting().ok()?.0.database.clone().into();
        let read = self.statements.as_ref()?;
        let known = statement_texts::known_of(read, seen, &database, &mut self.unread_texts).await?;
        Some(PageRow::ShownStatements(known))
    }

    pub async fn recheck(
        &mut self,
        reader: &mut impl NoticeRead,
        approval: Approval<'_>,
    ) -> Result<SnapshotRecheck<Infallible>> {
        let before = self.baseline.as_ref().ok_or_else(native::invalid)?;
        let after = metadata::identity(reader, &self.host, self.port).await?;
        let Ended { unchanged, at, execution } = match &before.server {
            Server::Identified(before) => {
                approval.complete_read(reader, before, &after)?;
                Ended::of(self.read.pages, before, after)?
            }
            Server::Instrumented(counting) => {
                let after = metadata::with_instruments(reader, after).await?;
                approval.complete_read(reader, &counting.0, &after)?;
                Ended::of(self.read.pages, &counting.0, after)?
            }
        };
        let cut = left_out_rows(self.rows_read, self.read.pages.row_limit(&self.budget));
        let hidden = self.hidden(reader).await;
        if let Pages::List(List { without_rows: WithoutRows::MaybeNotKept(kept), .. }) = self.read.pages
            && self.rows_read == 0
            && kept.keeps_none(reader).await?
        {
            return Err((kept.refusal)().into_error());
        }
        let complete = reader.notices() == before.notices;
        self.complete = unchanged && complete && !cut;
        Ok(SnapshotRecheck {
            unchanged,
            observed_until: at,
            settings_context: None,
            execution: execution.map(Box::new),
            scopes: vec![
                SnapshotScope::Available {
                    source: self.read.source().into(),
                    failure: None,
                    unread_counts: Vec::new(),
                    part: cut
                        .then_some(SourcePart::FirstRows { of: self.all_rows })
                        .or((!complete).then_some(SourcePart::Because(WhyPartial::LeftOut))),
                    unread_texts: self.unread_texts.clone(),
                    unread_use: None,
                    other_members: self.others.clone(),
                    unproven_right: None,
                    unplaced: None,
                    hidden_start: None,
                    server_started_at: None,
                }
                .without_hidden(hidden),
            ],
        })
    }

    /// What the next read of the statement counters compares itself with. None if this one isn't complete.
    pub fn remembered(&mut self) -> Option<Arc<EarlierStatements>> {
        if !self.complete {
            return None;
        }
        let statements = Arc::new(self.statements.take()?.remembered()?);
        let Server::Instrumented(counting) = self.baseline.take()?.server else { return None };
        let (metadata, layout) = *counting;
        Some(Arc::new(EarlierStatements { metadata, columns: layout.0.columns, statements }))
    }
}
