//! Select and authenticate a native page read on the session provided by the caller.
pub(super) mod relation_list;
mod rows;
mod statements;
#[cfg(test)]
mod tests;
use super::{
    PageRead,
    declaration::{CONTEXT_QUERIES, check_release},
    native::{
        self,
        metadata::{self, Metadata},
        sequences::SequenceRead,
    },
    page::{Answering, Asked, Form, NamesItsServer, Page},
};
use crate::family::{
    statement_history::{StatementMemory, StatementRead},
    statement_selection::Selection,
    statement_texts,
};
use crate::paged_capture::{PageHeader, PageRow};
use crate::settings::cohort::PostgresSettingsContext;
use culprit_check_kit::statement_changes::listed_within;
use culprit_model::{
    Engine, Error, ErrorCode, MeasurementScope, Result, SourceFailure, UtcInstant,
    coverage::{HiddenRows, SourcePart, UnreadAnswer},
    error::Held,
    releases::Releases,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionSubject, CollectionTarget, NativeReadContext, SnapshotRecheck,
    SnapshotScope, SourcePartition,
    list_parts::{ListLimits, SlowStatement, Took},
    query_definitions::seen::SeenStatements,
    text_query::{ArrayParameter, QueryRead, ReadBinding, Row, left_out_rows},
};
use relation_list::RelationList;
pub(super) use statements::statements;
use std::{sync::Arc, time::Duration};

/// What the last complete read of the statement counters leaves for the next one.
pub struct EarlierStatements {
    metadata: Metadata,
    statements: Arc<StatementMemory>,
}

pub struct PageRequest {
    pub owner: Engine,
    pub subject: CollectionSubject,
    pub approved: Option<Releases>,
    pub budget: CollectionBudget,
    pub read: PageRead,
    pub host: String,
    pub port: u16,
    /// Only a read of the statement counters looks at it.
    pub earlier: Option<Arc<EarlierStatements>>,
}

/// A single-use query selected from the observed server layout and visibility.
pub struct PageStatement {
    pub sql: String,
    pub limit: usize,
    pub parameter: Option<ArrayParameter>,
    /// How long the server rests before it.
    pub pause: Duration,
}

pub struct PageObservation {
    request: PageRequest,
    metadata: Metadata,
    /// The server that a read of the whole server is about, as it was at the start.
    instance: Option<NativeReadContext>,
    memory_access: native::memory::Access,
    acquisition: Option<native::local_context::Context>,
    rows_read: usize,
    /// Only for the tables or the indexes, which can need more than one statement.
    list: Option<RelationList>,
    /// Only for the sequences, whose values come in steps.
    sequences: Option<SequenceRead>,
    /// Only for the statement counters.
    statements: Option<StatementRead>,
    unread_texts: Option<UnreadAnswer>,
}

/// So many tables, indexes or sequences go into one statement.
pub(super) const PART: usize = 500;

/// A statement that runs into its time limit loses all that it has read. So it looks nothing more up after three fifths of
/// that time, and has the rest to sort its rows and to send them.
fn list_limits(budget: &CollectionBudget) -> ListLimits {
    ListLimits {
        statement: Duration::from_millis((budget.statement_timeout_ms * 3 / 5).into()),
        read: Duration::from_millis(budget.total_timeout_ms.into()),
        statements: budget.max_queries.saturating_sub(CONTEXT_QUERIES),
        part: PART,
        rows: budget.max_snapshot_rows as usize,
        slow_statement: SlowStatement::EndsTheList,
    }
}

/// At its end the read also asks whether the server hid any sequence.
fn sequence_limits(budget: &CollectionBudget) -> ListLimits {
    let limits = list_limits(budget);
    ListLimits { statements: limits.statements.saturating_sub(1), ..limits }
}

/// How many rows of the server a read takes. Only statements share a record with others.
fn row_limit(page: &Page, budget: &CollectionBudget) -> usize {
    let rows = match page.form {
        Form::StatementCounters => listed_within(budget),
        Form::Once(_) | Form::Relations(..) | Form::Sequences => budget.max_snapshot_rows,
    };
    rows as usize
}

/// Whether a read without an approval names the server that answered.
fn names_its_server(page: &Page, meta: &Metadata) -> bool {
    match page.names_its_server {
        NamesItsServer::Always => true,
        NamesItsServer::If(passes) => passes(meta).is_ok(),
        NamesItsServer::Approved | NamesItsServer::IsItself => false,
    }
}

/// The releases on which an operator can approve this read.
fn can_be_approved_on(read: PageRead) -> Option<Releases> {
    read.page().measured_like.or(read.declared().approval.servers())
}

/// Which server answers, from the start of a read.
#[derive(Default)]
struct Acquired {
    /// For a read of the whole server. It names the server itself.
    instance: Option<NativeReadContext>,
    /// For a read of one database, with the server that holds it.
    database: Option<native::local_context::Context>,
}

impl Acquired {
    fn context(&self) -> Result<Option<NativeReadContext>> {
        match &self.instance {
            Some(server) => Ok(Some(server.clone())),
            None => self.database.as_ref().map(native::local_context::Context::read_context).transpose(),
        }
    }
}

async fn whole_server(io: &mut impl QueryRead, meta: &Metadata) -> Result<NativeReadContext> {
    let server = native::instance::read(io, meta.version).await?.identity;
    let partition = SourcePartition::InstanceLocal { member: Some(server.clone()), epoch: Some(meta.activity_epoch()) };
    Ok(NativeReadContext {
        target: CollectionTarget::Shared(server),
        partition,
        database_writable: None,
        observed_from: meta.at.clone(),
        observed_until: meta.at.clone(),
    })
}

// Opening and closing identity checks around the ordinary four-statement snapshot.
const OWNER_BRACKETED_SNAPSHOT_QUERIES: u32 = 6;

impl PageRequest {
    pub async fn metadata(&self, io: &mut impl QueryRead) -> Result<Metadata> {
        self.require_owner()?;
        metadata::read_context(io, &self.host, self.port, self.read.page().catalogs).await
    }
    fn require_owner(&self) -> Result<()> {
        if self.owner.id() != crate::ID {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        Ok(())
    }

    fn settings(&self, version: u32) -> Option<PostgresSettingsContext> {
        (self.read == PageRead::Settings).then(|| PostgresSettingsContext::new(version.to_string()))
    }

    fn verify_profile_native(&self, metadata: &Metadata) -> Result<()> {
        let measured = can_be_approved_on(self.read).ok_or_else(native::invalid)?;
        check_release(Some(measured), metadata.version)?;
        if let NamesItsServer::If(passes) = self.read.page().names_its_server {
            passes(metadata)?;
        }
        check_release(self.approved, metadata.version)
    }

    fn brackets_owner(&self, meta: &Metadata) -> bool {
        self.budget.max_queries >= OWNER_BRACKETED_SNAPSHOT_QUERIES && names_its_server(self.read.page(), meta)
    }

    /// Whether the read is about the whole server.
    fn is_of_the_server(&self) -> bool {
        matches!(self.read.page().names_its_server, NamesItsServer::IsItself)
    }

    async fn acquire(
        &self,
        io: &mut impl QueryRead,
        meta: &Metadata,
        profile: Option<&dyn ReadBinding>,
    ) -> Result<Acquired> {
        if let Some(binding) = profile {
            binding.ensure_active()?;
            self.verify_profile_native(meta)?;
        } else if !self.brackets_owner(meta) && !self.is_of_the_server() {
            return Ok(Acquired::default());
        }
        let opening = io.connection_generation();
        if profile.is_some() && opening.is_none_or(|generation| generation == 0) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let acquired = if self.is_of_the_server() {
            Acquired { instance: Some(whole_server(io, meta).await?), database: None }
        } else {
            let database = native::local_context::Context::observe(io, meta).await?;
            Acquired { instance: None, database }
        };
        if io.connection_generation() != opening {
            return Err(CollectionStop::SourceChanged.error());
        }
        if let Some(binding) = profile {
            let bound = acquired.context()?.ok_or_else(|| CollectionStop::SourceChanged.error())?;
            binding.bind_native(&bound, opening)?;
        }
        Ok(acquired)
    }

    /// What the server may have left out of this list for want of a right.
    async fn hidden(&self, io: &mut impl QueryRead) -> Option<HiddenRows> {
        let needs = self.read.declared().rights;
        needs.iter().find_map(|need| need.every_row)?;
        let told = native::catalog::Withheld::read(move |sql, limit| async move { io.query(&sql, limit).await }).await;
        HiddenRows::of(needs, &[], |right| told.as_ref().map_or(Held::NotKnown, |told| told.held(right)))
    }

    async fn selection(&self, io: &mut impl QueryRead, meta: &Metadata) -> Result<Option<Selection>> {
        let listed = listed_within(&self.budget);
        if !matches!(self.read.page().form, Form::StatementCounters) || !native::statements::may_exceed(meta, listed)? {
            return Ok(None);
        }
        let sql = native::statements::survey_sql(meta, listed, self.owner.spec())?;
        let [survey] = <[Row; 1]>::try_from(io.query(&sql, 1).await?).map_err(|_| native::invalid())?;
        native::statements::selection(&survey, meta, listed)
    }

    async fn memory_access(&self, io: &mut impl QueryRead, version: u32) -> Result<native::memory::Access> {
        if self.is_of_the_server() {
            native::memory::access(io, version).await
        } else {
            Ok(native::memory::Access::Unsupported)
        }
    }

    fn header(
        &self,
        meta: &Metadata,
        target: CollectionTarget,
        execution: Option<NativeReadContext>,
    ) -> Result<PageHeader> {
        Ok(PageHeader {
            partition: if self.read.page().is_of_its_server {
                execution.as_ref().map_or(SourcePartition::Target, |execution| execution.partition.clone())
            } else if let CollectionTarget::Shared(owner) = &target {
                SourcePartition::InstanceLocal { member: Some(owner.clone()), epoch: Some(meta.activity_epoch()) }
            } else {
                SourcePartition::Target
            },
            database_oid: meta.database_oid_string(),
            postmaster_started_at: culprit_model::time::canonical_time(&meta.started_at)?,
            target,
            read: self.read,
            settings: self.settings(meta.version),
            standby: meta.standby,
            sources: (self.read.page().sources)(meta),
            execution,
            observed_from: meta.at.clone(),
            owner: self.owner,
            max_sql_bytes: self.budget.max_sql_bytes as usize,
            version: meta.version,
        })
    }

    pub async fn describe(
        self,
        io: &mut impl QueryRead,
        meta: Metadata,
        profile: Option<&dyn ReadBinding>,
    ) -> Result<(PageHeader, PageStatement, PageObservation)> {
        self.require_owner()?;
        self.read.declared().on_standby.admits(Some(!meta.standby))?;
        let page = self.read.page();
        let Acquired { instance, database: acquisition } = self.acquire(io, &meta, profile).await?;
        let target = instance.as_ref().map_or_else(|| meta.database.clone().into(), |server| server.target.clone());
        if !self.subject.accepts(&target) {
            return Err(CollectionStop::SourceChanged.error());
        }

        let memory_access = self.memory_access(io, meta.version).await?;
        let limit = row_limit(page, &self.budget) + 1;
        let selection = self.selection(io, &meta).await?;
        let list = match &page.form {
            Form::Relations(kind, _) => Some(RelationList::new(*kind, meta.version, list_limits(&self.budget))),
            _ => None,
        };
        let sequences = matches!(page.form, Form::Sequences)
            .then(|| SequenceRead::new(meta.version, sequence_limits(&self.budget)));
        let one = |sql| PageStatement { sql, limit, parameter: None, pause: Duration::ZERO };
        let statement = match &page.form {
            Form::Once(once) => {
                let asked = Asked {
                    server: &meta,
                    budget: &self.budget,
                    memory: memory_access,
                    profile: self.owner.spec(),
                    limit,
                };
                PageStatement { parameter: once.parameter.map(|parameter| parameter()), ..one((once.sql)(&asked)?) }
            }
            Form::StatementCounters => {
                // Between the two reads another statement can exceed the survey. It mustn't end a read that is full.
                let (chosen, limit) = match &selection {
                    Some(chosen) => (Some(chosen.condition.as_str()), limit - 1),
                    None => (None, limit),
                };
                let bytes = self.budget.max_sql_bytes as usize;
                one(native::statements::query(&meta, false, chosen, limit, bytes, self.owner.spec())?)
            }
            Form::Relations(..) | Form::Sequences => {
                let list = list.as_ref().and_then(RelationList::statement);
                list.or_else(|| sequences.as_ref()?.statement()).ok_or_else(native::invalid)?
            }
        };
        if page.needs_full_visibility && !meta.full_visibility {
            return Err(Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.invalid_source")));
        }
        let execution = acquisition.as_ref().map(native::local_context::Context::read_context).transpose()?;
        let header = self.header(&meta, target, execution)?;
        let statements = matches!(page.form, Form::StatementCounters)
            .then(|| {
                // After a restart, a failover or a change of the extension the counters are other ones.
                let earlier = self.earlier.as_ref().filter(|earlier| earlier.metadata.same_source(&meta));
                let earlier = earlier.map(|earlier| Arc::clone(&earlier.statements));
                let work = native::statements::selected_work(&meta)?;
                Ok::<_, Error>(StatementRead::new(
                    work,
                    MeasurementScope::Database,
                    earlier,
                    selection.map(|chosen| chosen.all),
                ))
            })
            .transpose()?;

        let observation = PageObservation {
            request: self,
            metadata: meta,
            instance,
            memory_access,
            acquisition,
            rows_read: 0,
            list,
            sequences,
            statements,
            unread_texts: None,
        };
        Ok((header, statement, observation))
    }
}

impl PageObservation {
    /// What the next read of the statement counters compares itself with. The caller asks once this read is complete and
    /// its server is still the same. A read that left out a statement leaves nothing either: the next read would take that
    /// statement for a new one, with all that it ever counted.
    pub fn remembered(self) -> Option<Arc<EarlierStatements>> {
        if self.is_cut() {
            return None;
        }
        let statements = Arc::new(self.statements?.remembered()?);
        Some(Arc::new(EarlierStatements { metadata: self.metadata, statements }))
    }

    /// The one statement of this read ended at its limit of rows. A read in parts says itself what it lacks.
    fn is_cut(&self) -> bool {
        left_out_rows(self.rows_read, row_limit(self.request.read.page(), &self.request.budget))
    }

    pub async fn metadata(&self, io: &mut impl QueryRead) -> Result<Metadata> {
        self.request.metadata(io).await
    }

    /// The SQL that sessions have shown of the statements that lead this read. The caller asks after the last rows.
    pub async fn known_statements(&mut self, seen: &dyn SeenStatements) -> Option<PageRow> {
        let (read, database) = (self.statements.as_ref()?, self.metadata.database.clone().into());
        let known = statement_texts::known_of(read, seen, &database, &mut self.unread_texts).await?;
        Some(PageRow::ShownStatements(known))
    }

    /// The server has sent all rows of the last statement. None if there is nothing more to ask for.
    pub fn next_statement(&mut self, took: Took) -> Option<PageStatement> {
        if let Some(sequences) = &mut self.sequences {
            sequences.complete(took);
            return sequences.statement();
        }
        let list = self.list.as_mut()?;
        list.complete(took);
        list.statement()
    }

    /// What the read asks for instead of the statement that ended with this error. None if it can't go on without it.
    pub fn after_refusal(&mut self, error: &Error, took: Took) -> Option<Option<PageStatement>> {
        let sequences = self.sequences.as_mut()?;
        sequences.refused(error, took).then(|| sequences.statement())
    }

    /// The records that come after the last statement.
    pub fn rest(&mut self) -> Result<Vec<PageRow>> {
        let sequences = self.sequences.as_mut().map_or_else(|| Ok(Vec::new()), SequenceRead::sequences)?;
        Ok(sequences.into_iter().map(|sequence| PageRow::Sequence(Box::new(sequence))).collect())
    }

    /// The records of these rows. `last` says that no more rows of this statement follow.
    pub fn decode(&mut self, rows: &[Row], last: bool) -> Result<Vec<PageRow>> {
        let request = &self.request;
        self.rows_read += rows.len();
        if let Some(read) = &mut self.statements {
            return rows::statements(read, rows, last, &self.metadata, self.acquisition.is_some());
        }
        if let Some(read) = &mut self.sequences {
            read.rows(rows, last)?;
            return Ok(Vec::new());
        }
        let answering = Answering {
            server: &self.metadata,
            grammar: request.owner.grammar(),
            is_named: self.acquisition.is_some(),
        };
        let (rows, decode) = match &request.read.page().form {
            Form::Once(once) => (rows, once.decode),
            Form::Relations(_, decode) => (self.list.as_mut().map_or(Ok(rows), |list| list.rows(rows))?, *decode),
            Form::StatementCounters | Form::Sequences => return Err(native::invalid()),
        };
        rows.iter().map(|row| decode(row, &answering)).collect()
    }

    /// Which server answered, for the approval of the read. Only a server that has stayed the same completes it.
    pub fn completed_by(&self, end: &SnapshotRecheck<PostgresSettingsContext>) -> Option<NativeReadContext> {
        match &self.instance {
            Some(server) => end
                .unchanged
                .then(|| NativeReadContext { observed_until: end.observed_until.clone(), ..server.clone() }),
            None => end.execution.as_deref().cloned(),
        }
    }

    pub async fn recheck(
        &self,
        io: &mut impl QueryRead,
        after: Metadata,
    ) -> Result<SnapshotRecheck<PostgresSettingsContext>> {
        let before = &self.metadata;
        let page = self.request.read.page();
        let same_metadata = (page.same_server)(before, &after);
        if self.acquisition.is_some() && !same_metadata {
            return Err(CollectionStop::SourceChanged.error());
        }
        let same_instance = match &self.instance {
            Some(before) => whole_server(io, &after).await?.target == before.target,
            None => true,
        };

        let hidden = self.request.hidden(io).await;
        let memory_after = self.request.memory_access(io, after.version).await?;
        let execution = if let Some(owner) = &self.acquisition {
            let context = native::local_context::complete_observed(io, before, Some(owner), &after)
                .await?
                .ok_or_else(|| CollectionStop::SourceChanged.error())?
                .context;
            Some(Box::new(context))
        } else {
            None
        };
        let observed_until = execution.as_ref().map_or(after.at.clone(), |context| context.observed_until.clone());
        let sources = (page.sources)(before);
        let cut = self.is_cut();
        let part = match &self.list {
            Some(list) => list.part(),
            None if self.sequences.is_some() => self.sequences.as_ref().and_then(SequenceRead::part),
            None if cut && sources.len() == 1 => Some(SourcePart::FirstRows { of: None }),
            // One statement reads all sources of a recipe, so a row that it left out can belong to any of them.
            None => cut.then_some(SourcePart::UnknownRest),
        };
        // Nobody polls a whole server by itself. The first source says for all of them when it was started.
        let mut started_at = self.instance.as_ref().and_then(|_| UtcInstant::parse(&before.started_at).ok());
        Ok(SnapshotRecheck {
            settings_context: self.acquisition.as_ref().and_then(|_| self.request.settings(after.version)),
            execution,
            unchanged: same_metadata && same_instance,
            observed_until,
            scopes: sources
                .into_iter()
                .map(|source| {
                    if source == native::memory::SOURCE_NAME {
                        return match self.memory_access {
                            native::memory::Access::Available => SnapshotScope::Available {
                                source,
                                failure: (memory_after != native::memory::Access::Available)
                                    .then(|| SourceFailure::missing(native::memory::rights(after.version))),
                                unread_counts: Vec::new(),
                                part: part.clone(),
                                unread_texts: None,
                                unread_use: None,
                                other_members: None,
                                unproven_right: None,
                                unplaced: None,
                                hidden_start: None,
                                server_started_at: None,
                            },
                            native::memory::Access::Restricted => SnapshotScope::Unavailable {
                                source,
                                failure: SourceFailure::missing(native::memory::rights(after.version)),
                            },
                            native::memory::Access::Unsupported => SnapshotScope::NotApplicable { source },
                        };
                    }
                    let recovery_scope = (page.is_whole)(&source, before.standby);
                    SnapshotScope::Available {
                        source,
                        failure: (!recovery_scope).then(|| ErrorCode::Unsupported.into()),
                        unread_counts: Vec::new(),
                        part: part.clone(),
                        unread_texts: self.unread_texts.clone(),
                        unread_use: None,
                        other_members: None,
                        unproven_right: None,
                        unplaced: None,
                        hidden_start: None,
                        server_started_at: started_at.take().map(Box::new),
                    }
                    .without_hidden(hidden)
                })
                .collect(),
        })
    }
}
