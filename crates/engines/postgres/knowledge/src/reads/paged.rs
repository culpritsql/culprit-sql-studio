//! Select and authenticate a native page read on the session provided by the caller.
mod relation_list;
mod rows;
mod statements;
#[cfg(test)]
mod tests;
use super::{
    native::{
        self,
        metadata::{self, Metadata},
        sequences::SequenceRead,
    },
    recipes::{Releases, Route, TELEMETRY, check_release},
};
use crate::family::{
    statement_history::{StatementMemory, StatementRead},
    statement_selection::Selection,
    statement_texts,
};
use crate::paged_capture::{PageHeader, PageRead as Recipe, PageRow};
use crate::settings::cohort::PostgresSettingsContext;
use culprit_check_kit::statement_changes::{MAX_LISTED, listed_within};
use culprit_model::{
    Engine, Error, ErrorCode, MeasurementScope, Result, SourceFailure, UtcInstant,
    coverage::{HiddenRows, SourcePart, UnreadAnswer},
    error::{DeclaredRight, Held},
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionSubject, CollectionTarget, NativeReadContext, SnapshotRecheck,
    SnapshotScope, SourcePartition,
    list_parts::{ListLimits, SlowStatement, Took},
    query_definitions::seen::SeenStatements,
    text_query::{ArrayParameter, QueryRead, ReadBinding, Row, left_out_rows},
};
use relation_list::{Kind, RelationList};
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
    pub recipe: Recipe,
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

/// The rights without which the server leaves something out of a list and says nothing.
fn needs_of(recipe: Recipe) -> &'static [DeclaredRight] {
    match recipe {
        Recipe::Catalog(native::catalog::Kind::Statistics) => crate::family::rights::TABLES,
        Recipe::Sequences => crate::family::rights::SEQUENCES,
        _ => &[],
    }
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
/// A server goes through all of its statements for every read of them, whatever a read lists. The documented default is
/// 5,000. The costs up to this limit are at `statement_selection`.
/// https://www.postgresql.org/docs/18/pgstatstatements.html#PGSTATSTATEMENTS-CONFIG-PARAMS
const MAX_NATIVE_ENTRIES: u32 = 100_000;

/// The session's own setup, two database and member bounds, a survey on a server that can have more statements than the
/// read lists, and one read of the counters without their text.
pub(super) const STATEMENTS_LIMIT: CollectionBudget = CollectionBudget {
    max_snapshot_rows: MAX_LISTED,
    page_rows: 500,
    page_bytes: 512 * 1024,
    total_bytes: 8 * 1024 * 1024,
    max_queries: 7,
    ..TELEMETRY
};

/// External query-text file materialization in `pg_stat_statements(true)` is not bounded by SQL `LIMIT`
/// or a file-size preflight, so no safety policy covers this read. Its limit bounds the session and the output.
pub(super) const DEFINITIONS_LIMIT: CollectionBudget =
    CollectionBudget { total_bytes: 16 * 1024 * 1024, max_sql_bytes: 16 * 1024, max_queries: 6, ..STATEMENTS_LIMIT };

/// The session's own setup, two database and member bounds, and the selected settings.
pub(super) const SETTINGS_LIMIT: CollectionBudget = CollectionBudget {
    max_snapshot_rows: native::settings::capture_rows(),
    page_rows: native::settings::capture_rows(),
    max_queries: 6,
    ..TELEMETRY
};

/// The session's own setup, and two database and member bounds.
const CONTEXT_QUERIES: u32 = 5;

/// The tables or the indexes of a database, in parts if there are many. A database with more than this keeps the first
/// ones by number, and the capture says how many tables there are.
///
/// On PostgreSQL 15 to 18, 2,000 tables with 6,000 indexes cost up to 0.15 s of CPU for the tables and 0.2 s for the
/// indexes.
pub(super) const CATALOG_LIMIT: CollectionBudget = CollectionBudget {
    page_rows: 250,
    page_bytes: 4 * 1024 * 1024,
    total_bytes: 128 * 1024 * 1024,
    max_queries: CONTEXT_QUERIES + 110,
    statement_timeout_ms: 1_000,
    total_timeout_ms: 15_000,
    ..CollectionBudget::upper_limits()
};

/// The sequences of a database, and their values in steps. The list comes in one statement, which looks up the column of
/// each sequence.
pub(super) const SEQUENCES_LIMIT: CollectionBudget = CollectionBudget { statement_timeout_ms: 5_000, ..CATALOG_LIMIT };

/// A statement that runs into its time limit loses all that it has read. So it looks nothing more up after three fifths of
/// that time, and has the rest to sort its rows and to send them.
fn list_limits(budget: &CollectionBudget) -> ListLimits {
    ListLimits {
        statement: Duration::from_millis((budget.statement_timeout_ms * 3 / 5).into()),
        read: Duration::from_millis(budget.total_timeout_ms.into()),
        statements: budget.max_queries.saturating_sub(CONTEXT_QUERIES),
        rows: budget.max_snapshot_rows as usize,
        slow_statement: SlowStatement::EndsTheList,
    }
}

/// At its end the read also asks whether the server hid any sequence.
fn sequence_limits(budget: &CollectionBudget) -> ListLimits {
    let limits = list_limits(budget);
    ListLimits { statements: limits.statements.saturating_sub(1), ..limits }
}

/// What a page lists in several statements if there is much of it.
fn listed(page: Recipe) -> Option<Kind> {
    match page {
        Recipe::Tables => Some(Kind::Tables),
        Recipe::Indexes => Some(Kind::Indexes),
        _ => None,
    }
}

/// The read whose releases a profile for this page may use. The definitions come from the view of the counters.
fn measured_with(page: Recipe) -> Option<Recipe> {
    match page {
        Recipe::Statements | Recipe::Definitions => Some(Recipe::Statements),
        Recipe::Settings
        | Recipe::Tables
        | Recipe::Indexes
        | Recipe::Operational
        | Recipe::InstanceOperational
        | Recipe::Replication
        | Recipe::Sequences
        | Recipe::Cleanup => Some(page),
        Recipe::Catalog(_) => None,
    }
}

/// These reads name the server that answered, with an approval and without one. So both send the same statements, and what
/// was measured before the approval holds after it.
fn always_names_its_server(page: Recipe) -> bool {
    matches!(page, Recipe::Operational | Recipe::Replication | Recipe::Sequences | Recipe::Cleanup)
}

/// Whether a read without an approval names the server that answered. The counters of the statements do it on every release
/// whose view is known completely, also on one that no approval covers.
fn names_its_server(page: Recipe, meta: &Metadata) -> bool {
    always_names_its_server(page)
        || matches!(page, Recipe::Statements | Recipe::Definitions)
            && native::statements::validate_guarded_counters(meta, MAX_NATIVE_ENTRIES).is_ok()
}

/// How many rows of the server a read takes. Only statements share a record with others.
fn row_limit(page: Recipe, budget: &CollectionBudget) -> usize {
    let rows = if page == Recipe::Statements { listed_within(budget) } else { budget.max_snapshot_rows };
    rows as usize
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
        metadata::read_context(io, &self.host, self.port, statements::catalogs(self.recipe)).await
    }
    fn require_owner(&self) -> Result<()> {
        if self.owner.id() != crate::ID {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        Ok(())
    }

    fn settings(&self, version: u32) -> Option<PostgresSettingsContext> {
        matches!(self.recipe, Recipe::Settings).then(|| PostgresSettingsContext::new(version.to_string()))
    }

    fn verify_profile_native(&self, metadata: &Metadata) -> Result<()> {
        let measured = Route::Snapshot(measured_with(self.recipe).ok_or_else(native::invalid)?).declared().approved;
        check_release(Some(measured), metadata.version)?;
        if matches!(self.recipe, Recipe::Statements | Recipe::Definitions) {
            native::statements::validate_guarded_counters(metadata, MAX_NATIVE_ENTRIES)?;
        }
        check_release(self.approved, metadata.version)
    }

    fn brackets_owner(&self, meta: &Metadata) -> bool {
        self.budget.max_queries >= OWNER_BRACKETED_SNAPSHOT_QUERIES && names_its_server(self.recipe, meta)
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
        } else if !self.brackets_owner(meta) && self.recipe != Recipe::InstanceOperational {
            return Ok(Acquired::default());
        }
        let opening = io.connection_generation();
        if profile.is_some() && opening.is_none_or(|generation| generation == 0) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let acquired = if self.recipe == Recipe::InstanceOperational {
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
        let needs = needs_of(self.recipe);
        needs.iter().find_map(|need| need.every_row)?;
        let told = native::catalog::Withheld::read(move |sql, limit| async move { io.query(&sql, limit).await }).await;
        HiddenRows::of(needs, &[], |right| told.as_ref().map_or(Held::NotKnown, |told| told.held(right)))
    }

    async fn selection(&self, io: &mut impl QueryRead, meta: &Metadata) -> Result<Option<Selection>> {
        let listed = listed_within(&self.budget);
        if !matches!(self.recipe, Recipe::Statements) || !native::statements::may_exceed(meta, listed)? {
            return Ok(None);
        }
        let sql = native::statements::survey_sql(meta, listed, self.owner.spec())?;
        let [survey] = <[Row; 1]>::try_from(io.query(&sql, 1).await?).map_err(|_| native::invalid())?;
        native::statements::selection(&survey, meta, listed)
    }

    async fn memory_access(&self, io: &mut impl QueryRead, version: u32) -> Result<native::memory::Access> {
        if matches!(self.recipe, Recipe::InstanceOperational) {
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
            partition: if matches!(self.recipe, Recipe::Statements | Recipe::Definitions | Recipe::Replication) {
                execution.as_ref().map_or(SourcePartition::Target, |execution| execution.partition.clone())
            } else if let CollectionTarget::Shared(owner) = &target {
                SourcePartition::InstanceLocal { member: Some(owner.clone()), epoch: Some(meta.activity_epoch()) }
            } else {
                SourcePartition::Target
            },
            database_oid: meta.database_oid_string(),
            postmaster_started_at: culprit_model::time::canonical_time(&meta.started_at)?,
            target,
            read: self.recipe,
            settings: self.settings(meta.version),
            standby: meta.standby,
            sources: rows::sources(self.recipe, meta),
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
        let Acquired { instance, database: acquisition } = self.acquire(io, &meta, profile).await?;
        let target = instance.as_ref().map_or_else(|| meta.database.clone().into(), |server| server.target.clone());
        if !self.subject.accepts(&target) {
            return Err(CollectionStop::SourceChanged.error());
        }

        let memory_access = self.memory_access(io, meta.version).await?;
        let limit = row_limit(self.recipe, &self.budget) + 1;
        let selection = self.selection(io, &meta).await?;
        let list = listed(self.recipe).map(|kind| RelationList::new(kind, meta.version, list_limits(&self.budget)));
        let sequences = matches!(self.recipe, Recipe::Sequences)
            .then(|| SequenceRead::new(meta.version, sequence_limits(&self.budget)));
        let one = |sql| PageStatement {
            sql,
            limit,
            parameter: matches!(self.recipe, Recipe::Settings).then(native::settings::capture_parameter),
            pause: Duration::ZERO,
        };
        let first = list.as_ref().map(RelationList::statement);
        let first = first.or_else(|| sequences.as_ref().map(SequenceRead::statement));
        let statement = match (&selection, first) {
            // Between the two reads another statement can exceed the survey. It mustn't end a read that is full.
            (Some(chosen), _) => one(native::statements::query(
                &meta,
                false,
                Some(&chosen.condition),
                limit - 1,
                self.budget.max_sql_bytes as usize,
                self.owner.spec(),
            )?),
            (None, Some(first)) => first.ok_or_else(native::invalid)?,
            (None, None) => {
                one(rows::query(self.recipe, &meta, &self.budget, memory_access, self.owner.spec(), limit)?)
            }
        };
        if matches!(self.recipe, Recipe::Replication | Recipe::Cleanup) && !meta.full_visibility {
            return Err(Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.invalid_source")));
        }
        let execution = acquisition.as_ref().map(native::local_context::Context::read_context).transpose()?;
        let header = self.header(&meta, target, execution)?;
        let statements = matches!(self.recipe, Recipe::Statements)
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

    /// The one statement of this read ended at its limit of rows.
    fn is_cut(&self) -> bool {
        let is_one = self.list.is_none() && self.sequences.is_none();
        is_one && left_out_rows(self.rows_read, row_limit(self.request.recipe, &self.request.budget))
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
        let rows = self.list.as_mut().map_or(Ok(rows), |list| list.rows(rows))?;
        rows.iter()
            .map(|row| {
                rows::decode(request.recipe, row, &self.metadata, request.owner.grammar(), self.acquisition.is_some())
            })
            .collect()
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
        let recipe = self.request.recipe;
        let same_metadata = if matches!(recipe, Recipe::Replication) {
            before.same_replication_source(&after)
        } else {
            before.same_source(&after)
        };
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
        let sources = rows::sources(recipe, before);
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
                    let recovery_scope = !matches!(recipe, Recipe::Cleanup)
                        || crate::retention::read::scope_complete(&source, before.standby);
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
