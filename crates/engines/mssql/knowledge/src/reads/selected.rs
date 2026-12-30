//! Reads about one object that a request names. The server and the object prove themselves before the rows and again after
//! them, so every row is about that object in one process.
use super::{Listed, ReadRow, Repeats};
use crate::{
    activity::reads::ActivityContext,
    dataset::{DatasetFacts, MssqlDataset, PlainSubject, SAMPLES, Unscoped},
    facts::{
        MssqlFact,
        selected::source_coverage,
        snapshot::{FactIn, OwnSource},
    },
    focused_recipe::MssqlFocusedRecipeKind,
    local_source::Context,
    resources::reads::{admission::admit_resources, instance_admission::admit_instance_resources},
    row::invalid_data,
    session::{FrozenDeclaration, FrozenRequest, Opening, ReadError, SqlServerSession, clock},
};
use culprit_model::{Error, ErrorCode, ObservationBounds, Result, SourceState, StateSourceCoverage, locate_error};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::{
    CollectionStop, DatasetFields, NativeReadContext, own_rows::HostRow, recipes::RecipeSubject, saved_report::OwnRead,
};
use serde::Serialize;
use std::{any::Any, collections::BTreeSet};

#[async_trait::async_trait]
pub trait SelectedRead: ListedAbout {
    /// Everything that the server says about the object. It has to be the same after the rows.
    type State: Send + Sync + 'static;
    /// What the statements brought, before the server says when the last of them was done.
    type Found: Send;
    /// Which releases have the views that it asks.
    fn supports(server: &ActivityContext) -> Result<bool>;
    /// Sends the statements. Before the one that costs something it calls [`AskedAbout::admit_load`].
    async fn look<S: SqlServerSession>(
        io: &mut S,
        asked: &AskedAbout<'_, Self::Target>,
    ) -> Result<(Self::State, Self::Found)>;
    /// Asks for the object once more and says when. `None` if it isn't the same any more.
    async fn look_again<S: SqlServerSession>(
        io: &mut S,
        asked: &AskedAbout<'_, Self::Target>,
        state: &Self::State,
    ) -> Result<Option<String>>;
    /// The rows of a capture with these bounds, with what is known about how they came.
    fn answer(
        found: Self::Found,
        state: &Self::State,
        asked: &AskedAbout<'_, Self::Target>,
        context: &NativeReadContext,
    ) -> Result<Answer<Self>>;
    /// Whether the server can have said this about the object. A saved capture is checked before its rows count.
    fn fits_capture(capture: &Captured<'_, Self>) -> bool;
    /// The capture of the row has this context, for a row that repeats it.
    fn fits_row(row: &Self::Row, capture: &Captured<'_, Self>, context: &NativeReadContext) -> bool;
    /// The object that the recordings are about.
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded_target() -> Self::Target;
}

/// What a request names.
pub trait Target: Clone + PartialEq + Send + Sync + 'static {
    /// Whether a server can have such an object.
    fn can_be_asked(&self) -> bool;
    fn database_id(&self) -> u32;
    /// Finds the captures of the same object.
    fn key(&self) -> Result<String>;
}

/// A table, or another object of a schema.
impl Target for MssqlObjectIdentity {
    fn can_be_asked(&self) -> bool {
        // The catalog has signed numbers.
        self.is_valid() && [self.database_id, self.object_id].into_iter().all(|id| i32::try_from(id).is_ok())
    }

    fn database_id(&self) -> u32 {
        self.database_id
    }

    fn key(&self) -> Result<String> {
        self.key()
    }
}

/// The place of the read in the table, with the facts that hold its request and its scope. Only its row there can write
/// this.
pub trait ListedAbout: Listed {
    type Target: Target;
    /// What the server said about the object. The capture saves it, because the rows mean nothing without it, and a
    /// warehouse gets it. So it has names and states, and no text of the customer.
    type Seen: Serialize + Clone + Send + Sync + 'static;
    const KIND: MssqlFocusedRecipeKind;
    /// What a saved scope calls [`Self::Seen`].
    const SEEN: &'static str;
    fn into_selection<Request, Source, Row>(target: Box<Self::Target>) -> MssqlFact<Request, Source, Row>;
    fn target_of<Request, Source, Row>(selection: &MssqlFact<Request, Source, Row>) -> Option<&Self::Target>;
    fn into_scope<Request, Source, Row>(
        target: Box<Self::Target>,
        seen: Self::Seen,
        database_writable: bool,
    ) -> MssqlFact<Request, Source, Row>;
    fn scope_of<Request, Source, Row>(fact: &MssqlFact<Request, Source, Row>) -> Option<Scope<'_, Self>>;
}

pub struct Answer<R: SelectedRead> {
    pub seen: R::Seen,
    pub coverage: StateSourceCoverage,
    pub rows: Vec<R::Row>,
}

/// The object, on a server that proved itself.
pub struct AskedAbout<'a, Target> {
    pub target: &'a Target,
    pub owner: &'a Context,
    /// How many rows the capture may have.
    pub limit: u32,
}

impl<Target> AskedAbout<'_, Target> {
    /// Whether the server has room for the read.
    pub async fn admit_load<S: SqlServerSession>(&self, io: &mut S) -> Result<()> {
        if self.owner.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
            admit_resources(io).await
        } else {
            admit_instance_resources(io).await
        }
        .map_err(ReadError::into_error)
    }
}

pub(super) const fn assert_sound<R: SelectedRead>() {
    assert!(matches!(R::RECIPE.subjects, [RecipeSubject::Database]), "the object of a selected read is in a database");
    assert!(matches!(R::RECIPE.repeats, Repeats::WhenAsked), "only a request names the object of a selected read");
}

pub(super) fn facts<R: SelectedRead>() -> DatasetFacts {
    DatasetFacts {
        streams: SAMPLES,
        plain_subject: PlainSubject::Nobody,
        complete_without_scope: true,
        unscoped: Unscoped::NeedsInput,
        answered_by: None,
        read_by: R::READ_BY,
    }
}

/// Asks a selected read about its object.
pub struct Selected<R: SelectedRead>(pub R::Target);

pub struct SelectedFrame<R: SelectedRead> {
    pub context: NativeReadContext,
    pub target: R::Target,
    pub answer: Answer<R>,
}

pub struct SelectedCapture<R: SelectedRead> {
    host: String,
    port: u16,
    target: R::Target,
    limit: u32,
    before: Option<(Context, R::State, String)>,
}

impl<R: SelectedRead> FrozenRequest for Selected<R> {
    type Capture = SelectedCapture<R>;
    fn capture(self, Opening { budget, host, port, .. }: Opening) -> Result<Self::Capture> {
        Ok(SelectedCapture { host, port, target: self.0, limit: budget.max_snapshot_rows, before: None })
    }
}

impl<R: SelectedRead> SelectedCapture<R> {
    fn require_owner(&self, owner: &Context) -> Result<()> {
        if !R::supports(&owner.activity)? {
            return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
        }
        owner.require_server()?;
        // The partition has an epoch only if the server proved itself.
        if !owner.source_partition()?.is_qualified()
            || owner.connection_generation().is_none_or(|generation| generation == 0)
        {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        if owner.database_id != self.target.database_id() {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }

    fn asked<'a>(&'a self, owner: &'a Context) -> AskedAbout<'a, R::Target> {
        AskedAbout { target: &self.target, owner, limit: self.limit }
    }
}

#[async_trait::async_trait]
impl<R: SelectedRead> FrozenDeclaration for SelectedCapture<R> {
    type Frame = SelectedFrame<R>;

    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<SelectedFrame<R>> {
        self.before = None;
        let owner = Context::read(io, &self.host, self.port).await?;
        self.require_owner(&owner)?;
        let (state, found) = R::look(io, &self.asked(&owner)).await?;
        let (until, _) = clock(io).await?;
        if owner.connection_generation() != io.connection_generation() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let context = NativeReadContext {
            target: owner.activity.database.clone().into(),
            partition: owner.source_partition()?,
            observed_from: owner.activity.at.clone(),
            observed_until: until.clone(),
            database_writable: owner.activity.writable,
        };
        let answer = R::answer(found, &state, &self.asked(&owner), &context)?;
        // The archive refuses what doesn't fit, and then nobody knows any more what the server said.
        let Answer { seen, coverage, rows } = &answer;
        let captured = Captured::<R>::new(&self.target, seen, coverage, &context.observed_from, &until)
            .filter(|captured| rows.iter().all(|row| captured.contains(row, &context)));
        if captured.is_none() {
            return Err(CollectionStop::SourceChanged.error());
        }
        self.before = Some((owner, state, until));
        Ok(SelectedFrame { context, target: self.target.clone(), answer })
    }

    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        let (before, state, until) = self.before.as_ref().ok_or_else(invalid_data)?;
        let Some(again) = R::look_again(io, &self.asked(before), state).await? else { return Ok(false) };
        if ObservationBounds::new(until, &again).is_none() {
            return Ok(false);
        }
        let after = before.recheck(io, &self.host, self.port).await?;
        self.require_owner(&after)?;
        Ok(before.same_source(&after)
            && before.database_wide == after.database_wide
            && before.completed(&after).is_ok()
            && ObservationBounds::new(&again, &after.activity.at).is_some())
    }
}

/// What a saved capture recorded besides its rows.
pub struct Scope<'a, R: ListedAbout> {
    pub target: &'a R::Target,
    pub seen: &'a R::Seen,
    pub database_writable: bool,
}

/// A capture that fits what its read can have found, so its rows count.
pub struct Captured<'a, R: SelectedRead> {
    pub target: &'a R::Target,
    pub seen: &'a R::Seen,
    pub coverage: &'a StateSourceCoverage,
    pub bounds: ObservationBounds,
}

impl<'a, R: SelectedRead> Captured<'a, R> {
    fn new(
        target: &'a R::Target,
        seen: &'a R::Seen,
        coverage: &'a StateSourceCoverage,
        from: &'a str,
        until: &'a str,
    ) -> Option<Self> {
        let captured = Self { target, seen, coverage, bounds: ObservationBounds::new(from, until)? };
        (coverage.is_valid()
            && coverage.source == R::SAVED.source
            && target.can_be_asked()
            && R::fits_capture(&captured))
        .then_some(captured)
    }

    fn contains(&self, row: &R::Row, context: &NativeReadContext) -> bool {
        self.coverage.admits_row() && R::fits_row(row, self, context)
    }
}

/// A capture with its bounds and its proven database.
pub struct Original<'a, R: SelectedRead> {
    context: NativeReadContext,
    scope: Scope<'a, R>,
    coverage: &'a StateSourceCoverage,
}

impl<'a, R: SelectedRead> Original<'a, R> {
    pub(crate) fn new(
        context: NativeReadContext,
        scope: Scope<'a, R>,
        coverage: &'a StateSourceCoverage,
    ) -> Result<Self> {
        let original = Self { context, scope, coverage };
        if !crate::operations::qualified_local_database(&original.context) || original.captured().is_none() {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(original)
    }

    fn captured(&self) -> Option<Captured<'_, R>> {
        let NativeReadContext { observed_from, observed_until, .. } = &self.context;
        Captured::new(self.scope.target, self.scope.seen, self.coverage, observed_from, observed_until)
    }

    pub fn contains(&self, row: &R::Row) -> bool {
        self.captured().is_some_and(|captured| captured.contains(row, &self.context))
    }

    /// Where and when the server was asked.
    pub fn into_context(self) -> NativeReadContext {
        self.context
    }
}

/// Whether the capture is one of this read. A caller that asks first can refuse another one in its own place.
pub(crate) fn is_of<R: SelectedRead, Source: OwnSource>(source: &Source) -> bool {
    let scope: Option<&FactIn<Source::Row>> = source.lend();
    scope.is_some_and(|fact| R::scope_of(fact).is_some())
}

/// The one source that a capture asked about its object.
pub fn original<R: SelectedRead, Source: OwnSource>(source: &Source) -> Result<Original<'_, R>> {
    let scope: Option<&FactIn<Source::Row>> = source.lend();
    let (Some(fact), Some(snapshot)) = (scope, source.operational_header()) else {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    };
    let coverage = source_coverage(fact, snapshot, source.source_name(), source.continuity())?;
    let (target, partition) = source.target_partition();
    let context = snapshot.read_context(target, partition, fact.scope_database_writable());
    let scope = R::scope_of(fact).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
    Original::new(context, scope, coverage)
}

/// A capture for a report, with those of its rows that are still here.
pub struct Reported<'a, R: SelectedRead> {
    pub context: NativeReadContext,
    pub scope: Scope<'a, R>,
    pub coverage: &'a StateSourceCoverage,
    /// Each with the key that it was saved under.
    pub rows: Vec<(&'a str, &'a R::Row)>,
    /// Whether no row of the capture is missing.
    pub complete: bool,
}

impl<'a, R: SelectedRead> Reported<'a, R> {
    pub(crate) fn new(
        original: Original<'a, R>,
        saved: impl IntoIterator<Item = Result<(&'a str, &'a R::Row)>>,
        complete: bool,
    ) -> Result<Self> {
        let (mut rows, mut keys) = (Vec::new(), BTreeSet::new());
        for row in saved {
            let (key, row) = row?;
            if !original.contains(row) || ReadRow::key(row)? != key || !keys.insert(key) {
                return Err(locate_error!(CollectionStop::InvalidPage.error()));
            }
            rows.push((key, row));
        }
        let Original { context, scope, coverage } = original;
        let expected = coverage.records as usize;
        if rows.len() > expected || complete && rows.len() != expected {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(Self { context, scope, coverage, rows, complete })
    }

    /// What the rows that are left still prove.
    pub fn state(&self) -> SourceState {
        match self.complete {
            true => self.coverage.state,
            false if self.rows.is_empty() => SourceState::Unavailable,
            false => SourceState::Partial,
        }
    }
}

/// The same for a capture that the host lends. What `explain` makes of it outlives it.
pub(crate) fn lent<R: SelectedRead, Row: HostRow, Made>(
    read: &OwnRead<'_, FactIn<Row>>,
    explain: impl FnOnce(Reported<'_, R>) -> Result<Made>,
) -> Result<Made> {
    let invalid = || locate_error!(CollectionStop::InvalidPage.error());
    let fact = read.scope.ok_or_else(invalid)?;
    let header = read.header();
    let coverage = source_coverage(fact, &header, read.source, read.continuity)?;
    let original = Original::new(read.context.clone(), R::scope_of(fact).ok_or_else(invalid)?, coverage)?;
    let rows = read.rows.iter().map(|saved| {
        let row = saved.own()?.read_row().and_then(|row| row.as_any().downcast_ref::<R::Row>());
        Ok((saved.sample.key, row.ok_or_else(invalid)?))
    });
    explain(Reported::new(original, rows, read.is_complete())?)
}

/// A scope without its read, for the places that hold one of any read.
pub(crate) trait AnyScope<'a> {
    fn dataset(&self) -> DatasetFields<MssqlDataset>;
    fn database_writable(&self) -> bool;
    fn target_key(&self) -> Result<String>;
    /// What the server said about the object, with its name in the scope.
    fn seen(&self) -> Result<(&'static str, serde_json::Value)>;
    fn fits_capture(&self, coverage: &StateSourceCoverage, from: &str, until: &str) -> bool;
    fn original(
        self: Box<Self>,
        context: NativeReadContext,
        coverage: &'a StateSourceCoverage,
    ) -> Result<AnyOriginal<'a>>;
}

/// A checked capture without its read.
pub type AnyOriginal<'a> = Box<dyn HoldsRows + 'a>;

pub trait HoldsRows {
    fn holds(&self, row: &dyn Any) -> bool;
}

impl<R: SelectedRead> HoldsRows for Original<'_, R> {
    fn holds(&self, row: &dyn Any) -> bool {
        row.downcast_ref::<R::Row>().is_some_and(|row| self.contains(row))
    }
}

impl<'a, R: SelectedRead> AnyScope<'a> for Scope<'a, R> {
    fn dataset(&self) -> DatasetFields<MssqlDataset> {
        R::DATASET
    }

    fn database_writable(&self) -> bool {
        self.database_writable
    }

    fn target_key(&self) -> Result<String> {
        self.target.key()
    }

    fn seen(&self) -> Result<(&'static str, serde_json::Value)> {
        Ok((R::SEEN, serde_json::to_value(self.seen).map_err(|_| invalid_data())?))
    }

    fn fits_capture(&self, coverage: &StateSourceCoverage, from: &str, until: &str) -> bool {
        Captured::<R>::new(self.target, self.seen, coverage, from, until).is_some()
    }

    fn original(
        self: Box<Self>,
        context: NativeReadContext,
        coverage: &'a StateSourceCoverage,
    ) -> Result<AnyOriginal<'a>> {
        Ok(Box::new(Original::<R>::new(context, *self, coverage)?))
    }
}
