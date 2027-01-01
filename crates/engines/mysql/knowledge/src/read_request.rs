//! The kinds of native read, what one row of the read table says, and the host-admitted request for a read.

use crate::{
    blocking_capture::BlockingDetail,
    capture_dataset::MysqlCaptureDataset,
    own_scans::ServerAnalysis,
    paged_capture::MysqlSnapshotKind,
    reads::{
        DeclaredRecipe, FillsDataset, InstanceRead, PointRead, Proof, ReadKind, Recipe, Records, SharedRead,
        SnapshotRead,
        capture::{conflict_losers::ConflictLosersRead, member_log::MemberLog, profile::Approved, recipes::Server},
    },
};
use culprit_model::{
    ActivityKey, NativeIdentity, Result, SharedResourceIdentity, SharedResourceKind, error::DeclaredRight,
};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, DatasetFields, LocalResourceReadScope, RecipePurpose, RetainedPointFamily,
    TelemetryCollection,
    declared_reads::{Approval, CheckedRows, ListedRead, OnStandby, Repeats},
    recipes::RecipeSubject,
    request_work::{NativeRequestOrigin, RequestOrigin},
    saved_scan::ScanUse,
};

mod catalog;
mod selection;

impl ReadKind {
    pub fn accepts_subject(self, subject: &CollectionSubject) -> bool {
        self.declared().subjects.iter().any(|own| own.accepts(subject))
            && match subject {
                CollectionSubject::Shared { resource } => crate::instance::is_instance(resource),
                _ => true,
            }
    }
}

/// What a host registers for one read of the table, without the type of the read.
#[derive(Clone, Copy)]
pub struct ReadDeclaration {
    pub id: &'static str,
    pub version: u32,
    pub purpose: RecipePurpose,
    pub kind: ReadKind,
    pub repeats: Repeats,
    /// The releases on which the built-in safety policy covers this read. It signs the statements of each one that is known.
    pub approved: Approved,
    /// Why no case asks for this investigation, and its ID. `None` if somebody has approved it.
    pub(crate) unasked: Option<(&'static str, &'static [&'static str])>,
    pub on_standby: OnStandby,
    /// What a request names.
    pub subjects: &'static [RecipeSubject],
    pub collects: TelemetryCollection<DatasetFields<MysqlCaptureDataset>>,
    /// The sources whose coverage it reports. Its rows have these names too.
    pub sources: &'static [&'static str],
    pub(crate) limit: fn(&CollectionBudget) -> CollectionBudget,
    /// What the login needs. A refusal names it.
    pub rights: &'static [DeclaredRight],
    pub(crate) records: Records,
    /// Which history its points belong to. `None` if nobody reads them over time.
    pub(crate) history: Option<RetainedPointFamily>,
    /// All that it can send to this server after the session's own setup.
    pub statements: fn(Server<'_>) -> Result<Vec<String>>,
    /// What the checks do with its rows.
    pub(crate) read_by: fn() -> ScanUse<ServerAnalysis>,
    /// The rows, if a check looks at them as they are. A scan asks such a read too.
    pub(crate) checked: Option<CheckedRows>,
}

/// What the form of a read says about it.
struct Place {
    kind: ReadKind,
    subjects: &'static [RecipeSubject],
    collects: TelemetryCollection<DatasetFields<MysqlCaptureDataset>>,
    sources: &'static [&'static str],
    records: Records,
    history: Option<RetainedPointFamily>,
    read_by: fn() -> ScanUse<ServerAnalysis>,
    checked: Option<CheckedRows>,
}

/// The rows of a read that says in `READ_BY` that a check looks at them as they are.
pub(crate) const fn checked(read_by: ScanUse<ServerAnalysis>, sources: &[&str]) -> Option<CheckedRows> {
    let rows = match &read_by {
        ScanUse::Read(ServerAnalysis::TheRowItself(rows)) => Some(*rows),
        _ => None,
    };
    // A constant can't drop the list that another answer holds.
    std::mem::forget(read_by);
    if let Some(rows) = rows {
        rows.assert_fits(sources);
    }
    rows
}

/// For a form that no scan asks in this way, so its check would never see a row of a live server.
pub(crate) const fn never_checked(read_by: ScanUse<ServerAnalysis>, sources: &[&str]) -> Option<CheckedRows> {
    assert!(checked(read_by, sources).is_none(), "a scan asks only a point read for the rows that a check looks at");
    None
}

pub(crate) const A_SERVER: &[RecipeSubject] = &[RecipeSubject::Shared(SharedResourceKind::Instance)];
pub(crate) const A_DATABASE: &[RecipeSubject] = &[RecipeSubject::Database];

impl ReadDeclaration {
    pub(crate) const fn of_rows<R: PointRead>() -> Self {
        let place = Place {
            kind: ReadKind::Instance(R::NAME),
            subjects: A_SERVER,
            collects: TelemetryCollection::Snapshot(R::DATASET),
            sources: R::SOURCES,
            records: Records::Nothing,
            history: None,
            read_by: || R::READ_BY,
            checked: checked(R::READ_BY, R::SOURCES),
        };
        let statements = |server: Server<'_>| {
            let mut statements = R::Proof::statements(server);
            statements.extend((R::RECIPE.statements)(server)?);
            Ok(statements)
        };
        Self { statements, ..Self::of::<R>(place) }
    }

    /// A read of a dataset that only MySQL or MariaDB has.
    pub(crate) const fn of_captures<R: FillsDataset>((kind, dataset): (ReadKind, MysqlCaptureDataset)) -> Self {
        Self::of::<R>(Place {
            kind,
            subjects: R::SUBJECTS,
            collects: TelemetryCollection::Snapshot(DatasetFields::Native(dataset)),
            sources: R::SOURCES,
            records: R::CAPTURES.records,
            history: R::CAPTURES.history,
            read_by: || R::READ_BY,
            checked: never_checked(R::READ_BY, R::SOURCES),
        })
    }

    pub(crate) const fn shared<R: SharedRead>(kind: ReadKind) -> Self {
        Self::of::<R>(Place {
            kind,
            subjects: R::SUBJECTS,
            collects: R::COLLECTS,
            sources: R::SOURCES,
            records: Records::Nothing,
            history: None,
            read_by: || R::READ_BY,
            checked: never_checked(R::READ_BY, R::SOURCES),
        })
    }

    pub(crate) const fn paged<R: SnapshotRead>(sources: &'static [&'static str]) -> Self {
        Self::of::<R>(Place {
            kind: ReadKind::Snapshot(R::KIND),
            subjects: A_DATABASE,
            collects: TelemetryCollection::Snapshot(R::KIND.dataset()),
            sources,
            records: Records::Nothing,
            history: None,
            read_by: || R::READ_BY,
            checked: never_checked(R::READ_BY, sources),
        })
    }

    const fn of<R: DeclaredRecipe>(place: Place) -> Self {
        let Recipe { id, version, purpose, repeats, approval, on_standby, rights, limit, statements } = &R::RECIPE;
        let Place { kind, subjects, collects, sources, records, history, read_by, checked } = place;
        let has_own_dataset = matches!(collects, TelemetryCollection::Snapshot(DatasetFields::Native(_)));
        repeats.assert_fits(*purpose, has_own_dataset);
        let (approved, unasked) = match approval {
            Approval::Measured(approved) | Approval::WithoutNumbers(approved, _) => (*approved, None),
            Approval::NotYet(why) if purpose.serves(RecipePurpose::Investigation) => {
                (Approved::NONE, Some((*why, const { &[R::RECIPE.id.name()] as &[&str] })))
            }
            Approval::NotYet(_) => (Approved::NONE, None),
        };
        Self {
            id: id.name(),
            version: *version,
            purpose: *purpose,
            kind,
            repeats: *repeats,
            approved,
            unasked,
            on_standby: *on_standby,
            subjects,
            collects,
            sources,
            limit: *limit,
            rights,
            records,
            history,
            statements: *statements,
            read_by,
            checked,
        }
    }

    pub(crate) const fn listed(&self) -> ListedRead {
        let Self { id, purpose, on_standby, subjects, sources, .. } = *self;
        ListedRead { id, purpose, on_standby, subjects, sources }
    }

    pub fn is_of_a_server(&self) -> bool {
        !self.subjects.iter().any(|subject| subject.is_database())
    }

    pub fn is_profiled_baseline(&self) -> bool {
        self.purpose.serves(RecipePurpose::Baseline) && self.is_guarded()
    }

    /// The largest budget that a host can register for this read.
    pub fn budget(&self) -> CollectionBudget {
        self.bounded(&CollectionBudget::upper_limits())
    }

    pub fn bounded(&self, requested: &CollectionBudget) -> CollectionBudget {
        (self.limit)(requested)
    }

    pub fn capture_budget(&self, requested: &CollectionBudget) -> Result<CollectionBudget> {
        let admitted = requested.intersection(&self.budget());
        admitted.validate()?;
        Ok(self.bounded(&admitted))
    }
}

/// One host-admitted acquisition. The host retains the original request and receipt for publication.
pub enum CaptureSelection {
    Activity,
    DeadlockHistory { from: String, until: String },
    Blocking(Box<BlockingRequest>),
    CurrentRequestWork(Box<NativeRequestOrigin>),
    RuntimeDistributions,
    Jobs,
    Instance { identity: SharedResourceIdentity, read: InstanceRead },
    GroupMemberLog(Box<MemberLog>),
    ConflictLosers(Box<ConflictLosersRead>),
    ReplicaWriters,
    Paged(MysqlSnapshotKind),
}

impl CaptureSelection {
    /// Resolve scope before constructing any reader. Every database read will
    /// ask for this schema in its native connection context.
    pub fn validate_target(&self, target: crate::reads::session::Target<'_>) -> Result<()> {
        let server = match self {
            Self::Instance { identity, .. } => identity,
            Self::GroupMemberLog(read) => &read.server,
            Self::ConflictLosers(read) => &read.server,
            Self::Activity
            | Self::DeadlockHistory { .. }
            | Self::Blocking(_)
            | Self::CurrentRequestWork(_)
            | Self::RuntimeDistributions
            | Self::ReplicaWriters
            | Self::Jobs
            | Self::Paged(_) => return target.requested_database().map(drop),
        };
        crate::instance::is_instance(server).then_some(()).ok_or_else(|| {
            culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::message!("collection.unsupported"),
            )
        })
    }

    /// The releases that a built-in profile may read this on. None if no profile covers it.
    pub fn approved(&self) -> Approved {
        self.kind().declared().approved
    }

    fn kind(&self) -> ReadKind {
        match self {
            Self::Activity => ReadKind::Activity,
            Self::DeadlockHistory { .. } => ReadKind::DeadlockHistory,
            Self::Blocking(request) => request.kind(),
            Self::CurrentRequestWork(_) => ReadKind::CurrentRequestWork,
            Self::RuntimeDistributions => ReadKind::RuntimeDistributions,
            Self::Jobs => ReadKind::Jobs,
            Self::Instance { read, .. } => ReadKind::Instance(*read),
            Self::GroupMemberLog(_) => ReadKind::GroupMemberLog,
            Self::ConflictLosers(_) => ReadKind::ConflictLosers,
            Self::ReplicaWriters => ReadKind::ReplicaWriters,
            Self::Paged(kind) => ReadKind::Snapshot(*kind),
        }
    }
}

/// A metadata-lock read requires its local execution. A plain blocking read
/// cannot accidentally reach the deeper reader through a second selector.
pub struct BlockingRequest {
    original: NativeRequestOrigin,
    pub(crate) execution: Option<LocalResourceReadScope>,
}

impl BlockingRequest {
    pub fn from_origin(
        source: &str,
        origin: RequestOrigin<'_>,
        execution: Option<LocalResourceReadScope>,
    ) -> Result<Self> {
        let statement = origin.recorded_statement()?;
        if !accepts_blocking_statement(&origin.target.engine(), source, origin.actor, statement)
            || execution.as_ref().is_some_and(|scope| !scope.is_valid())
        {
            return Err(crate::invalid());
        }
        Ok(Self { original: origin.into_owned(), execution })
    }

    pub fn origin(&self) -> RequestOrigin<'_> {
        self.original.as_origin()
    }

    pub(crate) fn detail(&self) -> BlockingDetail {
        match self.execution {
            None => BlockingDetail::Blocking,
            Some(_) => BlockingDetail::MetadataLocks,
        }
    }

    pub(crate) fn kind(&self) -> ReadKind {
        match self.detail() {
            BlockingDetail::Blocking => ReadKind::Blocking,
            BlockingDetail::MetadataLocks => ReadKind::MetadataLocks,
        }
    }

    pub fn bounded_budget(&self, budget: &CollectionBudget) -> CollectionBudget {
        self.kind().declared().bounded(budget)
    }
}

/// Live progress and the original statement reader bind the same unsigned session value.
pub fn progress_session_id(value: &str) -> Result<u64> {
    crate::activity::positive_id(value).ok_or_else(crate::invalid)
}

/// The lock reader uses a narrower connection identifier than Performance Schema events.
pub(crate) fn blocking_session_id(value: &str) -> Result<u64> {
    crate::activity::positive_id(value).filter(|id| u32::try_from(*id).is_ok()).ok_or_else(crate::invalid)
}

pub(crate) fn native_thread(origin: RequestOrigin<'_>) -> Result<u64> {
    crate::activity::positive_id(&origin.actor.session.generation).ok_or_else(crate::invalid)
}

pub(crate) fn accepts_blocking_statement(
    owner: &culprit_model::EngineId,
    source: &str,
    actor: &ActivityKey,
    statement: &NativeIdentity,
) -> bool {
    *owner == crate::ID
        && source == crate::activity::SOURCE
        && blocking_session_id(&actor.session.id).is_ok()
        && crate::activity::matches_statement(actor, statement)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_session_ids_are_canonical_and_refusals_do_not_repeat_input() {
        for value in ["0", "", " 12", "0007", "+7", "-7", "18446744073709551616", "private-session-token"] {
            let error = progress_session_id(value).unwrap_err();
            assert_eq!(error.to_string(), crate::invalid().to_string());
            assert!(blocking_session_id(value).is_err());
        }
        assert_eq!(progress_session_id("1").unwrap(), 1);
        assert_eq!(progress_session_id(&u64::MAX.to_string()).unwrap(), u64::MAX);
        assert_eq!(blocking_session_id(&u32::MAX.to_string()).unwrap(), u64::from(u32::MAX));
        assert!(blocking_session_id(&(u64::from(u32::MAX) + 1).to_string()).is_err());
    }

    /// The question about a running statement's plan can't be prepared, so the session's number stands in its text.
    #[test]
    fn nothing_but_digits_gets_into_the_question_about_a_live_plan() {
        use crate::{activity::live_plan_sql, reads::Flavor};
        for value in
            ["7; DROP TABLE orders", "7 OR 1=1", "7--", "7/**/", "0x7", "7e1", "\u{0667}", "\u{ff17}", "7\n", "7\0"]
        {
            assert!(progress_session_id(value).is_err(), "{value:?}");
        }
        for (flavor, question) in
            [(Flavor::Mysql, "EXPLAIN FORMAT=JSON FOR CONNECTION "), (Flavor::Mariadb, "SHOW ANALYZE FORMAT=JSON FOR ")]
        {
            for value in ["7", "18446744073709551615"] {
                let sql = live_plan_sql(flavor, progress_session_id(value).unwrap());
                assert_eq!(sql.strip_prefix(question), Some(value));
            }
        }
    }
}
