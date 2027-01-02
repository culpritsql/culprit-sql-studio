//! Every read that MySQL and MariaDB declare, one row each.
//!
//! A new read is its own file with a `mod` line, and one row here. The file says what the read asks, what it may spend,
//! which rights it needs, where a schedule may send it, what is masked and what a server answered once ([`DeclaredRecipe`],
//! [`DatasetRead`], [`PointRead`]). The row gives the read its dataset and its fact. All other lists come from these rows:
//! the datasets, the facts, the recipes, the sources outside the archive, the types that the app gets, and the capture that
//! the host opens.
//!
//! The rows of a `point` read come from one server at one moment, and that form does everything else. A `common` read has
//! the same form, and its dataset is one that every engine has.
//!
//! No form fits the others. Each of them has its own capture, and says itself what a form would have said:
//! - A `server` read asks one server, and a discovery finds out whether that one has such rows.
//! - An `own` read has a request of its own.
//! - A `shared` read fills a dataset that every engine has, and its request has other fields than those of the rest.
//! - A `paged` read publishes its rows while they come. Its dataset is one that every engine has, too.
pub mod acquire;
pub mod capture;
mod declaration;
#[cfg(any(test, feature = "native-test-support"))]
mod fixture;
pub mod innodb_copy;
pub mod native;
mod point;
mod server;
pub mod server_lists;
pub mod session;
pub mod sources;
#[cfg(any(test, feature = "native-test-support"))]
pub mod testing;
pub mod variables;

pub use culprit_protocol::declared_reads::{
    Approval, CheckedRow, CheckedRows, MaskedText, NestedTexts, OnStandby, ReadId, ReadRow, Repeats, Shared, Texts,
};
pub use declaration::{
    Captures, CapturesOf, DatasetRead, DeclaredRecipe, FillsDataset, Listed, OwnRead, Recipe, Records, Saved,
    SharedRead, SnapshotRead,
};
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) use fixture::recorded;
#[cfg(any(test, feature = "native-test-support"))]
pub use fixture::{Recording, Tried};
pub(crate) use point::{Captured, capture as captured};
pub use point::{Found, Point, PointRead, Proof, RowsFrame, at_most, one_statement};
pub use server::{
    Availability, AvailabilityRule, Flavor, NativeEvidenceRow, ScanRow, ServerFeatures, has_mariadb_uid,
    member_expression,
};
pub(crate) use server::{row_enabled, row_flag, row_integer, row_text};

use crate::{
    capture_dataset::MysqlCaptureDataset,
    catalog::Kind as CatalogKind,
    facts::MysqlFact,
    frozen_capture::instance::{BoundRows, InstanceHeader},
    paged_capture::MysqlSnapshotKind,
    read_request::ReadDeclaration,
};
use acquire::checked::{Answer, one};
use capture::{instance::InstanceQuery, paged};
use culprit_model::Result;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CollectionTarget, DatasetFields, StateSnapshotDescription,
    declared_reads::{ListedRead, count_outside_archive, outside_archive},
    saved_scan::{ObservedFact, SavedSource},
    scan_sources::ArchiveSources,
};

pub const GALERA_SOURCE: &str = "mariadb-galera";
pub const GROUP_REPLICATION_SOURCE: &str = "mysql-group-replication";

/// Hands the table to the macro with this name.
///
/// A row is `Dataset = read => Fact(row)`. Saved captures hold the names of the dataset and of the fact, so a published one
/// keeps both. For `common`, the dataset is one of [`DatasetFields`]. A `shared` or `paged` row begins with the name that a
/// request has for it.
macro_rules! every_read {
    ($take:ident) => {
        $take! {
            point {
                SessionMemory = crate::reads::native::session_memory::SessionMemory
                    => SessionMemory(crate::session_memory::SessionMemoryObservation);
            }
            common {
                NativeFailures = crate::reads::native::error_log::NativeFailures
                    => MysqlErrorLog(crate::native_failures::error_log::MysqlErrorLogObservation);
            }
            server {
                GroupReplication = crate::reads::capture::group_replication::GroupReplication
                    => MysqlGroupReplication(crate::group_replication::MysqlGroupReplicationPoint);
                Galera = crate::reads::capture::galera::Galera
                    => MariadbGalera(crate::galera::MariadbGaleraPoint);
                ThreadPool = crate::reads::capture::thread_pool::ThreadPool
                    => ThreadGroupSession(crate::thread_pool::sessions::ThreadGroupSession);
            }
            own {
                RuntimeDistributions = crate::reads::capture::runtime_distributions::RuntimeDistributions => ;
                GroupMemberLog = crate::reads::capture::member_log::MemberLog
                    => GroupMemberLog(crate::member_log::GroupMemberLog);
                ReplicaWriters = crate::reads::capture::replica_writers::ReplicaWritersRead
                    => ReplicaWriters(crate::replica_writers::ReplicaWriters);
                ConflictLosers = crate::reads::capture::conflict_losers::ConflictLosersRead
                    => ConflictLosers(crate::conflict_losers::ConflictLosers);
            }
            shared {
                Activity = crate::reads::capture::activity::Poll => ;
                Blocking = crate::reads::capture::blocking::WhoBlocks => ;
                MetadataLocks = crate::reads::capture::blocking::MetadataLocks => ;
                DeadlockHistory = crate::reads::capture::events::DeadlockHistory => ;
                CurrentRequestWork = crate::reads::capture::progress::CurrentRequest
                    => CurrentRequestWork(crate::request_work::MysqlCurrentRequestWorkObservation);
                Jobs = crate::reads::capture::database::ScheduledEvents
                    => MysqlScheduledEvent(crate::jobs::MysqlScheduledEvent);
            }
            paged {
                crate::reads::capture::paged::operational::Operational;
                crate::reads::capture::paged::operational::Cleanup;
                crate::reads::capture::paged::operational::Replication;
                crate::reads::capture::settings_profile::Settings;
                crate::reads::capture::paged::workload::StatementCounters;
                crate::reads::capture::paged::workload::StatementDefinitions;
                crate::reads::capture::paged::catalog::Tables;
                crate::reads::capture::paged::catalog::Indexes;
                crate::reads::capture::paged::catalog::Columns;
                crate::reads::capture::paged::catalog::ForeignKeys;
                crate::reads::capture::paged::catalog::CheckConstraints;
                crate::reads::capture::paged::catalog::Objects;
                crate::reads::capture::paged::catalog::Triggers;
                crate::reads::capture::paged::catalog::Partitions;
                crate::reads::capture::paged::catalog::Statistics;
                crate::reads::capture::paged::catalog::Sequences;
            }
        }
    };
}
pub(crate) use every_read;

/// Opens a read of a server without knowing which one it is.
pub trait InstanceVisitor {
    type Output;
    fn read<Q: InstanceQuery>(self) -> Self::Output;
}

macro_rules! declare_reads {
    (
        point { $($dataset:ident = $read:ty => $fact:ident($row:ty);)* }
        common { $($common:ident = $common_read:ty => $common_fact:ident($common_row:ty);)* }
        server { $($server:ident = $server_read:ty => $server_fact:ident($server_row:ty);)* }
        own { $($own:ident = $own_read:ty => $($own_fact:ident($own_row:ty)),*;)* }
        shared { $($shared:ident = $shared_read:ty => $($shared_fact:ident($shared_row:ty)),*;)* }
        paged { $($paged:ty;)* }
    ) => {
        /// A read of one server.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum InstanceRead {
            $($dataset,)*
            $($common,)*
            $($server,)*
        }

        /// What a host asks for. It gives each kind a selector of its own.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum ReadKind {
            Instance(InstanceRead),
            Snapshot(MysqlSnapshotKind),
            $($own,)*
            $($shared,)*
        }

        impl InstanceRead {
            /// In the order of the table.
            pub const ALL: &[Self] = &[$(Self::$dataset,)* $(Self::$common,)* $(Self::$server,)*];

            pub fn visit<V: InstanceVisitor>(self, visitor: V) -> V::Output {
                match self {
                    $(Self::$dataset => visitor.read::<Point<$read>>(),)*
                    $(Self::$common => visitor.read::<Point<$common_read>>(),)*
                    $(Self::$server => visitor.read::<$server_read>(),)*
                }
            }

            pub const fn declared(self) -> &'static ReadDeclaration {
                match self {
                    $(Self::$dataset => const { &ReadDeclaration::of_rows::<$read>() },)*
                    $(Self::$common => const { &ReadDeclaration::of_rows::<$common_read>() },)*
                    $(Self::$server => const {
                        let asked = (ReadKind::Instance(Self::$server), MysqlCaptureDataset::$server);
                        &ReadDeclaration::of_captures::<$server_read>(asked)
                    },)*
                }
            }

            /// Asks a read whose rows a check looks at, for a scan. The table asserts that no other form has such a row.
            pub(crate) async fn asked(
                self,
                host: std::sync::Arc<impl session::SessionHost>,
                product: Flavor,
                left: CollectionBudget,
            ) -> Result<Answer<FrozenRows>> {
                match self {
                    $(Self::$dataset => Ok(one::<$read>(host, product, left).await?.map(<$read as Listed>::freeze)),)*
                    $(Self::$common => {
                        Ok(one::<$common_read>(host, product, left).await?.map(<$common_read as Listed>::freeze))
                    })*
                    $(Self::$server)|* => Err(crate::invalid()),
                }
            }

            fn own_dataset(self) -> DatasetFields<MysqlCaptureDataset> {
                match self {
                    $(Self::$dataset => <$read as Listed>::DATASET,)*
                    $(Self::$common => <$common_read as Listed>::DATASET,)*
                    $(Self::$server => DatasetFields::Native(MysqlCaptureDataset::$server),)*
                }
            }

            /// What a saved capture calls the read.
            pub(crate) fn capture(self) -> &'static str {
                match self {
                    $(Self::$dataset => <$read as DatasetRead>::SAVED.capture,)*
                    $(Self::$common => <$common_read as DatasetRead>::SAVED.capture,)*
                    $(Self::$server => <$server_read as FillsDataset>::CAPTURES.name,)*
                }
            }
        }

        impl ReadKind {
            /// The row of this read. A kind without one doesn't compile.
            pub const fn declared(self) -> &'static ReadDeclaration {
                match self {
                    Self::Instance(read) => read.declared(),
                    $(Self::$own => const {
                        &ReadDeclaration::of_captures::<$own_read>((Self::$own, MysqlCaptureDataset::$own))
                    },)*
                    $(Self::$shared => const { &ReadDeclaration::shared::<$shared_read>(Self::$shared) },)*
                    $(Self::Snapshot(<$paged as SnapshotRead>::KIND) => const {
                        const RECIPES: &[paged::Recipe] = <$paged as SnapshotRead>::RECIPES;
                        const SOURCES: &[&str] = &paged::sources::<{ RECIPES.len() }>(RECIPES);
                        &ReadDeclaration::paged::<$paged>(SOURCES)
                    },)*
                    // They come with the statistics.
                    Self::Snapshot(MysqlSnapshotKind::Catalog(CatalogKind::Histograms)) => {
                        Self::Snapshot(MysqlSnapshotKind::Catalog(CatalogKind::Statistics)).declared()
                    }
                }
            }
        }

        impl MysqlSnapshotKind {
            /// An installed dataset can use several ordered queries, each with its own completion evidence.
            pub(crate) const fn recipes(self) -> &'static [paged::Recipe] {
                match self {
                    $(<$paged as SnapshotRead>::KIND => <$paged as SnapshotRead>::RECIPES,)*
                    Self::Catalog(CatalogKind::Histograms) => Self::Catalog(CatalogKind::Statistics).recipes(),
                }
            }
        }

        $(
            impl Listed for $read {
                const NAME: InstanceRead = InstanceRead::$dataset;
                const DATASET: DatasetFields<MysqlCaptureDataset> = DatasetFields::Native(MysqlCaptureDataset::$dataset);
                const SOURCES: &'static [&'static str] = &[Self::SAVED.source];
                fn into_fact<Row, Read, Focus>(row: Self::Row) -> MysqlFact<Row, Read, Focus> {
                    MysqlFact::$fact(Box::new(row))
                }
                fn freeze(rows: RowsFrame<Self::Row>) -> FrozenRows {
                    FrozenRows::$dataset(rows)
                }
            }
        )*

        $(
            impl Listed for $common_read {
                const NAME: InstanceRead = InstanceRead::$common;
                const DATASET: DatasetFields<MysqlCaptureDataset> = DatasetFields::$common;
                const SOURCES: &'static [&'static str] = &[Self::SAVED.source];
                fn into_fact<Row, Read, Focus>(row: Self::Row) -> MysqlFact<Row, Read, Focus> {
                    MysqlFact::$common_fact(Box::new(row))
                }
                fn freeze(rows: RowsFrame<Self::Row>) -> FrozenRows {
                    FrozenRows::$common(rows)
                }
            }
        )*

        /// The rows of a point read, as the source left them.
        pub enum FrozenRows {
            $($dataset(RowsFrame<$row>),)*
            $($common(RowsFrame<$common_row>),)*
        }

        impl FrozenRows {
            /// The header of the capture and its rows, if they fit together.
            pub fn bind<D: From<MysqlCaptureDataset> + PartialEq, Row, Read, Focus>(
                self,
                subject: &CollectionSubject,
            ) -> Result<BoundRows<D, Row, Read, Focus>> {
                match self {
                    $(Self::$dataset(frame) => InstanceHeader::of_rows::<$read, _, _, _>(subject, frame),)*
                    $(Self::$common(frame) => InstanceHeader::of_rows::<$common_read, _, _, _>(subject, frame),)*
                }
            }

            /// Each row at its place in a scan, if a check looks at the rows of this read.
            pub fn observed<Row, Read, Focus>(self) -> Result<Vec<ObservedFact<MysqlFact<Row, Read, Focus>>>> {
                match self {
                    $(Self::$dataset(frame) => frame.observed::<$read, _, _, _>(),)*
                    $(Self::$common(frame) => frame.observed::<$common_read, _, _, _>(),)*
                }
            }
        }

        /// What a host registers, in the order of the table.
        pub const DECLARED: &[ReadDeclaration] = &[
            $(*InstanceRead::$dataset.declared(),)*
            $(*InstanceRead::$common.declared(),)*
            $(*InstanceRead::$server.declared(),)*
            $(*ReadKind::$own.declared(),)*
            $(*ReadKind::$shared.declared(),)*
            $(*ReadKind::Snapshot(<$paged as SnapshotRead>::KIND).declared(),)*
        ];

        /// What only the tests ask the reads of the table.
        #[cfg(any(test, feature = "native-test-support"))]
        pub const TRIED: &[Tried] = &[
            $(Tried::of::<$read>(),)*
            $(Tried::of::<$common_read>(),)*
            $(Tried::of::<$server_read>(),)*
            $(Tried::of::<$own_read>(),)*
            $(Tried::of::<$shared_read>(),)*
            $(Tried::of::<$paged>(),)*
        ];

        impl MysqlCaptureDataset {
            /// The read that fills it.
            pub(crate) const fn read(self) -> &'static ReadDeclaration {
                match self {
                    $(Self::$dataset => InstanceRead::$dataset.declared(),)*
                    $(Self::$server => InstanceRead::$server.declared(),)*
                    $(Self::$own => ReadKind::$own.declared(),)*
                }
            }
        }

        culprit_protocol::rows_of_reads! {
            impl[Row, Read, Focus] MysqlFact<Row, Read, Focus> {
                $($fact of $read,)*
                $($common_fact of $common_read,)*
                $($server_fact of $server_read,)*
                $($($own_fact of $own_read,)*)*
                $($($shared_fact of $shared_read,)*)*
            }
        }

        impl<Row, Read, Focus> MysqlFact<Row, Read, Focus> {
            /// Whether a check looks at the rows of its read as they are.
            pub(crate) fn is_checked(&self) -> bool {
                let read = match self {
                    $(Self::$fact(_) => InstanceRead::$dataset,)*
                    $(Self::$common_fact(_) => InstanceRead::$common,)*
                    _ => return false,
                };
                read.declared().checked.is_some()
            }

            /// Whether a saved capture of a point read can have this row. `None` for a dataset that another read fills.
            pub(crate) fn is_kept_in<D>(
                &self,
                dataset: MysqlCaptureDataset,
                target: &CollectionTarget,
                snapshot: &StateSnapshotDescription<D>,
            ) -> Option<bool> {
                match (dataset, self) {
                    $((MysqlCaptureDataset::$dataset, Self::$fact(row)) => {
                        Some(point::keeps::<$read, _>(row, target, snapshot))
                    })*
                    $((MysqlCaptureDataset::$dataset, _) => Some(false),)*
                    _ => None,
                }
            }
        }

        /// The facts that are rows of a read, for a `match` that also has the others.
        macro_rules! facts_of_reads {
            () => {
                $(| Self::$fact(_))*
                $(| Self::$common_fact(_))*
                $(| Self::$server_fact(_))*
                $($(| Self::$own_fact(_))*)*
                $($(| Self::$shared_fact(_))*)*
            };
        }
        pub(crate) use facts_of_reads;
    };
}
every_read! { declare_reads }

impl InstanceRead {
    pub fn dataset<D: From<MysqlCaptureDataset>>(self) -> DatasetFields<D> {
        self.own_dataset().map_native(D::from)
    }
}

/// The read that fills such captures. The questions about one request come after the read that saw it.
pub(crate) fn that_collects(source: SavedSource<MysqlCaptureDataset>) -> Option<&'static ReadDeclaration> {
    DECLARED.iter().find(|read| SavedSource::of(read.collects) == Some(source))
}

/// One value of each read of the table, in its order.
macro_rules! of_each_read {
    ($first:expr, $value:ident => $of:expr) => {
        &{
            let (mut all, mut at) = ([$first; DECLARED.len()], 0);
            while at < DECLARED.len() {
                let $value = &DECLARED[at];
                all[at] = $of;
                at += 1;
            }
            all
        }
    };
}

const LISTED: &[ListedRead] = of_each_read!(DECLARED[0].listed(), read => read.listed());
/// The rows that a check looks at as they are, one entry for each read.
pub(crate) const CHECKED: &[Option<CheckedRows>] = of_each_read!(None, read => read.checked);

/// The reads that no case asks for, each with the reason from its declaration.
pub(crate) const UNASKED: &[(&str, &[&str])] = &{
    let (mut unasked, mut count, mut at) = ([("", &[] as &[&str]); count_unasked()], 0, 0);
    while at < DECLARED.len() {
        if let Some(read) = DECLARED[at].unasked {
            unasked[count] = read;
            count += 1;
        }
        at += 1;
    }
    unasked
};

const fn count_unasked() -> usize {
    let (mut count, mut at) = (0, 0);
    while at < DECLARED.len() {
        count += DECLARED[at].unasked.is_some() as usize;
        at += 1;
    }
    count
}

/// The sources of the table that the archive of a scan has no place for.
pub(crate) const fn others<const N: usize>(archive: &ArchiveSources) -> [&'static str; N] {
    outside_archive(LISTED, archive)
}

pub(crate) const fn count_others(archive: &ArchiveSources) -> usize {
    count_outside_archive(LISTED, archive)
}

#[cfg(test)]
mod tests;
