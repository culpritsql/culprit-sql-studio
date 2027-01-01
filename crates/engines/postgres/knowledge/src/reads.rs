//! What Culprit asks a server of PostgreSQL. Credentials, connections and cancellation remain with the driver that lends
//! each session.
pub mod activity;
mod asked_server;
pub mod catalog;
pub mod checked;
pub mod declaration;
pub mod focused;
pub mod freshness;
pub mod locks;
pub mod native;
pub mod operations;
pub mod page;
pub mod paged;
pub mod pages;
pub mod pressure;
pub mod progress;
pub mod recorded;
pub mod server_log;
pub mod sessions;
pub mod signals;
pub mod snapshot;
#[cfg(test)]
mod tests;
pub mod timescale;
pub mod workload;
use crate::scan_sources as sources;

pub use declaration::{
    Declared, DeclaredRecipe, Fills, ListRead, Listed, OwnRead, PRODUCT, PagedRead, QuestionRead, RELEASES, version_of,
};
pub use page::Page;

#[cfg(any(test, feature = "native-test-support"))]
use crate::family::scripted::Answers;
use crate::{facts::PostgresFact, family::declared, own_scans::DatabaseAnalysis};
use culprit_model::{EngineOwners, Result, SharedResourceKind, releases::Releases};
use culprit_protocol::{
    CollectionBudget, DatasetFields, RetainedPointFamily,
    declared_reads::{AnyRow, CheckedRows, ListedRead},
    recipes::{DeclaredReads, RecipeSubject, rights_among},
    saved_scan::ScanUse,
    source_read::ReadPolicy,
    text_query::ArrayParameter,
};
use page::Form;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Every read of a server. Nothing else names one.
macro_rules! every_read {
    ($take:ident) => {
        $take! {
            // The lists that only PostgreSQL has. Then the fact that holds one row: `Dataset = path::Read => Fact(path::Row);`
            lists {
            }
            // The reads that the pager brings in a way of their own, and the facts of those that only PostgreSQL has.
            pages {
                StatementCounters = crate::reads::pages::statement_counters::StatementCounters;
                StatementDefinitions = crate::reads::pages::statement_definitions::StatementDefinitions;
                Operational = crate::reads::pages::operational::Operational;
                InstanceOperational = crate::reads::pages::instance_operational::InstanceOperational;
                Settings = crate::reads::pages::settings::Settings;
                Tables = crate::reads::pages::tables::Tables;
                Indexes = crate::reads::pages::indexes::Indexes;
                Replication = crate::reads::pages::replication::Replication;
                Sequences = crate::reads::pages::sequences::Sequences;
                Cleanup = crate::reads::pages::cleanup::Cleanup
                    => Retention(crate::retention::RetentionObservation),
                    RetentionCoverage(crate::retention::RetentionCoverage);
                Columns = crate::reads::pages::columns::Columns;
                ForeignKeys = crate::reads::pages::foreign_keys::ForeignKeys;
                CheckConstraints = crate::reads::pages::check_constraints::CheckConstraints;
                Objects = crate::reads::pages::objects::Objects;
                Triggers = crate::reads::pages::triggers::Triggers;
                Partitions = crate::reads::pages::partitions::Partitions;
                Statistics = crate::reads::pages::statistics::Statistics;
            }
            // What only an incident asks.
            questions {
                TransactionMetadata = crate::reads::native::transaction_metadata::TransactionMetadata
                    => PostgresTransactionMetadata(crate::transaction_metadata::PostgresTransactionMetadata<Actor>);
                /// Who else writes to the tables of a subscription that has stopped.
                SubscriptionWriters = crate::reads::native::subscription_writers::OtherWriters
                    => SubscriptionWriters(crate::subscription_writers::SubscriptionWriters);
            }
            // The reads with a capture of their own, which bring several sources or follow one request.
            own {
                Activity = crate::reads::activity::Activity;
                Blocking = crate::reads::native::activity::blocking::capture::Blocking;
                Jobs = crate::reads::native::jobs::TimescaleJobs
                    => TimescaleJobState(crate::timescale::jobs::evidence::TimescaleJobState),
                    TimescaleJobRun(crate::timescale::jobs::evidence::TimescaleJobRun),
                    TimescaleContinuousAggregate(crate::timescale::jobs::evidence::TimescaleContinuousAggregate);
                NativeFailures = crate::reads::server_log::NativeFailures
                    => PostgresLog(crate::native_failures::PostgresLogFailureObservation);
                MaintenanceProgress = crate::reads::progress::MaintenanceProgress
                    => MaintenanceProgress(crate::maintenance_progress::PostgresMaintenanceProgressObservation);
                CurrentRequestWork = crate::reads::progress::CurrentRequestWork
                    => CurrentRequestWork(crate::request_work::copy::PostgresCopyWorkObservation);
                ReadableSecondaryRecovery = crate::reads::native::readable_secondary_recovery::acquire::SecondaryRecovery
                    => ReadableSecondaryRecovery(
                        culprit_protocol::secondary_recovery::SecondaryRecoveryPoint<
                            Original,
                            crate::secondary_recovery::PostgresRecoveryEndpoint<Conflicts, Replay>,
                        >
                    );
            }
        }
    };
}
pub(crate) use every_read;

/// The place of a read in the table. Only its row there can write this.
pub trait InTable: DeclaredRecipe {
    const READ: Read;
    const DECLARED: Declared;
    const SOURCES: &'static [&'static str];
    /// The rows, if a check looks at them as they are.
    const CHECKED: Option<CheckedRows>;
}

/// So many places a server has for each connection, unless somebody changed it.
/// https://www.postgresql.org/docs/current/runtime-config-locks.html
const LOCKS_OF_ONE_CONNECTION: u64 = 64;

/// The locks on the catalogs that a read looks into, and one of so many of the server's places for what it reads there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockLimit {
    pub own: u64,
    pub one_of: Option<u64>,
}

/// The table knows from `READ_BY` which rows a check looks at. A scan can only ask the reads of the lists by itself.
const fn checked<R: DeclaredRecipe>(asked_by_a_scan: bool) -> Option<CheckedRows> {
    let read_by = R::READ_BY;
    let rows = match &read_by {
        ScanUse::Read(DatabaseAnalysis::TheRowItself(rows)) => Some(*rows),
        _ => None,
    };
    // A constant can't drop the list that another answer holds.
    std::mem::forget(read_by);
    if let Some(rows) = rows {
        assert!(asked_by_a_scan, "no scan asks this read, so its check would wait for rows that never come");
        rows.assert_fits(R::RECIPE.sources);
    }
    rows
}

macro_rules! declare_reads {
    (@row $read:ty, $place:expr, $has_own_dataset:literal, $asked_by_a_scan:literal, $statements:expr) => {
        impl InTable for $read {
            const READ: Read = $place;
            const DECLARED: Declared =
                Declared::of(<Self as DeclaredRecipe>::RECIPE, $has_own_dataset, $statements);
            const SOURCES: &'static [&'static str] = <Self as DeclaredRecipe>::RECIPE.sources;
            const CHECKED: Option<CheckedRows> = checked::<Self>($asked_by_a_scan);
        }
    };
    (
        lists { $($list:ident = $list_read:ty => $list_fact:ident($list_row:ty);)* }
        pages { $($page:ident = $page_read:ty $(=> $($page_fact:ident($page_row:ty)),+)?;)* }
        questions { $($(#[$doc:meta])* $question:ident = $question_read:ty => $question_fact:ident($question_row:ty);)* }
        own { $($own:ident = $own_read:ty $(=> $($own_fact:ident($own_row:ty)),+)?;)* }
    ) => {
        $(
            declare_reads! {
                @row $list_read, Read::Page(PageRead::$list), true, true,
                |limit, version| paged::statements(PageRead::$list, limit, *version)
            }
            impl Listed for $list_read {
                fn page_row(row: $list_row) -> OwnPageRow { OwnPageRow::$list_fact(Box::new(row)) }
            }
        )*
        $(
            declare_reads! {
                @row $page_read, Read::Page(PageRead::$page), false, false,
                |limit, version| paged::statements(PageRead::$page, limit, *version)
            }
        )*
        $(
            declare_reads! {
                @row $question_read, Read::$question, true, false, <$question_read as QuestionRead>::statements
            }
        )*
        $(declare_reads! { @row $own_read, Read::$own, false, false, <$own_read as OwnRead>::statements })*

        /// The datasets that only PostgreSQL has.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, EngineOwners)]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
        #[serde(rename_all = "kebab-case")]
        pub enum PostgresDataset { $($list,)* $($question,)* }

        /// What only PostgreSQL is asked about a case.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, EngineOwners)]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
        #[serde(rename_all = "kebab-case")]
        pub enum PostgresQuestion { $($(#[$doc])* $question,)* }

        impl PostgresQuestion {
            pub const ALL: &[Self] = &[$(Self::$question),*];

            pub const fn dataset(self) -> PostgresDataset {
                match self { $(Self::$question => PostgresDataset::$question,)* }
            }

            pub const fn policy(self) -> ReadPolicy {
                match self { $(Self::$question => <$question_read as QuestionRead>::POLICY,)* }
            }
        }

        impl PostgresDataset {
            pub const fn read(self) -> Read {
                match self {
                    $(Self::$list => Read::Page(PageRead::$list),)*
                    $(Self::$question => Read::$question,)*
                }
            }

            /// Which history its points belong to. `None` if nobody reads them over time.
            pub(crate) const fn history(self) -> Option<RetainedPointFamily> {
                match self {
                    $(Self::$list => None,)*
                    $(Self::$question => <$question_read as QuestionRead>::HISTORY,)*
                }
            }
        }

        /// A read that the pager brings.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum PageRead { $($list,)* $($page,)* }

        impl PageRead {
            pub const ALL: &[Self] = &[$(Self::$list,)* $(Self::$page,)*];

            /// How the pager brings it.
            pub fn page(self) -> &'static Page {
                match self {
                    $(Self::$list => const { &Page::list::<$list_read>() },)*
                    $(Self::$page => const { &<$page_read as PagedRead>::PAGE },)*
                }
            }

            fn fills(self) -> DatasetFields<PostgresDataset> {
                match self {
                    $(Self::$list => DatasetFields::Native(PostgresDataset::$list),)*
                    $(Self::$page => <$page_read as PagedRead>::DATASET,)*
                }
            }
        }

        /// One read of the table.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Read {
            Page(PageRead),
            $($question,)*
            $($own,)*
        }

        impl Read {
            /// In the order of the table.
            pub const ALL: &[Self] = &[
                $(<$list_read as InTable>::READ,)*
                $(<$page_read as InTable>::READ,)*
                $(<$question_read as InTable>::READ,)*
                $(<$own_read as InTable>::READ,)*
            ];

            /// What the read says about itself.
            pub fn declared(self) -> &'static Declared {
                match self {
                    $(Self::Page(PageRead::$list) => const { &<$list_read as InTable>::DECLARED },)*
                    $(Self::Page(PageRead::$page) => const { &<$page_read as InTable>::DECLARED },)*
                    $(Self::$question => const { &<$question_read as InTable>::DECLARED },)*
                    $(Self::$own => const { &<$own_read as InTable>::DECLARED },)*
                }
            }

            pub fn fills(self) -> Fills {
                match self {
                    Self::Page(page) => Fills::Dataset(page.fills()),
                    $(Self::$question => Fills::Dataset(DatasetFields::Native(PostgresDataset::$question)),)*
                    $(Self::$own => <$own_read as OwnRead>::FILLS,)*
                }
            }

            /// What the checks do with its rows.
            pub(crate) fn read_by(self) -> ScanUse<DatabaseAnalysis> {
                match self {
                    $(Self::Page(PageRead::$list) => <$list_read as DeclaredRecipe>::READ_BY,)*
                    $(Self::Page(PageRead::$page) => <$page_read as DeclaredRecipe>::READ_BY,)*
                    $(Self::$question => <$question_read as DeclaredRecipe>::READ_BY,)*
                    $(Self::$own => <$own_read as DeclaredRecipe>::READ_BY,)*
                }
            }

            /// What a server of this version answered.
            #[cfg(any(test, feature = "native-test-support"))]
            pub fn recorded(self, version: u32, standby: bool) -> Answers {
                match self {
                    $(Self::Page(PageRead::$list) => <$list_read as DeclaredRecipe>::recorded(version, standby),)*
                    $(Self::Page(PageRead::$page) => <$page_read as DeclaredRecipe>::recorded(version, standby),)*
                    $(Self::$question => <$question_read as DeclaredRecipe>::recorded(version, standby),)*
                    $(Self::$own => <$own_read as DeclaredRecipe>::recorded(version, standby),)*
                }
            }

            /// A part of what only this read makes of its recording.
            #[cfg(any(test, feature = "native-test-support"))]
            pub fn saves(self) -> serde_json::Value {
                match self {
                    $(Self::Page(PageRead::$list) => <$list_read as DeclaredRecipe>::saves(),)*
                    $(Self::Page(PageRead::$page) => <$page_read as DeclaredRecipe>::saves(),)*
                    $(Self::$question => <$question_read as DeclaredRecipe>::saves(),)*
                    $(Self::$own => <$own_read as DeclaredRecipe>::saves(),)*
                }
            }
        }

        /// What every read of the table says about itself, in its order.
        pub const READS: &[Declared] = &[
            $(<$list_read as InTable>::DECLARED,)*
            $(<$page_read as InTable>::DECLARED,)*
            $(<$question_read as InTable>::DECLARED,)*
            $(<$own_read as InTable>::DECLARED,)*
        ];

        /// The rows that a check looks at as they are, for each read in the same order.
        pub const CHECKED: &[Option<CheckedRows>] = &[
            $(<$list_read as InTable>::CHECKED,)*
            $(<$page_read as InTable>::CHECKED,)*
            $(<$question_read as InTable>::CHECKED,)*
            $(<$own_read as InTable>::CHECKED,)*
        ];

        /// A row of a page that only PostgreSQL has.
        #[derive(Serialize)]
        pub enum OwnPageRow {
            $($list_fact(Box<$list_row>),)*
            $($($($page_fact(Box<$page_row>),)+)?)*
        }

        impl OwnPageRow {
            pub fn as_row(&self) -> &dyn AnyRow {
                match self {
                    $(Self::$list_fact(row) => &**row,)*
                    $($($(Self::$page_fact(row) => &**row,)+)?)*
                }
            }
        }

        impl<Row, Focus, Actor, Original, Conflicts, Replay> From<OwnPageRow>
            for PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
        {
            fn from(row: OwnPageRow) -> Self {
                match row {
                    $(OwnPageRow::$list_fact(row) => Self::$list_fact(row),)*
                    $($($(OwnPageRow::$page_fact(row) => Self::$page_fact(row),)+)?)*
                }
            }
        }
    };
}
every_read! { declare_reads }

impl Read {
    /// What one capture may cost when its caller asks for this much.
    pub fn bounded(self, requested: &CollectionBudget) -> CollectionBudget {
        self.declared().bounded(requested)
    }

    /// The first read that fills this, of a database or of a whole server. `None` if PostgreSQL has none for it.
    pub(crate) fn that_fills(fills: Fills, of_a_server: bool) -> Option<Self> {
        let subject =
            if of_a_server { RecipeSubject::Shared(SharedResourceKind::Instance) } else { RecipeSubject::Database };
        Self::ALL.iter().copied().find(|read| read.fills() == fills && read.declared().subjects.contains(&subject))
    }

    /// The most locks that one transaction of this read has at once. All sessions of a server share one table of locks, and
    /// once it's full, their statements fail. `dev/postgres_read_cost.py` counts them.
    pub fn most_locks(self) -> LockLimit {
        let looks_at_each = matches!(self, Self::Page(page) if matches!(page.page().form, Form::Sequences));
        LockLimit { own: LOCKS_OF_ONE_CONNECTION, one_of: looks_at_each.then_some(native::sequences::PLACES_FOR_ONE) }
    }

    /// What the built-in safety policy signs: the statements, and the names that a parameter of one of them may have.
    pub fn guarded_templates(self) -> Result<Vec<String>> {
        let mut templates = PRODUCT.guarded_templates(self.declared())?;
        if let Self::Page(page) = self
            && let Form::Once(page::Once { parameter: Some(parameter), .. }) = &page.page().form
            && let ArrayParameter::Text(names) = parameter()
        {
            templates.extend(names);
        }
        Ok(templates)
    }
}

impl PageRead {
    pub fn declared(self) -> &'static Declared {
        Read::Page(self).declared()
    }

    /// Saved captures hold it as the name of their source.
    pub fn name(self) -> &'static str {
        self.page().capture
    }

    pub fn dataset<D: From<PostgresDataset>>(self) -> DatasetFields<D> {
        self.fills().map_native(D::from)
    }
}

/// What every read of the table says to everybody.
pub(crate) const LISTED: [ListedRead; READS.len()] = {
    let mut listed = [READS[0].listed(); READS.len()];
    let mut at = 1;
    while at < listed.len() {
        listed[at] = READS[at].listed();
        at += 1;
    }
    listed
};

/// The releases on which the built-in safety policy covers the read with this ID. An unknown read is covered on none.
pub fn approved(recipe: &str) -> Releases {
    declared::approved(READS, recipe)
}

/// What a host registers for PostgreSQL.
pub const DECLARED_READS: DeclaredReads = DeclaredReads {
    sources: crate::scan_sources::ALL,
    rights: |recipe| rights_among(READS.iter().map(|read| (read.id, read.rights)), recipe),
    questions: crate::questions::QUESTIONS,
};

#[cfg(test)]
pub(crate) fn fixture_owner() -> culprit_model::Engine {
    let owner = &culprit_postgres_portable::ID;
    culprit_model::Roster::new([&culprit_postgres_portable::PROFILE], &[owner]).unwrap().require(owner).unwrap()
}
