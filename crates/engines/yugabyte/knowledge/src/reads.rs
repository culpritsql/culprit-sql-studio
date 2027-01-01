//! What Culprit asks a node of YugabyteDB. The driver owns the connection, its cancellation, the deadlines and the statements
//! of a person.
pub mod activity;
pub mod approval;
pub mod ash;
#[cfg(test)]
mod capture_tests;
pub mod catalog;
mod declaration;
#[cfg(test)]
mod fixture;
pub mod global;
pub mod history;
pub mod index_usage;
pub mod lists;
mod members;
pub mod native;
pub(crate) mod one_node;
pub mod operational;
pub mod paged;
pub mod probe;
pub mod progress;
#[cfg(any(test, feature = "native-test-support"))]
pub mod recorded;
pub mod resources;
mod servers;
pub mod sessions;
pub mod statements;
pub mod terminations;
#[cfg(test)]
mod tests;
pub mod trust;
pub mod waits;
pub mod workload;

#[cfg(test)]
pub(crate) use crate::live_scan::fixture_owner;
pub use crate::live_scan::{ScanDriver, Target, capture_plans, observe};
pub use declaration::{Asked, DeclaredRecipe, Form, FormedRead, Kept, ListRead, Whose, WithoutRows};
#[cfg(test)]
pub(crate) use fixture::row as fixture_row;
pub use servers::{PRODUCT, RELEASES};

#[cfg(any(test, feature = "native-test-support"))]
use crate::family::scripted::Answers;
use crate::{
    capture_dataset::YugabyteCaptureDataset,
    evidence::YugabyteFact,
    family::declared::{self, Declared},
    own_scans::NodeAnalysis,
    paged_capture::PageRead,
    probe::Probe,
};
use culprit_model::{Result, error::DeclaredRight, releases::Releases};
use culprit_protocol::{
    DatasetFields,
    declared_reads::{CheckedRows, ListedRead, ReadRow},
    recipes::{DeclaredReads, rights_among},
    saved_scan::ScanUse,
};
use declaration::every_statement;
use paged::Pages;

/// What other logins do on the node, and what only an administrator of the cluster sees: the CPU and memory of the hosts, or
/// who waits for whom. Each right opens its own part.
const STATS_AND_CLUSTER: &[DeclaredRight] = &[DeclaredRight::everywhere("pg_read_all_stats + yb_db_admin")];
/// Why an operator has to approve a read before it repeats.
const NOT_MEASURED: &str =
    "Nobody has measured what it costs on a busy server. An operator can approve and schedule it.";
/// Why an approved read has no numbers in the files of the releases.
const MEASURED_BY_HAND: &str = "Measured by hand on 2026.1, before the numbers of each read were kept in a file.";

/// Every read of a node. Nothing else names one.
macro_rules! every_read {
    ($take:ident) => {
        $take! {
            // The sessions. Every engine has such a poll, and it's no dataset.
            poll {
                crate::reads::activity::Activity;
            }
            // The datasets that every engine has, and the read that fills one.
            shared {
                Operational = crate::reads::operational::Operational;
                MaintenanceProgress = crate::reads::progress::MaintenanceProgress;
                StatementCounters = crate::reads::statements::StatementCounters;
                StatementDefinitions = crate::reads::statements::StatementDefinitions;
                RetainedPlans = crate::reads::lists::retained_plans::RetainedPlans;
                Settings = crate::reads::lists::settings::Settings;
                Tables = crate::reads::lists::tables::Tables;
                Indexes = crate::reads::lists::indexes::Indexes;
                Columns = crate::reads::lists::columns::Columns;
                ForeignKeys = crate::reads::lists::foreign_keys::ForeignKeys;
                CheckConstraints = crate::reads::lists::check_constraints::CheckConstraints;
                Objects = crate::reads::lists::objects::Objects;
                Triggers = crate::reads::lists::triggers::Triggers;
                Partitions = crate::reads::lists::partitions::Partitions;
                Statistics = crate::reads::lists::statistics::Statistics;
            }
            // The datasets that only YugabyteDB has. Then the fact that holds one row: `Dataset = path::Read => Fact(path::Row);`
            own {
                LocalTablets = crate::reads::lists::local_tablets::LocalTablets
                    => LocalTablet(crate::reads::lists::local_tablets::YsqlLocalTablet);
            }
            // The same, but only an incident gets it, with a question that names what it is about.
            asked {
                NodeWork = crate::reads::native::node_work::WhoWorked => NodeWork(crate::node_work::NodeWork);
            }
        }
    };
}
pub(crate) use every_read;

/// One read of the table.
pub struct Read {
    pub declared: Declared<Probe>,
    pub collection: Collection,
    pub form: Form,
    pub(crate) read_by: fn() -> ScanUse<NodeAnalysis>,
    /// The rows, if a check looks at them as they are.
    pub checked: Option<CheckedRows>,
    #[cfg(any(test, feature = "native-test-support"))]
    pub recordings: fn() -> Vec<Answers>,
    /// What only this read makes of its recordings.
    #[cfg(any(test, feature = "native-test-support"))]
    pub saves: fn() -> serde_json::Value,
}

/// What a schedule asks a read for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Collection {
    Activity,
    Dataset(DatasetFields<YugabyteCaptureDataset>),
}

impl Read {
    const fn of<Row: Listed>(collection: Collection) -> Self {
        Self {
            declared: Row::DECLARED,
            collection,
            form: Row::FORM,
            read_by: || Row::READ_BY,
            checked: checked::<Row>(collection),
            #[cfg(any(test, feature = "native-test-support"))]
            recordings: Row::recordings,
            #[cfg(any(test, feature = "native-test-support"))]
            saves: Row::saves,
        }
    }

    /// `None` if it has another form than pages.
    pub fn in_pages(&'static self) -> Option<PageRead> {
        match (self.collection, self.form) {
            (Collection::Dataset(dataset), Form::Pages(pages)) => Some(PageRead { read: self, dataset, pages }),
            _ => None,
        }
    }

    /// The read that fills this collection. `None` if YugabyteDB has none for it.
    pub(crate) fn that_fills(collection: Collection) -> Option<&'static Self> {
        READS.iter().copied().find(|read| read.collection == collection)
    }
}

/// The rows that a check looks at as they are. A scan asks a list on its own. Any other form is about something that only its
/// question names, or it has a capture of its own.
const fn checked<Row: FormedRead>(collection: Collection) -> Option<CheckedRows> {
    let read_by = Row::READ_BY;
    let rows = match &read_by {
        ScanUse::Read(NodeAnalysis::TheRowItself(rows)) => Some(*rows),
        _ => None,
    };
    // A constant can't drop the list that another answer holds.
    std::mem::forget(read_by);
    if let Some(rows) = rows {
        let is_own = matches!(collection, Collection::Dataset(DatasetFields::Native(_)));
        assert!(is_own, "a dataset that every engine has gives no check its rows as they are");
        assert!(matches!(Row::FORM, Form::Pages(Pages::List(_))), "a scan can only ask a list for its rows");
        rows.assert_fits(Row::RECIPE.sources);
    }
    rows
}

/// The place of a read in the table. Only its row there can write this.
pub trait Listed: FormedRead {
    const DECLARED: Declared<Probe>;
    const READ: &'static Read;
    const SOURCES: &'static [&'static str];
}

macro_rules! declare_reads {
    (@row $read:ty, $collection:expr, $has_own_dataset:literal) => {
        impl Listed for $read {
            const DECLARED: Declared<Probe> =
                Declared::of(<Self as DeclaredRecipe>::RECIPE, $has_own_dataset, every_statement::<Self>);
            const READ: &'static Read = &Read::of::<Self>($collection);
            const SOURCES: &'static [&'static str] = <Self as DeclaredRecipe>::RECIPE.sources;
        }
    };
    (
        poll { $poll:ty; }
        shared { $($shared:ident = $shared_read:ty;)* }
        own { $($own:ident = $own_read:ty => $own_fact:ident($own_row:ty);)* }
        asked { $($asked:ident = $asked_read:ty => $asked_fact:ident($asked_row:ty);)* }
    ) => {
        declare_reads! { @row $poll, Collection::Activity, false }
        $(declare_reads! { @row $shared_read, Collection::Dataset(DatasetFields::$shared), false })*
        $(declare_reads! { @row $own_read, YugabyteCaptureDataset::$own.collection(), true })*
        $(declare_reads! { @row $asked_read, YugabyteCaptureDataset::$asked.collection(), true })*

        /// In the order of the table.
        pub const READS: &[&Read] = &[
            <$poll as Listed>::READ,
            $(<$shared_read as Listed>::READ,)*
            $(<$own_read as Listed>::READ,)*
            $(<$asked_read as Listed>::READ,)*
        ];
        /// The same reads, as the family and the host ask about them.
        pub const DECLARED: &[Declared<Probe>] = &[
            <$poll as Listed>::DECLARED,
            $(<$shared_read as Listed>::DECLARED,)*
            $(<$own_read as Listed>::DECLARED,)*
            $(<$asked_read as Listed>::DECLARED,)*
        ];

        impl YugabyteCaptureDataset {
            pub fn read(self) -> &'static Read {
                match self {
                    $(Self::$own => <$own_read as Listed>::READ,)*
                    $(Self::$asked => <$asked_read as Listed>::READ,)*
                }
            }

            /// Whether only an incident gets it.
            pub(crate) const fn answers_a_question(self) -> bool {
                match self {
                    $(Self::$own => false,)*
                    $(Self::$asked => true,)*
                }
            }
        }

        /// A row of a dataset that only YugabyteDB has.
        #[derive(serde::Serialize)]
        pub enum OwnRow { $($own(Box<$own_row>),)* $($asked(Box<$asked_row>),)* }

        culprit_protocol::rows_of_reads! {
            impl[] OwnRow { $($own of $own_read,)* $($asked of $asked_read,)* }
        }

        impl OwnRow {
            pub fn dataset(&self) -> YugabyteCaptureDataset {
                match self {
                    $(Self::$own(_) => YugabyteCaptureDataset::$own,)*
                    $(Self::$asked(_) => YugabyteCaptureDataset::$asked,)*
                }
            }

            /// Tells the row from the others of its capture.
            pub fn key(&self) -> Result<String> {
                match self {
                    $(Self::$own(row) => ReadRow::key(&**row),)*
                    $(Self::$asked(row) => ReadRow::key(&**row),)*
                }
            }

            pub fn into_fact<Maintenance>(self) -> YugabyteFact<Maintenance> {
                match self {
                    $(Self::$own(row) => YugabyteFact::$own_fact(row),)*
                    $(Self::$asked(row) => YugabyteFact::$asked_fact(row),)*
                }
            }
        }

        $(
            impl From<$own_row> for crate::paged_capture::PageRow {
                fn from(row: $own_row) -> Self { Self::Own(OwnRow::$own(Box::new(row))) }
            }
        )*
        $(
            impl From<$asked_row> for OwnRow {
                fn from(row: $asked_row) -> Self { Self::$asked(Box::new(row)) }
            }
        )*
    };
}
every_read! { declare_reads }

impl YugabyteCaptureDataset {
    const fn collection(self) -> Collection {
        Collection::Dataset(DatasetFields::Native(self))
    }
}

/// What every read of the table says to everybody.
pub(crate) const LISTED: [ListedRead; DECLARED.len()] = {
    let mut listed = [DECLARED[0].listed(); DECLARED.len()];
    let mut at = 1;
    while at < listed.len() {
        listed[at] = DECLARED[at].listed();
        at += 1;
    }
    listed
};

pub(crate) const CHECKED: [Option<CheckedRows>; READS.len()] = {
    let (mut checked, mut at) = ([None; READS.len()], 0);
    while at < checked.len() {
        checked[at] = READS[at].checked;
        at += 1;
    }
    checked
};

/// The releases on which the built-in safety policy covers the read with this ID. An unknown read is covered on none.
pub fn approved(recipe: &str) -> Releases {
    declared::approved(DECLARED, recipe)
}

/// What a host registers for YugabyteDB.
pub const DECLARED_READS: DeclaredReads = DeclaredReads {
    sources: crate::scan_sources::ALL,
    rights: |recipe| rights_among(DECLARED.iter().map(|read| (read.id, read.rights)), recipe),
    questions: crate::questions::QUESTIONS,
};
