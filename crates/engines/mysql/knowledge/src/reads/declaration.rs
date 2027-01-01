//! What a read has to say about itself. Nothing here has a default, so a read that forgets one doesn't compile.
#[cfg(any(test, feature = "native-test-support"))]
use super::Recording;
use super::{
    FrozenRows, InstanceRead,
    capture::{paged, profile::Approved, recipes::Server},
    point::RowsFrame,
};
use crate::{
    capture_dataset::MysqlCaptureDataset, facts::MysqlFact, own_scans::ServerAnalysis, paged_capture::MysqlSnapshotKind,
};
use culprit_model::{Result, error::DeclaredRight};
use culprit_protocol::{
    CollectionBudget, DatasetFields, RecipePurpose, RetainedPointFamily, TelemetryCollection,
    declared_reads::{Approval, OnStandby, ReadId, ReadRow, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};
use serde::{Serialize, de::DeserializeOwned};
use std::marker::PhantomData;

/// One read of MySQL or MariaDB, whatever its form.
pub trait DeclaredRecipe: Sized + Send + Sync + 'static {
    const RECIPE: Recipe<Self>;
    /// What a server answered. More than one if the product or its release changes the statements. The tests run the read
    /// against each of them, so a read without one doesn't compile there.
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Recording>;
    /// A part of what this read, and no other one, makes of a recording: some fields of a saved row or of its capture, and
    /// one of their values is in the recording itself. So a test fails when the read asks, decodes or saves something else.
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value;
}

/// What a read asks, what it may spend and who may ask it.
pub struct Recipe<Read> {
    pub id: ReadId<Read>,
    /// Goes up when the statements or the meaning of a row change.
    pub version: u32,
    pub purpose: RecipePurpose,
    pub repeats: Repeats,
    /// On which releases a schedule may send it. There the built-in safety policy signs its statements.
    pub approval: Approval<Approved>,
    /// What a replica answers.
    pub on_standby: OnStandby,
    /// What the login needs. A refusal names it.
    pub rights: &'static [DeclaredRight],
    /// How far the budget of a request can reach.
    pub limit: fn(&CollectionBudget) -> CollectionBudget,
    /// The statements that it can send to this server, in the order of their first use. What sets up the session comes
    /// before them, and what proves the server of a [`PointRead`](super::PointRead) too.
    pub statements: fn(Server<'_>) -> Result<Vec<String>>,
}

/// A read that fills one dataset with one kind of row.
pub trait DatasetRead: DeclaredRecipe {
    type Row: ReadRow + Serialize + DeserializeOwned + Clone + Send + Sync;
    const SAVED: Saved;
    /// What the checks do with its rows. If none reads them yet, it says which one has to. Those of a dataset that every
    /// engine has are read the same way for all of them, which is [`ScanUse::Shared`].
    const READ_BY: ScanUse<ServerAnalysis>;
}

/// The place of a read in the table. Only its row there can write this.
pub trait Listed: DatasetRead {
    const NAME: InstanceRead;
    const DATASET: DatasetFields<MysqlCaptureDataset>;
    const SOURCES: &'static [&'static str];
    fn into_fact<Row, Read, Focus>(row: Self::Row) -> MysqlFact<Row, Read, Focus>;
    fn freeze(rows: RowsFrame<Self::Row>) -> FrozenRows;
}

/// What a saved capture says about the read that took it.
pub struct Saved {
    /// Its rows and its coverage have this name. Saved reports hold it.
    pub source: &'static str,
    /// What the capture calls the read.
    pub capture: &'static str,
}

/// A read that no form fits, so it says what a form would have said about its captures.
pub trait OwnRead: DeclaredRecipe {
    /// What a request names.
    const SUBJECTS: &'static [RecipeSubject];
    /// The sources whose coverage it reports. Its rows have these names too.
    const SOURCES: &'static [&'static str];
}

/// It alone fills a dataset that only MySQL or MariaDB has.
pub trait FillsDataset: OwnRead {
    const CAPTURES: Captures<Self>;
    /// What the checks do with its rows.
    const READ_BY: ScanUse<ServerAnalysis>;
}

/// What the collection path and the checks have to know about the captures of a read.
pub struct Captures<Read> {
    pub of: CapturesOf<Read>,
    /// What the capture calls the read.
    pub name: &'static str,
    pub records: Records,
    /// Which history its points belong to. `None` if nobody reads them over time.
    pub history: Option<RetainedPointFamily>,
}

/// What a capture says about its own question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Records {
    /// Nothing, because every capture of the dataset asks the same.
    Nothing,
    /// The group or the cluster that it found. A capture without it has no place.
    WhatItFound,
    /// The incident that it was asked about. Nobody reads the dataset without one.
    ItsIncident,
}

/// It knows its read, so nobody takes what another read says about its captures.
pub struct CapturesOf<Read>(PhantomData<fn() -> Read>);

impl<Read> CapturesOf<Read> {
    pub const THIS: Self = Self(PhantomData);
}

/// Its captures have the form that every engine has.
pub trait SharedRead: OwnRead {
    const COLLECTS: TelemetryCollection<DatasetFields<MysqlCaptureDataset>>;
    const READ_BY: ScanUse<ServerAnalysis>;
}

/// It publishes its rows while they come, page by page.
pub trait SnapshotRead: DeclaredRecipe {
    const KIND: MysqlSnapshotKind;
    /// In the order in which it asks them. It names them all, also those that this server doesn't have.
    const RECIPES: &'static [paged::Recipe];
    const READ_BY: ScanUse<ServerAnalysis>;
}
