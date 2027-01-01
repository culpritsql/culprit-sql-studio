//! Native capture populations carried by the host's snapshot dataset tag.
use crate::{
    facts::MysqlFact,
    reads::{Records, every_read},
};
use culprit_model::{Result, SharedResourceKind};
use culprit_protocol::{
    CollectionStop, CollectionSubject, RecipePurpose, RetainedPointFamily, TelemetryStream,
    own_datasets::{OwnDatasets, ReadHeader},
    source_observation::CollectionSource,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

macro_rules! declare_datasets {
    (
        point { $($dataset:ident = $read:ty => $fact:ident($row:ty);)* }
        common { $($common:ident = $common_read:ty => $common_fact:ident($common_row:ty);)* }
        server { $($server:ident = $server_read:ty => $server_fact:ident($server_row:ty);)* }
        own { $($own:ident = $own_read:ty => $($own_fact:ident($own_row:ty)),*;)* }
        $($others:tt)*
    ) => {
        /// Native acquisition identities, available before a provider has read its first row.
        #[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
        #[serde(rename_all = "kebab-case")]
        #[ts(rename = "MysqlDataset")]
        #[derive(culprit_model::EngineOwners)]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
        pub enum MysqlCaptureDataset {
            $($dataset,)*
            $($server,)*
            $($own,)*
        }
    };
}
every_read! { declare_datasets }

impl<Row, Read, Focus> OwnDatasets for MysqlFact<Row, Read, Focus> {
    fn streams(_: MysqlCaptureDataset) -> &'static [TelemetryStream] {
        &[TelemetryStream::OperationalSamples]
    }

    fn validate_plain_subject(dataset: MysqlCaptureDataset, subject: &CollectionSubject) -> Result<()> {
        let read = dataset.read();
        let is_server = matches!(subject, CollectionSubject::Shared { resource }
            if resource.kind == SharedResourceKind::Instance);
        // What a collector repeats by itself has to name the server. The provider refuses the other reads without it.
        let names_its_server = is_server || !read.is_of_a_server() || !Self::admits_incident_original(dataset);
        let is_admitted = read.records != Records::ItsIncident && names_its_server;
        is_admitted.then_some(()).ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }

    fn permits_plain_capture(dataset: MysqlCaptureDataset) -> bool {
        dataset.read().records != Records::ItsIncident
    }

    fn retained_point_family(dataset: MysqlCaptureDataset) -> Option<RetainedPointFamily> {
        dataset.read().history
    }

    fn repeats_every(dataset: MysqlCaptureDataset) -> Option<u32> {
        dataset.read().repeats.seconds()
    }

    fn admits_incident_original(dataset: MysqlCaptureDataset) -> bool {
        dataset.read().purpose.serves(RecipePurpose::Baseline)
    }

    fn names_spilled_statements(_: MysqlCaptureDataset) -> bool {
        false
    }

    fn holds_cached_statements(_: MysqlCaptureDataset) -> bool {
        false
    }

    fn place_fits<Host: From<MysqlCaptureDataset> + PartialEq>(
        dataset: MysqlCaptureDataset,
        _: &impl CollectionSource,
        read: ReadHeader<'_, Host>,
    ) -> Option<bool> {
        match dataset.read().records {
            Records::Nothing => None,
            Records::WhatItFound => Some(false),
            Records::ItsIncident => read.is_bare.then_some(false),
        }
    }
}
