//! Query Store metadata observed on the held database connection for one closed interval.

use super::{layout::NativeLayout, reads::intervals::Neighbours, settings::has_stopped, waits};
use crate::query_store::page_server_reads::PageServerProperty;
use crate::row::{NativeRow, optional_boolean, optional_code, text};
use culprit_model::{Result, time::TelemetryInterval};
use culprit_mssql_portable::reports::page_reads::PageServerReadAvailability;
use culprit_protocol::{
    IntervalRecording, NativeReadContext, PartlyRecorded, QueryIdGeneration,
    runtime_population::NativeRuntimePopulationCatalog, wait_semantics::WaitCaptureState,
};
use std::collections::{BTreeMap, BTreeSet};

const REPLICA_GROUP_DIMENSION: &str = "replica_group_id";

#[derive(Clone)]
pub struct HistoryMetadata {
    pub interval: TelemetryInterval,
    pub recording: IntervalRecording,
    pub owner: NativeReadContext,
    pub query_ids: QueryIdGeneration,
    pub settings: HistorySettings,
    pub population_catalog: Option<NativeRuntimePopulationCatalog>,
    pub replica_group_ids: Vec<String>,
}

impl HistoryMetadata {
    pub fn population_qualifiers(identity: &culprit_model::NativeIdentity) -> BTreeMap<String, String> {
        [(REPLICA_GROUP_DIMENSION.into(), identity.id.clone())].into()
    }

    pub fn dimensions(&self) -> BTreeMap<String, Vec<String>> {
        if self.replica_group_ids.is_empty() {
            BTreeMap::new()
        } else {
            [(REPLICA_GROUP_DIMENSION.into(), self.replica_group_ids.clone())].into()
        }
    }

    pub fn query_history_description(&self) -> culprit_protocol::QueryHistoryDescription {
        use culprit_protocol::{
            QueryHistoryDescription, QueryHistoryPopulationBinding, QueryHistoryPopulationBindingEntry,
        };
        let population_binding = match &self.population_catalog {
            Some(catalog) if !catalog.partitioned => QueryHistoryPopulationBinding::Unpartitioned,
            Some(catalog) => QueryHistoryPopulationBinding::Dimensions {
                bindings: catalog
                    .populations
                    .iter()
                    .map(|population| QueryHistoryPopulationBindingEntry {
                        qualifiers: Self::population_qualifiers(&population.identity),
                        population: population.identity.clone(),
                    })
                    .collect(),
            },
            None => QueryHistoryPopulationBinding::Unknown,
        };
        QueryHistoryDescription {
            interval: self.interval.clone(),
            recording: self.recording,
            acquisition_owner: Some(Box::new(self.owner.clone())),
            query_ids: self.query_ids.clone(),
            population_catalog: self.population_catalog.clone(),
            population_binding,
            unlisted: vec![],
            dimensions: self.dimensions(),
            native_properties: self.settings.native_properties(),
            waits: Some(waits::semantics(self.settings.wait_capture)),
        }
    }
}

#[derive(Clone)]
pub struct HistorySettings {
    pub layout: NativeLayout,
    pub capture_mode: String,
    pub actual_state: String,
    pub read_only_reason: Option<u64>,
    pub wait_capture: WaitCaptureState,
    /// Whether the login may see the names of all procedures. Query Store itself has only their numbers.
    pub object_names: bool,
}

impl HistorySettings {
    pub fn decode(row: &NativeRow) -> Result<Self> {
        let layout = NativeLayout::decode(row)?;
        Ok(Self {
            layout,
            object_names: optional_boolean(row, "metadata_visibility")? == Some(true),
            actual_state: text(row, "actual_state_desc")?,
            read_only_reason: optional_code(row, "readonly_reason")?,
            capture_mode: text(row, "query_capture_mode_desc")?,
            wait_capture: if layout.waits { waits::capture_state(row)? } else { WaitCaptureState::Unavailable },
        })
    }

    /// The borders of an interval are the usual ones, whether Query Store recorded all the time between them or not.
    pub fn recording(&self, neighbours: Neighbours) -> IntervalRecording {
        // It begins no interval while it's read-only. So only the last one can be the one in which it stopped.
        let because = if !neighbours.newer && has_stopped(self.layout.mode, self.read_only_reason) {
            PartlyRecorded::Stopped
        } else if !neighbours.older {
            PartlyRecorded::NothingOlder
        } else {
            return IntervalRecording::Throughout;
        };
        IntervalRecording::MaybePartly { because }
    }

    /// `None` if it may be the history of a secondary, which its primary goes on recording.
    pub fn records_now(&self) -> Option<bool> {
        let has_stopped = has_stopped(self.layout.mode, self.read_only_reason);
        (!has_stopped || self.read_only_reason.is_some()).then_some(!has_stopped)
    }

    pub fn native_properties(&self) -> BTreeMap<String, String> {
        use culprit_protocol::QueryHistoryDescription;
        [
            (QueryHistoryDescription::DEFINITION_MODE.into(), QueryHistoryDescription::VERSIONED_DEFINITIONS.into()),
            ("capture_mode".into(), self.capture_mode.clone()),
            ("runtime_replica_dimension".into(), self.layout.partitioned.to_string()),
            ("tempdb_metric_available".into(), self.layout.tempdb.to_string()),
            ("log_bytes_metric_available".into(), self.layout.log_bytes.to_string()),
            ("waits_view_available".into(), self.layout.waits.to_string()),
            ("actual_state".into(), self.actual_state.clone()),
            ("local_capture_permitted".into(), self.layout.mode.accepts_local_capture().to_string()),
            ("variant_families".into(), self.layout.variants.native_property().into()),
            ("object_names_visible".into(), self.object_names.to_string()),
            (PageServerReadAvailability::PROPERTY.into(), self.layout.page_server_reads.native_property().into()),
        ]
        .into()
    }
}

/// Native definitions stay attached to their measurements while the host assigns archive IDs.
pub enum HistoryRow {
    Fragment { measurement: super::fragment::QueryStoreFragment, referent: super::definitions::ReferencedPlan },
    Definition(super::definitions::StoredDefinition),
}

pub type HistoryPage = culprit_protocol::CollectionReadFields<HistoryRow, String>;

/// Reobserved metadata is compared with the original capture before drained runtime groups can add membership.
pub struct HistoryRecheck {
    pub metadata: HistoryMetadata,
    pub observed_groups: Option<ObservedGroups>,
}

pub struct ObservedGroups {
    pub runtime: BTreeSet<i64>,
    pub waits: BTreeSet<i64>,
}

impl HistoryRecheck {
    pub fn complete_membership(mut self) -> Result<Option<HistoryMetadata>> {
        let Some(groups) = self.observed_groups.filter(|groups| !groups.runtime.is_empty()) else {
            return Ok(Some(self.metadata));
        };
        if !groups.waits.is_subset(&groups.runtime) {
            return Ok(None);
        }
        let interval = &self.metadata.interval;
        let catalog = super::replicas::observed_catalog(
            groups.runtime.into_iter().map(super::population::Population::ReplicaGroup),
            &interval.from,
            &interval.until,
        )?;
        let catalog = super::replicas::native_catalog(&catalog)?;
        self.metadata.replica_group_ids =
            catalog.populations.iter().map(|population| population.identity.id.clone()).collect();
        self.metadata.population_catalog = Some(catalog);
        Ok(Some(self.metadata))
    }

    pub fn complete_query_history(
        self,
        accepts_current: impl FnOnce(culprit_protocol::QueryHistoryDescription) -> bool,
    ) -> Result<Option<culprit_protocol::QueryHistoryDescription>> {
        let history = self.metadata.query_history_description();
        if !history.is_valid() {
            return Err(crate::row::invalid_data());
        }
        if !accepts_current(history) {
            return Ok(None);
        }
        Ok(self.complete_membership()?.map(|metadata| metadata.query_history_description()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query_store::{QueryStoreReadMode, variants::Availability};
    use culprit_model::{DatabaseIdentity, NativeIdentity};
    use culprit_protocol::SourcePartition;

    fn metadata(replica_group_ids: Vec<String>) -> HistoryMetadata {
        HistoryMetadata {
            interval: TelemetryInterval {
                from: "2026-01-01T00:00:00Z".into(),
                until: "2026-01-01T01:00:00Z".into(),
                native_id: "1".into(),
            },
            owner: NativeReadContext {
                target: DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None).into(),
                partition: SourcePartition::Target,
                database_writable: Some(true),
                observed_from: "2026-01-01T01:00:00Z".into(),
                observed_until: "2026-01-01T01:00:01Z".into(),
            },
            recording: IntervalRecording::Throughout,
            query_ids: QueryIdGeneration::Unknown { refusal: None },
            settings: HistorySettings {
                layout: NativeLayout {
                    edition: 3,
                    tempdb: true,
                    log_bytes: true,
                    page_server_reads: PageServerReadAvailability::NotApplicable,
                    waits: true,
                    variants: Availability::Unavailable,
                    mode: QueryStoreReadMode::ReadWrite,
                    partitioned: !replica_group_ids.is_empty(),
                },
                capture_mode: "AUTO".into(),
                actual_state: "READ_WRITE".into(),
                read_only_reason: Some(0),
                wait_capture: WaitCaptureState::Enabled,
                object_names: true,
            },
            population_catalog: None,
            replica_group_ids,
        }
    }

    /// Without that right, a query whose procedure has no name may still belong to one.
    #[test]
    fn only_a_login_with_the_right_sees_the_names_of_all_procedures() {
        use crate::{
            query_store::reads::fixture::history::options,
            row::{Val, replace},
        };
        let sees_names = |right: Val| {
            let row = replace(&options(3, false), &[("metadata_visibility", right)]);
            HistorySettings::decode(&row).unwrap().object_names
        };
        assert!(sees_names(Val::Int(1)));
        assert!(!sees_names(Val::Int(0)) && !sees_names(Val::Null));
    }

    #[test]
    fn an_hour_is_whole_unless_query_store_may_have_begun_or_stopped_in_it() {
        const FULL: u64 = 65_536;
        const SECONDARY: u64 = 8;
        let partly = |because| IntervalRecording::MaybePartly { because };
        let (whole, begun, stopped) =
            (IntervalRecording::Throughout, partly(PartlyRecorded::NothingOlder), partly(PartlyRecorded::Stopped));
        for (mode, reason, neighbours, expected) in [
            (QueryStoreReadMode::ReadWrite, 0, (true, true), whole),
            // An hour is read soon after its end. Nothing may have run since then.
            (QueryStoreReadMode::ReadWrite, 0, (true, false), whole),
            (QueryStoreReadMode::ReadWrite, 0, (false, true), begun),
            (QueryStoreReadMode::ReadWrite, 0, (false, false), begun),
            (QueryStoreReadMode::ReadOnly, FULL, (true, false), stopped),
            (QueryStoreReadMode::ReadOnly, 0, (true, false), stopped),
            (QueryStoreReadMode::ReadOnly, FULL, (false, false), stopped),
            // It went on after this hour and stopped in a later one.
            (QueryStoreReadMode::ReadOnly, FULL, (true, true), whole),
            (QueryStoreReadMode::ReadOnly, SECONDARY, (true, false), whole),
            (QueryStoreReadMode::ReadCaptureSecondary, SECONDARY, (true, false), whole),
        ] {
            let mut settings = metadata(Vec::new()).settings;
            (settings.layout.mode, settings.read_only_reason) = (mode, Some(reason));
            let (older, newer) = neighbours;
            assert_eq!(settings.recording(Neighbours { older, newer }), expected, "{mode:?} {reason} {neighbours:?}");
        }
    }

    #[test]
    fn query_store_says_that_it_doesnt_record_only_if_no_primary_goes_on_for_it() {
        for (mode, reason, expected) in [
            (QueryStoreReadMode::ReadWrite, Some(0), Some(true)),
            (QueryStoreReadMode::ReadWrite, None, Some(true)),
            (QueryStoreReadMode::ReadCaptureSecondary, Some(8), Some(true)),
            (QueryStoreReadMode::ReadOnly, Some(8), Some(true)),
            (QueryStoreReadMode::ReadOnly, Some(0), Some(false)),
            (QueryStoreReadMode::ReadOnly, Some(65_536), Some(false)),
            (QueryStoreReadMode::ReadOnly, None, None),
        ] {
            let mut settings = metadata(Vec::new()).settings;
            (settings.layout.mode, settings.read_only_reason) = (mode, reason);
            assert_eq!(settings.records_now(), expected, "{mode:?} {reason:?}");
        }
    }

    #[test]
    fn history_metadata_declares_replica_group_qualifiers_and_dimensions() {
        let qualifiers = HistoryMetadata::population_qualifiers(&NativeIdentity::new("2"));
        assert_eq!(qualifiers, [(REPLICA_GROUP_DIMENSION.into(), "2".into())].into());

        assert!(metadata(Vec::new()).dimensions().is_empty());
        assert_eq!(
            metadata(vec!["1".into(), "2".into()]).dimensions(),
            [(REPLICA_GROUP_DIMENSION.into(), vec!["1".into(), "2".into()])].into()
        );
    }
}
