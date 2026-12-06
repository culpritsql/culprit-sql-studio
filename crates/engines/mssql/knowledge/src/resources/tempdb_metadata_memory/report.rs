//! Native per-consumer reservation/usage points preserve unavailable values without a pressure or owner verdict.
use std::collections::BTreeSet;

use culprit_model::{
    ErrorCode, ObservationBounds, Result, SourceState, StateSourceCoverage, locate_error,
    native_counters::NativeCounterSet, t,
};
use culprit_protocol::{CollectionStop, NativeReadContext, ObservationReadContext};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{
    MSSQL_TEMPDB_METADATA_FEATURE_KIND, TempdbMetadataConsumer, TempdbMetadataFeature, invalid,
    tempdb_metadata_memory_owner_is_qualified, tempdb_metadata_memory_source_is_valid,
};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct TempdbMetadataMemoryEntry {
    pub observation_key: String,
    pub observed_at: String,
    pub native_consumer_id: String,
    pub native_type_code: String,
    pub native_type_name: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub description: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub allocated_bytes: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub used_bytes: Option<String>,
    pub explanation: String,
    pub investigation: String,
    pub verify: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct TempdbMetadataMemoryReport {
    pub context: ObservationReadContext,
    pub native_source: StateSourceCoverage,
    pub source_state: SourceState,
    pub read_complete: bool,
    #[serde(deserialize_with = "Option::deserialize")]
    pub metadata_enabled: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub feature_observed_at: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub tempdb_created_without_offset: Option<String>,
    /// Source rows include the independent native feature point; they are not consumer totals.
    pub native_rows: u32,
    pub observed_rows: u32,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<TempdbMetadataMemoryEntry>,
}

pub fn validate_header(
    context: &NativeReadContext,
    coverage: &StateSourceCoverage,
    row_count: usize,
    read_complete: bool,
) -> Result<()> {
    if !tempdb_metadata_memory_owner_is_qualified(context)
        || !tempdb_metadata_memory_source_is_valid(coverage)
        || row_count > coverage.records as usize
        || read_complete && row_count != coverage.records as usize
        || row_count > 0 && !matches!(coverage.state, SourceState::Collected | SourceState::Partial)
    {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

pub fn explain_samples(
    context: &NativeReadContext,
    coverage: &StateSourceCoverage,
    samples: &[(&str, &NativeCounterSet)],
    read_complete: bool,
) -> Result<TempdbMetadataMemoryReport> {
    validate_header(context, coverage, samples.len(), read_complete)?;
    let mut seen = BTreeSet::new();
    let mut native_point = None;
    let mut profile = None;
    let mut database_created = None;
    let mut entries = Vec::new();
    for &(row_key, sample) in samples {
        if row_key != sample.key()? {
            return Err(locate_error!(invalid()));
        }
        if !seen.insert(sample.identity.clone()) {
            return Err(locate_error!(invalid()));
        }
        if sample.identity.qualifiers.get("kind").map(String::as_str) == Some(MSSQL_TEMPDB_METADATA_FEATURE_KIND) {
            if profile.is_some() {
                return Err(locate_error!(invalid()));
            }
            profile = Some(TempdbMetadataFeature::from_original(sample, context)?);
            continue;
        }
        let native = TempdbMetadataConsumer::from_original(sample, context)?;
        if native_point.is_some_and(|at| at != native.observed_at())
            || database_created.is_some_and(|created| created != native.database_created())
        {
            return Err(locate_error!(invalid()));
        }
        native_point = Some(native.observed_at());
        database_created = Some(native.database_created());
        entries.push(entry(row_key, &native)?);
    }
    if read_complete && !samples.is_empty() && profile.is_none() {
        return Err(locate_error!(invalid()));
    }
    if let (Some(profile), Some(point), Some(created)) = (&profile, native_point, database_created)
        && (profile.enabled() != Some(true)
            || profile.database_created() != created
            || ObservationBounds::new(profile.observed_at(), point).is_none())
    {
        return Err(locate_error!(invalid()));
    }
    let metadata_enabled =
        profile.as_ref().and_then(TempdbMetadataFeature::enabled).or_else(|| (!entries.is_empty()).then_some(true));
    let source_state = if !read_complete && matches!(coverage.state, SourceState::Collected | SourceState::Partial) {
        SourceState::Partial
    } else {
        coverage.state
    };
    let mut limitations = vec![
        t!("view.tempdb_metadata_memory.limit.scope"),
        t!("view.tempdb_metadata_memory.limit.point"),
        t!("view.tempdb_metadata_memory.limit.owner"),
    ];
    if source_state == SourceState::Partial {
        limitations.push(t!("view.tempdb_metadata_memory.limit.partial"));
    }
    if let Some(reason) = source_limitation(coverage) {
        limitations.push(reason);
    }
    Ok(TempdbMetadataMemoryReport {
        context: ObservationReadContext::Native { context: Box::new(context.clone()) },
        native_source: coverage.clone(),
        source_state,
        read_complete,
        metadata_enabled,
        feature_observed_at: profile.as_ref().map(|profile| profile.observed_at().to_owned()),
        tempdb_created_without_offset: profile
            .as_ref()
            .map(|profile| profile.database_created())
            .or(database_created)
            .map(str::to_owned),
        native_rows: coverage.records,
        observed_rows: samples.len().try_into().map_err(|_| locate_error!(invalid()))?,
        title: t!("view.tempdb_metadata_memory.title"),
        summary: if metadata_enabled == Some(false) {
            t!("view.tempdb_metadata_memory.summary.disabled")
        } else if entries.is_empty() {
            t!("view.tempdb_metadata_memory.summary.unavailable")
        } else {
            t!("view.tempdb_metadata_memory.summary.recorded")
        },
        limitations,
        entries,
    })
}

fn source_limitation(source: &StateSourceCoverage) -> Option<String> {
    if let Some(stop) = source.stopped {
        return Some(stop.error().message);
    }
    source.error_code.map(|error| match error {
        ErrorCode::PermissionDenied => t!("view.tempdb_metadata_memory.source.denied"),
        ErrorCode::Unsupported => t!("view.tempdb_metadata_memory.source.unsupported"),
        _ => t!("view.tempdb_metadata_memory.source.failed"),
    })
}

fn entry(observation_key: &str, native: &TempdbMetadataConsumer<'_>) -> Result<TempdbMetadataMemoryEntry> {
    let sample = native.sample();
    let explanation = if !native.usage_is_applicable() {
        t!("view.tempdb_metadata_memory.usage.not_applicable")
    } else {
        match (native.allocated_bytes(), native.used_bytes()) {
            (Some(allocated), Some(used)) => {
                let allocated =
                    allocated.parse::<u64>().map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?;
                let used = used.parse::<u64>().map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?;
                if used > allocated {
                    t!("view.tempdb_metadata_memory.usage.inconsistent")
                } else if allocated == 0 {
                    t!("view.tempdb_metadata_memory.usage.zero")
                } else if used < allocated {
                    t!("view.tempdb_metadata_memory.usage.reservation")
                } else {
                    t!("view.tempdb_metadata_memory.usage.used")
                }
            }
            _ => t!("view.tempdb_metadata_memory.usage.unknown"),
        }
    };
    Ok(TempdbMetadataMemoryEntry {
        observation_key: observation_key.to_owned(),
        observed_at: native.observed_at().into(),
        native_consumer_id: sample.identity.id.clone(),
        native_type_code: native.native_type().to_string(),
        native_type_name: sample.properties["memory_consumer_type_desc"].clone(),
        description: sample.properties.get("memory_consumer_desc").cloned(),
        allocated_bytes: native.allocated_bytes().map(str::to_owned),
        used_bytes: native.used_bytes().map(str::to_owned),
        explanation,
        investigation: t!("view.tempdb_metadata_memory.investigate"),
        verify: t!("view.tempdb_metadata_memory.verify"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::tempdb_metadata_memory::{
        MSSQL_TEMPDB_METADATA_CONSUMER_KIND, MSSQL_TEMPDB_METADATA_CONSUMERS,
    };
    use culprit_model::{
        MeasurementScope, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
        native_counters::{CounterUnit, NativeCounterSample},
    };
    use culprit_protocol::{CollectionTarget, SourcePartition};

    fn context() -> NativeReadContext {
        let owner = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("native-machine"),
            native: NativeIdentity::new("native-instance"),
        };
        NativeReadContext {
            target: CollectionTarget::Shared(owner.clone()),
            partition: SourcePartition::InstanceLocal { member: Some(owner), epoch: Some("epoch-1".into()) },
            observed_from: "2020-01-01T06:02:00Z".into(),
            observed_until: "2020-01-01T06:02:01Z".into(),
            database_writable: None,
        }
    }

    fn feature(enabled: Option<bool>, observed_at: &str) -> NativeCounterSet {
        let mut properties = std::collections::BTreeMap::from([
            ("native_major".into(), "16".into()),
            ("native_edition".into(), "3".into()),
            ("observed_at".into(), observed_at.into()),
        ]);
        match enabled {
            Some(true) => {
                properties.insert("metadata_enabled".into(), "1".into());
            }
            Some(false) => {
                properties.insert("metadata_enabled".into(), "0".into());
            }
            None => {
                properties.insert("metadata_enabled_state".into(), "native-null".into());
            }
        }
        NativeCounterSet {
            identity: NativeIdentity::new("feature")
                .qualified("kind", MSSQL_TEMPDB_METADATA_FEATURE_KIND)
                .qualified("native_object", "SERVERPROPERTY")
                .qualified("database_id", "2")
                .qualified("database_created", "2020-01-01T00:00:00")
                .qualified("native_property", "IsTempDbMetadataMemoryOptimized"),
            scope: MeasurementScope::Server,
            counters: vec![],
            ratios: vec![],
            ratio_gaps: vec![],
            properties,
        }
    }

    fn consumer(id: &str, kind: i32, kind_desc: &str, allocated: u64, used: Option<u64>) -> NativeCounterSet {
        let mut counters = vec![NativeCounterSample::gauge(
            "allocated_bytes",
            allocated,
            CounterUnit::Bytes,
            MeasurementScope::Server,
            MSSQL_TEMPDB_METADATA_CONSUMERS,
            "allocated_bytes",
        )];
        let used_state = if kind != 2 {
            "not-applicable"
        } else if let Some(used) = used {
            counters.push(NativeCounterSample::gauge(
                "used_bytes",
                used,
                CounterUnit::Bytes,
                MeasurementScope::Server,
                MSSQL_TEMPDB_METADATA_CONSUMERS,
                "used_bytes",
            ));
            "measured"
        } else {
            "native-null"
        };
        NativeCounterSet {
            identity: NativeIdentity::new(id)
                .qualified("kind", MSSQL_TEMPDB_METADATA_CONSUMER_KIND)
                .qualified("native_object", MSSQL_TEMPDB_METADATA_CONSUMERS)
                .qualified("database_id", "2")
                .qualified("database_created", "2020-01-01T00:00:00"),
            scope: MeasurementScope::Server,
            counters,
            ratios: vec![],
            ratio_gaps: vec![],
            properties: std::collections::BTreeMap::from([
                ("native_major".into(), "16".into()),
                ("native_edition".into(), "3".into()),
                ("observed_at".into(), "2020-01-01T06:02:00.5Z".into()),
                ("metadata_enabled".into(), "1".into()),
                ("memory_consumer_type".into(), kind.to_string()),
                ("memory_consumer_type_desc".into(), kind_desc.into()),
                ("used_bytes_state".into(), used_state.into()),
            ]),
        }
    }

    #[test]
    fn distinguishes_reservation_used_not_applicable_and_disabled() {
        let ctx = context();
        let feat = feature(Some(true), "2020-01-01T06:02:00Z");
        let varheap = consumer("1", 2, "VARHEAP", 1024, Some(512));
        let hash = consumer("2", 3, "HASH", 2048, None);
        let fk = feat.key().unwrap();
        let vk = varheap.key().unwrap();
        let hk = hash.key().unwrap();
        let coverage =
            StateSourceCoverage::collected(crate::read_sources::resources::TEMPDB_METADATA_MEMORY.id.into(), 3);
        let report = explain_samples(&ctx, &coverage, &[(&fk, &feat), (&vk, &varheap), (&hk, &hash)], true).unwrap();
        assert_eq!(report.metadata_enabled, Some(true));
        assert_eq!(report.summary, t!("view.tempdb_metadata_memory.summary.recorded"));
        assert_eq!(report.entries[0].explanation, t!("view.tempdb_metadata_memory.usage.reservation"));
        assert_eq!(report.entries[1].explanation, t!("view.tempdb_metadata_memory.usage.not_applicable"));

        let disabled = feature(Some(false), "2020-01-01T06:02:00Z");
        let dk = disabled.key().unwrap();
        let disabled_cov =
            StateSourceCoverage::collected(crate::read_sources::resources::TEMPDB_METADATA_MEMORY.id.into(), 1);
        let disabled_report = explain_samples(&ctx, &disabled_cov, &[(&dk, &disabled)], true).unwrap();
        assert_eq!(disabled_report.metadata_enabled, Some(false));
        assert_eq!(disabled_report.summary, t!("view.tempdb_metadata_memory.summary.disabled"));
    }

    #[test]
    fn downgrades_incomplete_read_and_maps_source_errors() {
        let ctx = context();
        let coverage = StateSourceCoverage::unavailable(
            crate::read_sources::resources::TEMPDB_METADATA_MEMORY.id.into(),
            ErrorCode::PermissionDenied,
            None,
        );
        let report = explain_samples(&ctx, &coverage, &[], true).unwrap();
        assert!(report.limitations.contains(&t!("view.tempdb_metadata_memory.source.denied")));
        assert_eq!(report.summary, t!("view.tempdb_metadata_memory.summary.unavailable"));
    }
}
