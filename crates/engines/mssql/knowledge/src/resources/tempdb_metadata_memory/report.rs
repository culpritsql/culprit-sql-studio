//! Native per-consumer reservation/usage points preserve unavailable values without a pressure or owner verdict.
use std::collections::BTreeSet;

use culprit_check_kit::sections::{GenericDecl, SectionTitle, read_between};
use culprit_model::{
    Counter, ErrorCode, GenericSection, ObservationBounds, Result, SectionBody, SectionCell, SectionEntry,
    SectionValue, SourceOutcome, SourceState, StateSourceCoverage, UtcInstant, catalog_key, locate_error, message,
    native_counters::NativeCounterSet,
};
use culprit_protocol::{NativeReadContext, own_rows::HostRow, saved_report::OwnRead};

use crate::{
    facts::snapshot::FactIn,
    resources::{performance::report::counter_set, pool::operational::lent_pool},
};

use super::{
    MSSQL_TEMPDB_METADATA_FEATURE_KIND, TempdbMetadataConsumer, TempdbMetadataFeature, invalid,
    tempdb_metadata_memory_owner_is_qualified, tempdb_metadata_memory_source_is_valid,
};

pub const SECTION: GenericDecl = GenericDecl {
    id: "tempdb_metadata_memory",
    source: crate::read_sources::resources::TEMPDB_METADATA_MEMORY.id,
    title: SectionTitle::new(catalog_key!("view.tempdb_metadata_memory.title")),
    invalid: catalog_key!("view.tempdb_metadata_memory.invalid"),
    fields: &[
        "source_rows",
        "metadata_enabled",
        "feature_observed_at",
        "tempdb_created_without_offset",
        "native_consumer_id",
        "description",
        "observed_at",
        "allocated_bytes",
        "used_bytes",
    ],
};

fn validate_header(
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

pub(crate) fn explain_saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<GenericSection> {
    lent_pool::<Row>(read)?;
    let samples = read.rows.iter().map(|row| Ok((row.sample.key, counter_set(row)?))).collect::<Result<Vec<_>>>()?;
    explain_samples(&read.context, read.only_source()?, &samples, read.is_complete())
}

fn explain_samples(
    context: &NativeReadContext,
    coverage: &StateSourceCoverage,
    samples: &[(&str, &NativeCounterSet)],
    read_complete: bool,
) -> Result<GenericSection> {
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
        entries.push(entry(&native)?);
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
    let limitations = [
        Some(message!("ui.tempdb_metadata_memory.scope")),
        Some(message!("view.tempdb_metadata_memory.limit.scope")),
        Some(message!("view.tempdb_metadata_memory.limit.point")),
        Some(message!("view.tempdb_metadata_memory.limit.owner")),
        (source_state == SourceState::Partial).then(|| message!("view.tempdb_metadata_memory.limit.partial")),
    ];
    let summary = if metadata_enabled == Some(false) {
        message!("view.tempdb_metadata_memory.summary.disabled")
    } else if entries.is_empty() {
        message!("view.tempdb_metadata_memory.summary.unavailable")
    } else {
        message!("view.tempdb_metadata_memory.summary.recorded")
    };
    let outcome = SourceOutcome {
        source: SECTION.source_id(),
        state: source_state,
        reason: coverage
            .failure_message(|error| match error {
                ErrorCode::PermissionDenied => message!("view.tempdb_metadata_memory.source.denied"),
                ErrorCode::Unsupported => message!("view.tempdb_metadata_memory.source.unsupported"),
                _ => message!("view.tempdb_metadata_memory.source.failed"),
            })
            .map(Into::into),
    };
    let created = profile.as_ref().map(|profile| profile.database_created()).or(database_created);
    let feature_observed_at = profile.as_ref().map(|profile| UtcInstant::parse(profile.observed_at())).transpose()?;
    let body = SectionBody {
        summary: Some(summary.into()),
        values: vec![
            // Source rows include the feature's own point, so they aren't a count of consumers.
            SectionValue::new(
                "source_rows",
                message!("ui.replication.native_rows"),
                Counter::new(coverage.records.into()),
            ),
            SectionValue::new(
                "metadata_enabled",
                message!("view.tempdb_metadata_memory.field.enabled"),
                metadata_enabled.map(|enabled| SectionCell::Code { code: Counter::new(enabled.into()) }),
            ),
            SectionValue::new(
                "feature_observed_at",
                message!("view.tempdb_metadata_memory.field.feature_observed_at"),
                feature_observed_at,
            ),
            SectionValue::new(
                "tempdb_created_without_offset",
                message!("view.tempdb_metadata_memory.field.created"),
                created.map(|at| SectionCell::LocalTime { at: at.to_owned() }),
            ),
        ],
        entries,
        ..Default::default()
    };
    let observed = samples.len().try_into().map_err(|_| locate_error!(invalid()))?;
    let limitations = limitations.into_iter().flatten().map(Into::into).collect();
    let mut section = SECTION.section(context.section_origin()?, &outcome, Some(observed), limitations, body);
    let (from, until) = context.read_times()?;
    read_between(&mut section, from, until);
    Ok(section)
}

fn entry(native: &TempdbMetadataConsumer<'_>) -> Result<SectionEntry> {
    let sample = native.sample();
    let explanation = if !native.usage_is_applicable() {
        message!("view.tempdb_metadata_memory.usage.not_applicable")
    } else {
        match (native.allocated_bytes(), native.used_bytes()) {
            (Some(allocated), Some(used)) if used > allocated => {
                message!("view.tempdb_metadata_memory.usage.inconsistent")
            }
            (Some(0), Some(_)) => message!("view.tempdb_metadata_memory.usage.zero"),
            (Some(allocated), Some(used)) if used < allocated => {
                message!("view.tempdb_metadata_memory.usage.reservation")
            }
            (Some(_), Some(_)) => message!("view.tempdb_metadata_memory.usage.used"),
            _ => message!("view.tempdb_metadata_memory.usage.unknown"),
        }
    };
    Ok(SectionEntry {
        title: message!(
            "view.tempdb_metadata_memory.entry.title",
            native = sample.properties["memory_consumer_type_desc"].as_str()
        )
        .into(),
        explanation: explanation.into(),
        values: vec![
            SectionValue::new(
                "native_consumer_id",
                message!("view.tempdb_metadata_memory.field.consumer"),
                SectionCell::name(&sample.identity.id),
            ),
            SectionValue::new(
                "description",
                message!("ui.tempdb_metadata_memory.consumer_description"),
                sample.properties.get("memory_consumer_desc").map(SectionCell::name),
            ),
            SectionValue::new(
                "observed_at",
                message!("view.storage.field.observed_at"),
                UtcInstant::parse(native.observed_at())?,
            ),
            SectionValue::new(
                "allocated_bytes",
                message!("view.tempdb_metadata_memory.field.reserved"),
                native.allocated_bytes().map(Counter::new),
            ),
            SectionValue::new(
                "used_bytes",
                message!("view.tempdb_metadata_memory.field.used"),
                native.used_bytes().map(Counter::new),
            ),
        ],
        investigation: vec![message!("view.tempdb_metadata_memory.investigate").into()],
        verification: vec![message!("view.tempdb_metadata_memory.verify").into()],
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
        assert_eq!(report.value("metadata_enabled").unwrap().shown(), "1");
        assert_eq!(report.body.summary, Some(message!("view.tempdb_metadata_memory.summary.recorded").into()));
        assert_eq!(
            report.body.entries[0].explanation,
            message!("view.tempdb_metadata_memory.usage.reservation").into()
        );
        assert_eq!(
            report.body.entries[1].explanation,
            message!("view.tempdb_metadata_memory.usage.not_applicable").into()
        );

        let disabled = feature(Some(false), "2020-01-01T06:02:00Z");
        let dk = disabled.key().unwrap();
        let disabled_cov =
            StateSourceCoverage::collected(crate::read_sources::resources::TEMPDB_METADATA_MEMORY.id.into(), 1);
        let disabled_report = explain_samples(&ctx, &disabled_cov, &[(&dk, &disabled)], true).unwrap();
        assert_eq!(disabled_report.value("metadata_enabled").unwrap().shown(), "0");
        assert_eq!(disabled_report.body.summary, Some(message!("view.tempdb_metadata_memory.summary.disabled").into()));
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
        let denied = message!("view.tempdb_metadata_memory.source.denied").into();
        assert_eq!(report.header.unavailable_reasons[0].message, denied);
    }
}
