//! Informational current native pool configuration, independent of demand, historical samples and member SLOs.
use culprit_check_kit::sections::{GenericDecl, SectionTitle, read_between};
use culprit_model::{
    Counter, Error, GenericSection, Result, SectionBody, SectionCell, SectionValue, SourceOutcome, SourceState,
    StateSourceCoverage, Unit, UtcInstant, catalog_key,
    i18n::{Message, MessageValue},
    locate_error, message,
};
use culprit_protocol::{
    CollectionStop, NativeReadContext,
    captured_snapshot::{CapturedPopulation, CapturedSnapshotRead},
    own_rows::{HostRow, SharedBody},
    saved_report::{OwnRead, ReadBody},
    settings::SettingObservation,
};

use super::{PoolSettingsRows, lent_membership, recorded_rows};
use crate::facts::snapshot::{FactIn, OwnSource};

pub const SECTION: GenericDecl = GenericDecl {
    id: "pool_settings",
    source: super::MSSQL_POOL_SETTINGS_SOURCE,
    title: SectionTitle::new(catalog_key!("view.pool_settings.title")),
    invalid: catalog_key!("view.pool_settings.invalid"),
    fields: &[
        "source_rows",
        "member_database",
        "elastic_pool",
        "logical_server",
        "observed_at",
        "min_cpu",
        "max_cpu",
        "cap_cpu",
        "min_memory",
        "max_memory",
        "pool_max_io",
    ],
};

pub(crate) fn explain_saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<GenericSection> {
    let settings = read.rows.iter().map(|row| match row.body {
        ReadBody::Shared(SharedBody::Setting(setting)) => Ok(setting),
        _ => Err(locate_error!(invalid())),
    });
    let rows = lent_membership::<Row>(read)?
        .checked_rows(settings.collect::<Result<Vec<_>>>()?, read.is_complete())
        .ok_or_else(|| locate_error!(invalid()))?;
    explain_read(&read.context, read.only_source()?, rows)
}

/// The settings of a whole capture, as a scan keeps it and as the machine that took it does.
pub fn explain_capture<Source>(read: &CapturedSnapshotRead<Source, SettingObservation>) -> Result<GenericSection>
where
    Source: OwnSource + CapturedPopulation<SettingObservation, Record: From<SettingObservation>>,
{
    read.verified_rows()?;
    let source = &read.description;
    let rows = recorded_rows(source, &read.observations, read.read_complete)?;
    let header = source.operational_header().ok_or_else(|| locate_error!(invalid()))?;
    let [coverage] = header.sources.as_slice() else { return Err(locate_error!(invalid())) };
    explain_read(&source.operational_context()?, coverage, rows)
}

fn explain_read(
    context: &NativeReadContext,
    source: &StateSourceCoverage,
    observations: PoolSettingsRows<'_>,
) -> Result<GenericSection> {
    let PoolSettingsRows { membership, rows, read_complete } = observations;
    let observed_rows = rows.iter().flatten().count() as u32;
    let summary = if membership.point.is_none() {
        message!("view.pool_settings.unavailable")
    } else if !read_complete {
        message!(
            "view.pool_settings.summary.partial",
            observed = MessageValue::Digits(observed_rows.to_string()),
            native = MessageValue::Digits(source.records.to_string())
        )
    } else if membership.elastic_pool_error.is_some() {
        message!("view.pool_settings.summary.membership_unavailable")
    } else if membership.elastic_pool.is_none() {
        message!("view.pool_settings.summary.unpooled")
    } else {
        message!("view.pool_settings.summary")
    };
    let observed_at = membership.point.as_ref().map(|point| UtcInstant::parse(&point.observed_at)).transpose()?;
    let mut values = vec![
        SectionValue::new("source_rows", message!("ui.replication.native_rows"), Counter::new(source.records.into())),
        SectionValue::new(
            "member_database",
            message!("view.pool_settings.database"),
            SectionCell::name(&membership.database.database),
        ),
        SectionValue::new(
            "logical_server",
            message!("view.pool_settings.logical_server"),
            SectionCell::name(&membership.member.id),
        ),
        SectionValue::new("observed_at", message!("view.pool_settings.native_clock"), observed_at),
    ];
    if let Some(pool) = &membership.elastic_pool {
        values.push(SectionValue::new(
            "elastic_pool",
            message!("view.pool_settings.pool"),
            SectionCell::name(&pool.native.id),
        ));
    }
    let mut prose = Vec::new();
    for row in rows.into_iter().flatten() {
        let (label, meaning) = wording(&row.name)?;
        values.push(SectionValue::new(row.name.clone(), label, cell(row)?));
        prose.push(meaning.into());
    }
    prose.extend([message!("view.pool_settings.investigate").into(), message!("view.pool_settings.verify").into()]);
    let outcome = SourceOutcome {
        source: SECTION.source_id(),
        state: if !read_complete && source.records > 0 { SourceState::Partial } else { source.state },
        reason: None,
    };
    let limitations = [
        message!("view.pool_settings.limit.scope"),
        message!("view.pool_settings.limit.meaning"),
        message!("view.pool_settings.limit.membership"),
        message!("view.pool_settings.limit.clock"),
    ];
    let mut section = SECTION.section(
        context.section_origin()?,
        &outcome,
        Some(observed_rows),
        limitations.into_iter().map(Into::into).collect(),
        SectionBody { summary: Some(summary.into()), values, prose, ..Default::default() },
    );
    let (from, until) = context.read_times()?;
    read_between(&mut section, from, until);
    Ok(section)
}

fn wording(name: &str) -> Result<(Message, Message)> {
    Ok(match name {
        "min_cpu" => (message!("view.pool_settings.field.min_cpu"), message!("view.pool_settings.meaning.min_cpu")),
        "max_cpu" => (message!("view.pool_settings.field.max_cpu"), message!("view.pool_settings.meaning.max_cpu")),
        "cap_cpu" => (message!("view.pool_settings.field.cap_cpu"), message!("view.pool_settings.meaning.cap_cpu")),
        "min_memory" => {
            (message!("view.pool_settings.field.min_memory"), message!("view.pool_settings.meaning.min_memory"))
        }
        "max_memory" => {
            (message!("view.pool_settings.field.max_memory"), message!("view.pool_settings.meaning.max_memory"))
        }
        "pool_max_io" => {
            (message!("view.pool_settings.field.pool_max_io"), message!("view.pool_settings.meaning.pool_max_io"))
        }
        _ => return Err(locate_error!(invalid())),
    })
}

/// The I/O limit is a number of operations. The other five are percentages from 0 to 100.
fn cell(row: &SettingObservation) -> Result<SectionCell> {
    let Some(value) = row.value.as_deref() else { return Ok(SectionCell::Missing) };
    let number = value.parse::<u32>().map_err(|_| locate_error!(invalid()))?;
    Ok(if row.name == "pool_max_io" {
        Counter::new(number.into()).into()
    } else {
        SectionCell::Number { value: f64::from(number) / 100.0, unit: Unit::Ratio }
    })
}

pub fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::resources::pool::settings::{
        MSSQL_POOL_SETTING_NAMES, MSSQL_POOL_SETTINGS_SOURCE, MssqlPoolSettingsMembership, MssqlPoolSettingsPoint,
    };
    use crate::{
        catalog::settings::{SettingRow, SettingsCatalog},
        query_store::options::OptionNature,
    };
    use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceKind};
    use culprit_model::{ErrorCode, SectionStatus, SharedResourceIdentity, t};
    use culprit_protocol::{CollectionTarget, SourcePartition};

    pub(crate) fn membership(
        elastic_pool: Option<SharedResourceIdentity>,
        point: Option<MssqlPoolSettingsPoint>,
    ) -> MssqlPoolSettingsMembership {
        let mut db = DatabaseIdentity::server(crate::ID, "shop", "recorded-server", 1433, None);
        db.incarnation = Some("11111111-1111-1111-1111-111111111111".into());
        MssqlPoolSettingsMembership {
            database: db,
            elastic_pool,
            elastic_pool_error: None,
            member: NativeIdentity::new("recorded-server")
                .qualified("logical_database_guid", "11111111-1111-1111-1111-111111111111")
                .qualified("physical_database_guid", "22222222-2222-2222-2222-222222222222"),
            member_observed_at: "2020-01-01T00:00:00Z".into(),
            database_writable: true,
            partition: SourcePartition::Target,
            point,
        }
    }

    #[test]
    fn pool_settings_are_taken_only_from_the_view_of_the_pool() {
        use crate::resources::pool::settings::setting_fits_membership;
        let at = "2020-01-01T00:00:02Z";
        let inside = membership(None, Some(MssqlPoolSettingsPoint { database_id: 5, observed_at: at.into() }));
        let records = MSSQL_POOL_SETTING_NAMES.len() as u32;
        let taken = |source: &str| {
            let coverage = StateSourceCoverage::collected(source.into(), records);
            inside.matches_read(&coverage, records, "2020-01-01T00:00:01Z", "2020-01-01T00:00:03Z")
        };
        assert!(taken(MSSQL_POOL_SETTINGS_SOURCE) && !taken("another read"));

        let setting = |catalog, name: &str, value: &str| {
            let row = SettingRow::new(catalog, name.into(), OptionNature::Configuration, Some(value.into()));
            SettingObservation::from(row)
        };
        let of_the_pool = setting(SettingsCatalog::Pool, "max_cpu", "50");
        let of_the_database = setting(SettingsCatalog::Scoped, "MAXDOP", "8");
        assert!(setting_fits_membership(&of_the_pool, Some(&inside)));
        assert!(!setting_fits_membership(&of_the_pool, None), "nobody said which pool it belongs to");
        assert!(setting_fits_membership(&of_the_database, None));
        assert!(!setting_fits_membership(&of_the_database, Some(&inside)));
    }

    #[test]
    fn renders_pooled_unpooled_partial_and_unavailable_summaries() {
        let pool = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Pool,
            namespace: NativeIdentity::new("recorded-server").qualified("kind", "azure-sql-logical-server"),
            native: NativeIdentity::new("recorded-pool"),
        };
        let ctx = NativeReadContext {
            target: CollectionTarget::Shared(pool.clone()),
            partition: SourcePartition::Target,
            observed_from: "2020-01-01T00:00:01Z".into(),
            observed_until: "2020-01-01T00:00:03Z".into(),
            database_writable: Some(true),
        };
        let point = Some(MssqlPoolSettingsPoint { database_id: 5, observed_at: "2020-01-01T00:00:02Z".into() });
        let inputs = MSSQL_POOL_SETTING_NAMES.map(|name| {
            SettingObservation::from(SettingRow {
                catalog: SettingsCatalog::Pool,
                name: name.into(),
                nature: OptionNature::Configuration,
                value: match name {
                    "min_cpu" => Some("10".into()),
                    "pool_max_io" => Some("500".into()),
                    _ => None,
                },
                value_in_use: None,
                value_for_secondary: None,
                native_is_default: None,
                engine_default: None,
            })
        });
        let original = membership(Some(pool.clone()), point.clone());
        let [minimum, .., maximum_io] = &inputs;
        let subset = [maximum_io, minimum];
        assert!(original.checked_rows(subset, true).is_none());
        assert!(original.checked_rows([minimum, minimum], false).is_none());
        let mut changed = minimum.clone();
        changed.unit = Some("ms".into());
        assert!(original.checked_rows([&changed], false).is_none());
        let coverage = StateSourceCoverage::collected(MSSQL_POOL_SETTINGS_SOURCE.into(), inputs.len() as u32);
        let summary = |section: &GenericSection| section.body.summary.as_ref().map(|text| text.text().to_owned());
        let partial = explain_read(&ctx, &coverage, original.checked_rows(subset, false).unwrap()).unwrap();
        assert_eq!(partial.header.status, SectionStatus::Partial);
        assert_eq!(partial.value("min_cpu").unwrap().shown(), culprit_model::format::percent(0.1));
        assert_eq!(partial.value("pool_max_io"), Some(&Counter::new(500).into()));
        assert_eq!(partial.value("max_cpu"), None);

        let unpooled =
            explain_read(&ctx, &coverage, membership(None, point).checked_rows(&inputs, true).unwrap()).unwrap();
        assert_eq!(summary(&unpooled), Some(t!("view.pool_settings.summary.unpooled").to_string()));

        let missing_cov =
            StateSourceCoverage::unavailable(MSSQL_POOL_SETTINGS_SOURCE.into(), ErrorCode::Unsupported, None);
        let no_point =
            explain_read(&ctx, &missing_cov, membership(Some(pool), None).checked_rows([], true).unwrap()).unwrap();
        assert_eq!(no_point.header.status, SectionStatus::Unavailable);
        assert_eq!(summary(&no_point), Some(t!("view.pool_settings.unavailable").to_string()));
        let kept = no_point.body.values.iter().map(|value| value.key.as_str()).collect::<Vec<_>>();
        assert_eq!(kept, ["observed_from", "observed_until"]);
    }
}
