//! Informational current native pool configuration, independent of demand, historical samples and member SLOs.
use culprit_model::{
    Error, ErrorCode, Result, SharedResourceIdentity, SourceState, StateSourceCoverage, format, i18n::Message,
    locate_error, message, t,
};
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, ObservationReadContext};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{MSSQL_POOL_SETTING_NAMES, MssqlPoolSettingsMembership};

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PoolSettingField {
    pub key: String,
    pub label: String,
    pub native_value: Option<String>,
    pub unit: String,
    pub value: Option<String>,
    pub explanation: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PoolSettingsReport {
    pub target: Option<CollectionTarget>,
    pub elastic_pool: Option<SharedResourceIdentity>,
    pub elastic_pool_error: Option<ErrorCode>,
    pub member_database: Option<String>,
    pub logical_server: Option<String>,
    pub context: Option<ObservationReadContext>,
    pub native_source: Option<StateSourceCoverage>,
    pub source_state: SourceState,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub read_complete: bool,
    pub observed_at: Option<String>,
    pub title: String,
    pub summary: String,
    pub fields: Vec<PoolSettingField>,
    pub limitations: Vec<String>,
    pub investigation: String,
    pub verify: String,
}

pub struct PoolSettingInput<'a> {
    pub name: &'a str,
    pub value: Option<&'a str>,
    pub unit: Option<&'a str>,
}

pub fn explain_read(
    target: CollectionTarget,
    context: NativeReadContext,
    source: StateSourceCoverage,
    membership: &MssqlPoolSettingsMembership,
    observations: &[PoolSettingInput<'_>],
    read_complete: bool,
) -> Result<PoolSettingsReport> {
    let mut report = unavailable(&message!("view.pool_settings.unavailable"));
    report.target = Some(target);
    report.elastic_pool = membership.elastic_pool.clone();
    report.elastic_pool_error = membership.elastic_pool_error;
    report.member_database = Some(membership.database.database.clone());
    report.logical_server = Some(membership.member.id.clone());
    report.context = Some(ObservationReadContext::Native { context: Box::new(context) });
    report.source_state = if !read_complete && source.records > 0 { SourceState::Partial } else { source.state };
    report.native_rows = source.records;
    report.native_source = Some(source);
    report.observed_rows = observations.len() as u32;
    report.read_complete = read_complete;
    report.observed_at = membership.point.as_ref().map(|point| point.observed_at.clone());
    report.limitations = limitations();
    if membership.point.is_none() {
        return Ok(report);
    }
    report.summary = if read_complete {
        if membership.elastic_pool_error.is_some() {
            t!("view.pool_settings.summary.membership_unavailable")
        } else if membership.elastic_pool.is_none() {
            t!("view.pool_settings.summary.unpooled")
        } else {
            t!("view.pool_settings.summary")
        }
    } else {
        t!(
            "view.pool_settings.summary.partial",
            observed = format::digits(report.observed_rows.to_string()),
            native = format::digits(report.native_rows.to_string())
        )
    };
    for name in MSSQL_POOL_SETTING_NAMES {
        if let Some(row) = observations.iter().find(|row| row.name == name) {
            report.fields.push(field(row)?);
        }
    }
    Ok(report)
}

pub fn unavailable(reason: &Message) -> PoolSettingsReport {
    PoolSettingsReport {
        target: None,
        elastic_pool: None,
        elastic_pool_error: None,
        member_database: None,
        logical_server: None,
        context: None,
        native_source: None,
        source_state: SourceState::Unavailable,
        native_rows: 0,
        observed_rows: 0,
        read_complete: false,
        observed_at: None,
        title: t!("view.pool_settings.title"),
        summary: reason.render(),
        fields: vec![],
        limitations: limitations(),
        investigation: t!("view.pool_settings.investigate"),
        verify: t!("view.pool_settings.verify"),
    }
}

fn limitations() -> Vec<String> {
    vec![
        t!("view.pool_settings.limit.scope"),
        t!("view.pool_settings.limit.meaning"),
        t!("view.pool_settings.limit.membership"),
        t!("view.pool_settings.limit.clock"),
    ]
}

fn field(row: &PoolSettingInput<'_>) -> Result<PoolSettingField> {
    let (label, explanation) = match row.name {
        "min_cpu" => (t!("view.pool_settings.field.min_cpu"), t!("view.pool_settings.meaning.min_cpu")),
        "max_cpu" => (t!("view.pool_settings.field.max_cpu"), t!("view.pool_settings.meaning.max_cpu")),
        "cap_cpu" => (t!("view.pool_settings.field.cap_cpu"), t!("view.pool_settings.meaning.cap_cpu")),
        "min_memory" => (t!("view.pool_settings.field.min_memory"), t!("view.pool_settings.meaning.min_memory")),
        "max_memory" => (t!("view.pool_settings.field.max_memory"), t!("view.pool_settings.meaning.max_memory")),
        "pool_max_io" => (t!("view.pool_settings.field.pool_max_io"), t!("view.pool_settings.meaning.pool_max_io")),
        _ => return Err(locate_error!(invalid())),
    };
    let value = row
        .value
        .map(|value| {
            if row.name == "pool_max_io" {
                Ok(t!("view.pool_settings.iops", value = format::digits(value.to_owned())))
            } else {
                value
                    .parse::<u32>()
                    .map(|value| format::percent_value(f64::from(value)))
                    .map_err(|_| locate_error!(invalid()))
            }
        })
        .transpose()?;
    Ok(PoolSettingField {
        key: row.name.to_owned(),
        label,
        native_value: row.value.map(str::to_owned),
        unit: row.unit.ok_or_else(|| locate_error!(invalid()))?.to_owned(),
        value,
        explanation,
    })
}

pub fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::pool::settings::{MSSQL_POOL_SETTINGS_SOURCE, MssqlPoolSettingsPoint};
    use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceKind};
    use culprit_protocol::SourcePartition;

    fn membership(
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
            point,
        }
    }

    #[test]
    fn renders_pooled_unpooled_partial_and_unavailable_summaries() {
        let pool = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Pool,
            namespace: NativeIdentity::new("recorded-server").qualified("kind", "azure-sql-logical-server"),
            native: NativeIdentity::new("recorded-pool"),
        };
        let target = CollectionTarget::Shared(pool.clone());
        let ctx = NativeReadContext {
            target: target.clone(),
            partition: SourcePartition::Target,
            observed_from: "2020-01-01T00:00:01Z".into(),
            observed_until: "2020-01-01T00:00:03Z".into(),
            database_writable: Some(true),
        };
        let point = Some(MssqlPoolSettingsPoint { database_id: 5, observed_at: "2020-01-01T00:00:02Z".into() });
        let inputs = [
            PoolSettingInput { name: "min_cpu", value: Some("10"), unit: Some("percent") },
            PoolSettingInput { name: "pool_max_io", value: Some("500"), unit: Some("io-operations-per-second") },
        ];
        let coverage = StateSourceCoverage::collected(MSSQL_POOL_SETTINGS_SOURCE.into(), 6);
        let partial = explain_read(
            target.clone(),
            ctx.clone(),
            coverage.clone(),
            &membership(Some(pool.clone()), point.clone()),
            &inputs,
            false,
        )
        .unwrap();
        assert_eq!(partial.source_state, SourceState::Partial);
        assert_eq!(partial.fields.len(), 2);
        assert_eq!(partial.fields[0].value, Some(format::percent_value(10.0)));
        assert_eq!(partial.fields[1].value, Some(t!("view.pool_settings.iops", value = format::digits("500".into()))));

        let unpooled =
            explain_read(target.clone(), ctx.clone(), coverage, &membership(None, point), &inputs, true).unwrap();
        assert_eq!(unpooled.summary, t!("view.pool_settings.summary.unpooled"));

        let missing_cov =
            StateSourceCoverage::unavailable(MSSQL_POOL_SETTINGS_SOURCE.into(), ErrorCode::Unsupported, None);
        let no_point = explain_read(target, ctx, missing_cov, &membership(Some(pool), None), &[], true).unwrap();
        assert_eq!(no_point.summary, t!("view.pool_settings.unavailable"));
        assert!(no_point.fields.is_empty());
    }
}
