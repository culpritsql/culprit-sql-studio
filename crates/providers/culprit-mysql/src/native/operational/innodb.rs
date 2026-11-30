//! Metric windows come from the same InnoDB row as the value. The session uses UTC.
use super::*;
use crate::native::instance;

pub(super) fn query(flavor: Flavor, version: &str, limit: usize) -> String {
    let enabled = match flavor {
        Flavor::Mysql => "STATUS='enabled'",
        Flavor::Mariadb => "ENABLED=1",
    };
    let member = instance::member_expression(flavor, version);
    format!(
        "SELECT NAME AS name, COUNT AS value, TYPE AS native_type, CAST({enabled} AS CHAR) AS enabled,
            COUNT_RESET AS count_reset, DATE_FORMAT(TIME_ENABLED,'%Y-%m-%dT%H:%i:%sZ') AS enabled_at,
            DATE_FORMAT(TIME_RESET,'%Y-%m-%dT%H:%i:%sZ') AS reset_at,
            DATE_FORMAT(UTC_TIMESTAMP(6),'%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at, {member} AS member,
            CASE WHEN NAME='{INNODB_HISTORY_LENGTH}' THEN @@GLOBAL.innodb_max_purge_lag END AS purge_limit
         FROM information_schema.INNODB_METRICS WHERE NAME IN
            ('lock_deadlocks','lock_timeouts','trx_rseg_history_len','log_waits','buffer_pool_wait_free') LIMIT {limit}"
    )
}

pub(super) fn observation(row: &Rec, flavor: Flavor) -> Result<culprit_core::Observation> {
    let name = text(row, "name")?;
    let enabled = text(row, "enabled")?;
    let mut properties =
        BTreeMap::from([("enabled".into(), enabled.clone()), ("native_type".into(), text(row, "native_type")?)]);
    let counters = match enabled.as_str() {
        "0" => Vec::new(),
        "1" => {
            let kind = if name == INNODB_HISTORY_LENGTH { CounterNature::Gauge } else { CounterNature::Cumulative };
            let mut counters = vec![metric(&name, integer(row, "value")?, kind)];
            if name == INNODB_HISTORY_LENGTH {
                retain_metric_window(row, flavor, &mut properties)?;
                if let Some(limit) = row.unsigned("purge_limit")? {
                    counters.push(NativeCounterSample::gauge(
                        INNODB_PURGE_LIMIT,
                        limit,
                        CounterUnit::Count,
                        MeasurementScope::Server,
                        "global_variables",
                        INNODB_PURGE_LIMIT,
                    ));
                }
            } else if InnodbWait::from_metric(&name).is_some() {
                properties.insert("product".into(), flavor.name().into());
                retain_wait_window(row, flavor, &mut counters, &mut properties)?;
            }
            counters
        }
        _ => return Err(invalid()),
    };
    super::observation(Kind::InnoDb, NativeIdentity::new(name), MeasurementScope::Server, counters, properties)
}

fn metric(name: &str, value: u64, nature: CounterNature) -> NativeCounterSample {
    counter(name, value, CounterUnit::Count, nature, Kind::InnoDb.source(), MeasurementScope::Server)
}

fn retain_metric_window(
    row: &Rec,
    flavor: Flavor,
    properties: &mut BTreeMap<String, String>,
) -> Result<Option<String>> {
    let at = canonical_time(&text(row, "observed_at")?)?;
    properties.insert("counter_observed_at".into(), at.clone());
    if let Some(member) = row.native_text("member")? {
        properties.insert("counter_member".into(), instance::resource(flavor, &member)?.telemetry_id()?);
    }
    let enabled = row.native_text("enabled_at")?.map(|v| canonical_time(&v)).transpose()?;
    let reset = row.native_text("reset_at")?.map(|v| canonical_time(&v)).transpose()?;
    if let Some(start) = &enabled {
        properties.insert("time_enabled".into(), start.clone());
    }
    if let Some(start) = &reset {
        properties.insert("time_reset".into(), start.clone());
    }
    Ok(reset.or(enabled).filter(|start| ObservationBounds::new(start, &at).is_some()))
}

fn retain_wait_window(
    row: &Rec,
    flavor: Flavor,
    counters: &mut Vec<NativeCounterSample>,
    properties: &mut BTreeMap<String, String>,
) -> Result<()> {
    let start = retain_metric_window(row, flavor, properties)?;
    if let Some(count) = row.unsigned("count_reset")? {
        let mut sample = metric("count_reset", count, CounterNature::Cumulative);
        if let Some(start) = start {
            sample.reset = ResetMarker::At(start);
        }
        counters.push(sample);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mysql_async::Value;

    fn row() -> Rec {
        Rec::from_values(vec![
            ("name", Value::from("log_waits")),
            ("enabled", Value::from("1")),
            ("native_type", Value::from("status_counter")),
            ("value", Value::UInt(91)),
            ("count_reset", Value::UInt(3)),
            ("purge_limit", Value::NULL),
            ("enabled_at", Value::from("2026-01-01T00:00:00Z")),
            ("reset_at", Value::from("2026-01-02T00:00:00Z")),
            ("observed_at", Value::from("2026-01-03T00:00:00Z")),
            ("member", Value::from("01234567-89ab-cdef-0123-456789abcdef")),
        ])
    }

    fn read(row: &Rec, flavor: Flavor) -> NativeCounterSet {
        let observation = observation(row, flavor).unwrap();
        let culprit_core::ObservationBody::CounterSet(set) = observation.body else { panic!("counter row") };
        *set
    }

    #[test]
    fn preserves_the_lifetime_and_resettable_values_as_separate_native_quantities() {
        let set = read(&row(), Flavor::Mysql);
        assert_eq!(set.scope, MeasurementScope::Server);
        assert_eq!(set.counters[0].value.integer(), Some(91));
        assert_eq!(set.counters[0].reset, ResetMarker::Unknown);
        assert_eq!(set.counters[1].value.integer(), Some(3));
        assert_eq!(set.counters[1].reset, ResetMarker::At(set.properties["time_reset"].clone()));
        assert_ne!(set.properties["time_enabled"], set.properties["time_reset"]);
        assert_eq!(set.properties["counter_member"].len(), 64);
    }

    #[test]
    fn missing_clocks_members_or_disabled_instruments_do_not_gain_measurement_authority() {
        let unqualified = row().with_fields(&[
            ("reset_at", Value::NULL),
            ("enabled_at", Value::NULL),
            ("member", Value::NULL),
            ("count_reset", Value::UInt(0)),
        ]);
        let set = read(&unqualified, Flavor::Mariadb);
        assert!(!set.properties.contains_key("counter_member"));
        assert_eq!(set.counters[1].reset, ResetMarker::Unknown);
        assert_eq!(set.counters[1].value.integer(), Some(0));
        let absent = read(&unqualified.with_fields(&[("count_reset", Value::NULL)]), Flavor::Mariadb);
        assert_eq!(absent.counters.len(), 1);
        let disabled = read(&row().with_fields(&[("enabled", Value::from("0"))]), Flavor::Mysql);
        assert!(disabled.counters.is_empty());
        let gauge = read(&row().with_fields(&[("name", Value::from("trx_rseg_history_len"))]), Flavor::Mysql);
        assert_eq!(gauge.counters.len(), 1);
        assert_eq!(gauge.counters[0].nature, CounterNature::Gauge);
        assert!(gauge.properties.contains_key("counter_member"));
        for limit in [0, 1, u64::MAX] {
            let point = read(
                &row()
                    .with_fields(&[("name", Value::from(INNODB_HISTORY_LENGTH)), ("purge_limit", Value::UInt(limit))]),
                Flavor::Mysql,
            );
            assert_eq!(point.counters[1].native_name, INNODB_PURGE_LIMIT);
            assert_eq!(point.counters[1].value.integer(), Some(limit));
        }
    }
}
