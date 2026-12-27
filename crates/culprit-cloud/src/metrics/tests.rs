use super::aws::{published, rds_judge, rds_signals};
use super::azure::{Refusal, azure_judge, azure_signals};
use super::*;
use crate::test_support::NoIo;
use culprit_model::EngineId;
use culprit_model::cloud::ThrottleKind;
use culprit_portable_roster::engine_ids;
use serde_json::json;
use std::sync::{Arc, Mutex};

fn info(engine: EngineId, host: &str, database: Option<&str>) -> CloudConnection {
    crate::test_support::connection("x", engine, host, database)
}

fn fixed(start: f64, end: f64) -> MetricsRequest {
    MetricsRequest { start, end, refresh: false, rolling: false }
}

#[test]
fn a_cached_day_cannot_supply_an_hours_assessment() {
    let start = 1_791_720_000.0;
    let end = start + 86400.0;
    let signals = rds_judge(&Resource::default(), Default::default(), start, end, 300);
    let fetch = Fetch::new(signals, end, "en");
    assert!(fixed(start, end).accepts(&fetch, end));
    assert!(!fixed(end - 3600.0, end).accepts(&fetch, end));
    assert!(!fixed(end - 6.0 * 3600.0, end).accepts(&fetch, end));
    assert!(!fixed(start, end + 86400.0).accepts(&fetch, end + 86400.0));
}

#[test]
fn fresh_fixed_periods_cannot_slide_and_relative_periods_move_less_than_one_sample() {
    let start = 1_791_720_000.0;
    let end = start + 3600.0;
    let signals = rds_judge(&Resource::default(), Default::default(), start, end, 60);
    let fetch = Fetch::new(signals, end, "en");
    for shift in [-7200.0, -30.0, 30.0, 1800.0, 7200.0] {
        assert!(!fixed(start + shift, end + shift).accepts(&fetch, end + 1.0));
    }
    let rolling = |shift| MetricsRequest { rolling: true, ..fixed(start + shift, end + shift) };
    assert!(rolling(59.0).accepts(&fetch, end + 59.0));
    assert!(!rolling(-1.0).accepts(&fetch, end));
    assert!(!rolling(60.0).accepts(&fetch, end + 60.0));
    assert!(!fixed(start, end).accepts(&fetch, end + FRESH_SECONDS));
    assert!(!MetricsRequest { refresh: true, ..fixed(start, end) }.accepts(&fetch, end));
}

// A fetch's words are in the language it was said in: after the person picks another, it is fetched again.
#[test]
fn a_fetch_said_in_another_language_is_not_reused() {
    let start = 1_791_720_000.0;
    let end = start + 86400.0;
    let signals = rds_judge(&Resource::default(), Default::default(), start, end, 300);
    let fetch = Fetch::new(signals, end, "fr");
    assert!(!fixed(start, end).accepts(&fetch, end));
}

#[test]
fn the_azure_adapter_knows_the_service_of_every_engine() {
    let mut services = Vec::new();
    for engine in culprit_portable_roster::builtin_roster().engines() {
        let Some(azure) = engine.spec().azure_discovery() else { continue };
        services.push(match target(&info(engine.id(), &format!("shop.{}", azure.host_suffix), Some("orders"))) {
            Some(Target::AzureSql { .. }) => "sql".to_owned(),
            Some(Target::AzureFlexible { service, .. }) => {
                format!("{} {} {:?}", service.resource_type, service.label, service.io)
            }
            other => panic!("{} has no readable service: {other:?}", engine.id()),
        });
    }
    services.sort();
    assert_eq!(
        services,
        [
            "microsoft.dbformysql/flexibleservers Azure Database for MySQL ConsumptionUsed",
            "microsoft.dbforpostgresql/flexibleservers Azure Database for PostgreSQL OperationsUsed",
            "sql"
        ]
    );
}

fn flexible_target(engine: EngineId) -> Target {
    let roster = culprit_portable_roster::builtin_roster();
    let suffix = roster.resolve(&engine).unwrap().spec().azure_discovery().unwrap().host_suffix;
    target(&info(engine, &format!("shop.{suffix}"), None)).unwrap()
}

#[test]
fn hosts_map_to_cloud_resources() {
    assert_eq!(
        target(&info(engine_ids::POSTGRES, "shop-db.abc123.us-east-1.rds.amazonaws.com", None)),
        Some(Target::Rds { region: "us-east-1".into(), id: "shop-db".into(), cluster: false, reader: false })
    );
    assert_eq!(
        target(&info(engine_ids::MYSQL, "shop.cluster-ro-abc.eu-central-1.rds.amazonaws.com", None)),
        Some(Target::Rds { region: "eu-central-1".into(), id: "shop".into(), cluster: true, reader: true })
    );
    assert_eq!(target(&info(engine_ids::POSTGRES, "p.proxy-abc.us-east-1.rds.amazonaws.com", None)), None);
    assert_eq!(
        target(&info(engine_ids::MSSQL, "contoso.database.windows.net", Some("orders"))),
        Some(Target::AzureSql { server: "contoso".into(), database: "orders".into() })
    );
    assert_eq!(target(&info(engine_ids::MSSQL, "contoso.database.windows.net", Some("o'rders"))), None);
    let service = FlexibleService {
        resource_type: "microsoft.dbforpostgresql/flexibleservers".into(),
        label: "Azure Database for PostgreSQL".into(),
        io: FlexibleIoMetric::OperationsUsed,
    };
    assert_eq!(
        target(&info(engine_ids::POSTGRES, "pg1.postgres.database.azure.com", Some("app"))),
        Some(Target::AzureFlexible { service, server: "pg1".into() })
    );
    assert_eq!(target(&info(engine_ids::POSTGRES, "localhost", None)), None);
    assert_eq!(target(&info(engine_ids::POSTGRES, "db.example.com", None)), None);
}

fn points(values: &[f64]) -> Vec<CloudPoint> {
    values
        .iter()
        .enumerate()
        .map(|(i, v)| CloudPoint { at: iso(1_791_720_000.0 + i as f64 * 300.0), value: *v })
        .collect()
}

#[test]
fn only_a_final_bad_bucket_covering_the_requested_end_is_ongoing() {
    let start = 1_791_720_000.0;
    let cpu = |seconds, samples: &[f64]| {
        rds_judge(&Resource::default(), series_of(&[("cpu", samples)]), start, start + seconds, 300)
    };
    let hot = [99.0, 99.0, 99.0];
    assert!(cpu(900.0, &hot).episodes[0].ongoing);
    assert!(cpu(780.0, &hot).episodes[0].ongoing);
    assert!(!cpu(1200.0, &[99.0, 99.0, 99.0, 25.0]).episodes[0].ongoing);
    let mut stale = cpu(14_400.0, &hot);
    assert_eq!(stale.episodes[0].end, iso(start + 900.0));
    assert!(!stale.episodes[0].ongoing);
    assert!(!stale.summary.contains("still going"));
    // A previous cache version could have recorded just such an episode as ongoing.
    stale.episodes[0].ongoing = true;
    let fetch = Fetch::new(stale, start, "en");
    assert!(!fixed(start, start + 14_400.0).accepts(&fetch, start));
}

#[test]
fn a_final_hot_sample_covers_the_measured_end_of_a_fractional_request() {
    let end = 1_791_720_900.0;
    let start = end - 4.0 * 3600.0;
    let request = fixed(start + 0.1, end + 0.9).bounded(end + 1.0);
    let signals = rds_judge(
        &Resource::default(),
        series_of(&[("cpu", &[99.0, 99.0, 99.0])]),
        request.start,
        request.end,
        period_for(request.end - request.start),
    );
    assert_eq!(signals.episodes[0].end, signals.end);
    assert!(signals.episodes[0].ongoing);
    let fetch = Fetch::new(signals, end, "en");
    assert!(fixed(start, end).accepts(&fetch, end));
}

#[test]
fn rds_uses_observed_capacity_and_keeps_unbounded_measurements() {
    let resource = Resource { class: Some("db.custom".into()), iops: Some(100.0), ..Default::default() };
    let raw = series_of(&[
        ("credits", &[0.0, 0.0]),
        ("riops", &[100.0; 3]),
        ("wiops", &[50.0; 3]),
        ("storage", &[0.0, 0.0]),
        ("load", &[100.0; 3]),
    ]);
    let start = 1_791_720_000.0;
    let signals = rds_judge(&resource, raw, start, start + 900.0, 300);
    assert!(signals.episodes.is_empty());
    assert!(signals.series("CPUCreditBalance").is_none());
    assert!(signals.series("FreeStorageSpace").is_none());
    assert_eq!(signals.series("IOPS").unwrap().limit, None);
    assert_eq!(signals.series("DBLoad").unwrap().limit, None);
}

#[test]
fn rds_floors_need_two_bad_samples_and_highs_need_three_in_display_order() {
    let resource = Resource {
        storage_type: Some("gp3".into()),
        allocated_gb: Some(20.0),
        iops: Some(100.0),
        ..Default::default()
    };
    let raw = series_of(&[
        ("cpu", &[90.0; 2]),
        ("riops", &[90.0; 3]),
        ("wiops", &[5.0; 3]),
        ("ebsio", &[0.0]),
        ("ebsbytes", &[0.0; 2]),
        ("rlat", &[0.020, 0.010, 0.020]),
        ("wlat", &[0.010, 0.020, 0.010]),
        ("storage", &[1e9; 2]),
    ]);
    let start = 1_791_720_000.0;
    let signals = rds_judge(&resource, raw, start, start + 900.0, 300);
    let episodes: Vec<_> = signals.episodes.iter().map(|e| (e.metric.as_str(), e.worst)).collect();
    assert_eq!(episodes, [("IOPS", 95.0), ("EBSByteBalance%", 0.0), ("DiskLatency", 20.0), ("FreeStorageSpace", 1e9)]);
}

#[test]
fn zero_credit_balance_warns_without_asserting_query_throttling() {
    let resource = Resource {
        service: "Amazon RDS for PostgreSQL".into(),
        name: "shop".into(),
        class: Some("db.t3.small".into()),
        storage_type: Some("gp2".into()),
        allocated_gb: Some(20.0),
        ..Default::default()
    };
    let raw = series_of(&[
        ("cpu", &[30.0, 25.0, 20.0, 20.0, 20.0, 20.0]),
        ("credits", &[12.0, 3.0, 0.0, 0.0, 0.0, 0.2]),
        ("riops", &[50.0, 60.0, 70.0, 80.0, 90.0, 100.0]),
        ("wiops", &[5.0, 5.0, 5.0, 5.0, 5.0, 5.0]),
    ]);
    let s = rds_judge(&resource, raw, 1_791_720_000.0, 1_791_721_800.0, 300);
    assert_eq!(s.episodes.len(), 1, "{:?}", s.episodes);
    let e = &s.episodes[0];
    assert_eq!(e.kind, ThrottleKind::CpuCredits);
    assert!(!e.ongoing, "a positive credit balance has recovered");
    assert!(e.detail.contains("20% CPU baseline") && e.detail.contains("alone does not establish"), "{}", e.detail);
    assert_eq!(s.tier.as_deref(), Some("db.t3.small (burstable, 2 vCPUs) · gp2, 20 GB"));
    let iops = s.series("IOPS").unwrap();
    assert_eq!(iops.limit, Some(100.0));
    assert_eq!(iops.points[5].value, 105.0);
    assert!(s.summary.contains("CPU credits ran out once"), "{}", s.summary);
    assert!(s.notes.iter().any(|n| n.contains("Performance Insights is off")));
}

#[test]
fn azure_sql_at_its_log_rate_limit() {
    let resource = Resource {
        service: "Azure SQL Database".into(),
        name: "contoso/orders".into(),
        sku: Some("GP_Gen5_2".into()),
        sku_tier: Some("GeneralPurpose".into()),
        ..Default::default()
    };
    let raw = series_of(&[("cpu_percent", &[40.0, 45.0, 50.0]), ("log_write_percent", &[60.0, 99.0, 100.0])]);
    let target = Target::AzureSql { server: "contoso".into(), database: "orders".into() };
    let s = azure_judge(&target, &resource, raw, None, 1_791_720_000.0, 1_791_720_900.0, 300);
    assert_eq!(s.episodes.len(), 1);
    assert_eq!(s.episodes[0].kind, ThrottleKind::LogRate);
    assert_eq!(s.episodes[0].status, culprit_model::resources::SignalStatus::Watch);
    assert!(s.episodes[0].detail.contains("not measured by this percentage"), "{}", s.episodes[0].detail);
    assert_eq!(s.series("cpu_percent").unwrap().limit, Some(100.0));
}

#[test]
fn azure_allocated_memory_is_visible_without_asserting_a_shortage() {
    let target = flexible_target(engine_ids::POSTGRES);
    let raw = series_of(&[("memory_percent", &[100.0, 100.0, 100.0])]);
    let s = azure_judge(&target, &Resource::default(), raw, None, 1_791_720_000.0, 1_791_720_900.0, 300);
    assert!(s.series("memory_percent").is_some());
    assert!(s.episodes.is_empty(), "a full cache does not establish memory pressure");
}

/// Every word a person reads in cloud signals, in order: series and limit labels, episode titles and sentences, notes,
/// the tier and the summary.
fn words(s: &CloudSignals) -> Vec<String> {
    let mut out = Vec::new();
    for series in &s.series {
        out.push(format!("series {}: {}", series.metric, series.label));
        if let Some(limit) = &series.limit_label {
            out.push(format!("limit {}: {limit}", series.metric));
        }
    }
    let grammar = culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap().grammar();
    let kept = serde_json::to_vec(&Fetch::new(s.clone(), 0.0, "en")).unwrap();
    let again = serde_json::from_slice::<Fetch>(&kept).unwrap().signals();
    for (e, again) in s.episodes.iter().zip(&again.episodes) {
        // Every word is ours, so a shared copy says the same, also when the signals come from the cache.
        for (text, again) in [(&e.title, &again.title), (&e.detail, &again.detail)] {
            assert_eq!(again.message().shared(grammar).unwrap().render(), text.as_str());
        }
        out.push(format!("episode {}: {}", e.metric, e.title));
        out.push(format!("detail {}: {}", e.metric, e.detail));
    }
    out.extend(s.notes.iter().map(|n| format!("note: {n}")));
    out.push(format!("tier: {}", s.tier.clone().unwrap_or_default()));
    out.push(format!("summary: {}", s.summary));
    out
}

fn series_of(values: &[(&str, &[f64])]) -> Answers {
    values.iter().map(|(id, v)| (id.to_string(), Answer { points: points(v), status: None })).collect()
}

/// A provisioned, burstable RDS instance at every limit CloudWatch shows, and two others that hold the remaining words.
fn rds_cases() -> Vec<CloudSignals> {
    let start = 1_791_720_000.0;
    let end = start + 1800.0;
    let busy = Resource {
        service: "Amazon RDS for PostgreSQL".into(),
        name: "shop".into(),
        class: Some("db.t3.small".into()),
        storage_type: Some("gp3".into()),
        allocated_gb: Some(100.0),
        iops: Some(3000.0),
        ..Default::default()
    };
    let busy_raw = series_of(&[
        ("cpu", &[95.0, 96.0, 97.0, 98.0, 40.0, 40.0]),
        ("credits", &[5.0, 0.0, 0.0, 0.0, 1.0, 2.0]),
        ("surplus", &[0.0, 1.0, 1.0, 0.0, 0.0, 0.0]),
        ("riops", &[2900.0, 2900.0, 2900.0, 100.0, 100.0, 100.0]),
        ("wiops", &[100.0, 100.0, 100.0, 0.0, 0.0, 0.0]),
        ("burst", &[0.0, 0.0, 0.0, 50.0, 50.0, 50.0]),
        ("ebsio", &[0.0, 0.0, 10.0, 10.0, 10.0, 10.0]),
        ("ebsbytes", &[50.0, 50.0, 50.0, 50.0, 50.0, 50.0]),
        ("rlat", &[0.03, 0.03, 0.03, 0.001, 0.001, 0.001]),
        ("wlat", &[0.001, 0.001, 0.001, 0.001, 0.001, 0.001]),
        ("load", &[4.0, 4.0, 4.0, 1.0, 1.0, 1.0]),
        ("storage", &[1e9, 1e9, 1e9, 9e9, 9e9, 9e9]),
        ("mem", &[1e9, 1e9, 1e9, 1e9, 1e9, 1e9]),
        ("conns", &[10.0, 10.0, 10.0, 10.0, 10.0, 10.0]),
    ]);
    let standard = Resource {
        class: Some("db.t3.small".into()),
        storage_type: Some("gp2".into()),
        allocated_gb: Some(20.0),
        insights: true,
        ..Default::default()
    };
    let standard_raw = series_of(&[
        ("cpu", &[30.0, 25.0, 20.0]),
        ("credits", &[0.0, 0.0, 0.0]),
        ("riops", &[50.0, 60.0, 70.0]),
        ("wiops", &[5.0, 5.0, 5.0]),
    ]);
    let other = Resource {
        class: Some("db.custom".into()),
        storage_type: Some("io1".into()),
        iops: Some(1000.0),
        insights: true,
        ..Default::default()
    };
    vec![
        rds_judge(&busy, busy_raw, start, end, 300),
        rds_judge(&standard, standard_raw, start, start + 900.0, 300),
        rds_judge(&other, Default::default(), start, end, 300),
        rds_judge(
            &Resource { class: Some("db.r5.large".into()), storage_type: Some("aurora".into()), ..Default::default() },
            Default::default(),
            start,
            end,
            300,
        ),
    ]
}

fn azure_cases() -> Vec<CloudSignals> {
    let start = 1_791_720_000.0;
    let end = start + 900.0;
    let sql = Resource { sku: Some("GP_Gen5_2".into()), sku_tier: Some("GeneralPurpose".into()), ..Default::default() };
    let sql_raw = series_of(&[
        ("cpu_percent", &[96.0, 97.0, 98.0]),
        ("physical_data_read_percent", &[96.0, 97.0, 98.0]),
        ("log_write_percent", &[96.0, 97.0, 98.0]),
        ("workers_percent", &[91.0, 92.0, 93.0]),
        ("sessions_percent", &[91.0, 92.0, 93.0]),
    ]);
    let flexible = Resource {
        sku: Some("Standard_B1ms".into()),
        sku_tier: Some("Burstable".into()),
        iops: Some(640.0),
        ..Default::default()
    };
    let flexible_raw = series_of(&[
        ("cpu_percent", &[96.0, 97.0, 98.0]),
        ("memory_percent", &[100.0, 100.0, 100.0]),
        ("disk_iops_consumed_percentage", &[96.0, 97.0, 98.0]),
        ("cpu_credits_remaining", &[0.0, 0.0, 0.0]),
        ("storage_percent", &[96.0, 97.0, 98.0]),
        ("active_connections", &[5.0, 5.0, 5.0]),
    ]);
    let mysql_raw = series_of(&[("io_consumption_percent", &[96.0, 97.0, 98.0])]);
    vec![
        azure_judge(
            &Target::AzureSql { server: "contoso".into(), database: "orders".into() },
            &sql,
            sql_raw,
            None,
            start,
            end,
            300,
        ),
        azure_judge(&flexible_target(engine_ids::POSTGRES), &flexible, flexible_raw, None, start, end, 300),
        azure_judge(&flexible_target(engine_ids::MYSQL), &Resource::default(), mysql_raw, None, start, end, 300),
    ]
}

// What a person reads in cloud signals, word for word: these messages come from locales/en.json.
#[test]
fn cloud_signals_say_what_was_measured_in_english() {
    let rds: Vec<Vec<String>> = rds_cases().iter().map(words).collect();
    let expected: Vec<Vec<&str>> = vec![
        vec![
            "series CPUUtilization: CPU",
            "limit CPUUtilization: baseline 20%",
            "series CPUCreditBalance: CPU credits",
            "series IOPS: IOPS",
            "limit IOPS: provisioned 3.0K IOPS",
            "series BurstBalance: Storage burst balance",
            "series EBSIOBalance%: EBS IO balance",
            "series EBSByteBalance%: EBS throughput balance",
            "series DiskLatency: Disk latency",
            "series DBLoad: DB load",
            "limit DBLoad: 2 vCPUs",
            "series FreeStorageSpace: Free storage",
            "limit FreeStorageSpace: alert below 4.7 GB (5% of 100 GB)",
            "series FreeableMemory: Freeable memory",
            "series DatabaseConnections: Connections",
            "episode CPUUtilization: CPU use was high",
            "detail CPUUtilization: CPU was above 90% in the recorded samples over 20 min, peaking at 98%. That leaves little headroom; these metrics alone do not measure query delays.",
            "episode IOPS: IOPS were near the provisioned limit",
            "detail IOPS: Reads and writes reached 3.0K IOPS against the provisioned 3.0K in samples over 15 min. Near a provisioned limit leaves little headroom; confirm read and write latency before changing capacity.",
            "episode BurstBalance: Storage burst credits ran out",
            "detail BurstBalance: The volume's burst balance was depleted in samples over 15 min; its baseline is 300 IOPS. This alone does not establish query delays.",
            "episode EBSIOBalance%: EBS burst ran out",
            "detail EBSIOBalance%: db.t3.small's EBS burst balance was depleted in samples over 10 min. Demand above the baseline can be limited; compare actual I/O demand and latency before changing capacity.",
            "episode DiskLatency: Storage answered slowly",
            "detail DiskLatency: Reads or writes took 30 ms on average at worst, above 20 ms for 15 min.",
            "episode DBLoad: More work than vCPUs",
            "detail DBLoad: The recorded active-session count peaked at 4.0 on 2 vCPUs over 15 min. Active sessions can be running or waiting on many kinds of events; this count alone does not establish a CPU shortage.",
            "episode FreeStorageSpace: Storage nearly full",
            "detail FreeStorageSpace: Free storage fell to 954 MB for 15 min; writes fail when it runs out.",
            "episode CPUCreditBalance: CPU credits ran out",
            "detail CPUCreditBalance: The credit balance was zero in samples over 15 min, and surplus credits were used. Unlimited mode can continue above the 20% baseline; these counters alone do not establish query delays.",
            "note: Performance Insights is off, so DB load isn't measured; turning it on adds the DBLoad metric.",
            "note: From CloudWatch, one point per 5 min.",
            "tier: db.t3.small (burstable, 2 vCPUs) · gp3, 100 GB, 3.0K IOPS",
            "summary: In the 30 min up to Sun 12:30 UTC: CPU use was high once (20 min), IOPS were near the provisioned limit once (15 min), storage burst credits ran out twice (25 min), storage answered slowly once (15 min), more work than vCPUs once (15 min), storage nearly full once (15 min) and CPU credits ran out once (15 min).",
        ],
        vec![
            "series CPUUtilization: CPU",
            "limit CPUUtilization: baseline 20%",
            "series CPUCreditBalance: CPU credits",
            "series IOPS: IOPS",
            "limit IOPS: baseline 100 IOPS (3 per GB)",
            "episode CPUCreditBalance: CPU credits ran out",
            "detail CPUCreditBalance: The credit balance was zero in samples over 15 min. In standard mode, demand above its 20% CPU baseline is limited; unlimited mode can keep bursting. Credit balance alone does not establish longer query times.",
            "note: CloudWatch returned no data points for Storage burst balance, Read latency, Write latency, DB load, Freeable memory, Connections and Free storage, so Culprit couldn't judge this part.",
            "note: From CloudWatch, one point per 5 min.",
            "tier: db.t3.small (burstable, 2 vCPUs) · gp2, 20 GB",
            "summary: In the 15 min up to Sun 12:15 UTC: CPU credits ran out once (15 min, still going).",
        ],
        vec![
            "series CPUUtilization: CPU",
            "note: CloudWatch returned no data points for this period.",
            "note: From CloudWatch, one point per 5 min.",
            "tier: db.custom · io1, 1.0K IOPS",
            "summary: No cloud measurements were available for the 30 min up to Sun 12:30 UTC.",
        ],
        vec![
            "series CPUUtilization: CPU",
            "note: Performance Insights is off, so DB load isn't measured; turning it on adds the DBLoad metric.",
            "note: CloudWatch returned no data points for this period.",
            "note: From CloudWatch, one point per 5 min.",
            "tier: db.r5.large (2 vCPUs) · aurora",
            "summary: No cloud measurements were available for the 30 min up to Sun 12:30 UTC.",
        ],
    ];
    assert_eq!(rds, expected);
    let azure: Vec<Vec<String>> = azure_cases().iter().map(words).collect();
    let expected: Vec<Vec<&str>> = vec![
        vec![
            "series cpu_percent: CPU",
            "limit cpu_percent: tier limit",
            "series physical_data_read_percent: Data IO",
            "limit physical_data_read_percent: tier limit",
            "series log_write_percent: Log writes",
            "limit log_write_percent: tier limit",
            "series workers_percent: Workers",
            "limit workers_percent: tier limit",
            "series sessions_percent: Sessions",
            "limit sessions_percent: tier limit",
            "episode cpu_percent: CPU was near the tier's limit",
            "detail cpu_percent: CPU reached 98% of GP_Gen5_2's limit in recorded samples over 15 min. Near a limit leaves little headroom; actual throttling or query delay is not measured by this percentage.",
            "episode physical_data_read_percent: Data IO was near the tier's limit",
            "detail physical_data_read_percent: Data IO reached 98% of GP_Gen5_2's limit in recorded samples over 15 min. Near a limit leaves little headroom; actual throttling or query delay is not measured by this percentage.",
            "episode log_write_percent: Log writes were near the tier's limit",
            "detail log_write_percent: Log writes reached 98% of GP_Gen5_2's limit in recorded samples over 15 min. Near a limit leaves little headroom; actual throttling or query delay is not measured by this percentage.",
            "episode workers_percent: Worker use neared the tier's limit",
            "detail workers_percent: Workers in use reached 93% of GP_Gen5_2's limit in recorded samples over 15 min. Near a limit leaves little headroom; actual throttling or query delay is not measured by this percentage; requests can be refused at the cap.",
            "episode sessions_percent: Sessions neared the tier's limit",
            "detail sessions_percent: Sessions reached 93% of GP_Gen5_2's limit in recorded samples over 15 min. Near a limit leaves little headroom; actual throttling or query delay is not measured by this percentage; connections can be refused at 100%.",
            "note: From Azure Monitor, one point per 5 min.",
            "tier: GP_Gen5_2 · GeneralPurpose",
            "summary: In the 15 min up to Sun 12:15 UTC: CPU was near the tier's limit once (15 min, still going), data IO was near the tier's limit once (15 min, still going), log writes were near the tier's limit once (15 min, still going) and worker use neared the tier's limit twice (30 min, still going).",
        ],
        vec![
            "series cpu_percent: CPU",
            "limit cpu_percent: tier limit",
            "series memory_percent: Memory",
            "limit memory_percent: tier limit",
            "series disk_iops_consumed_percentage: IOPS used",
            "limit disk_iops_consumed_percentage: tier limit",
            "series cpu_credits_remaining: CPU credits",
            "series storage_percent: Storage used",
            "limit storage_percent: tier limit",
            "series active_connections: Connections",
            "episode cpu_percent: CPU use was high",
            "detail cpu_percent: CPU reached 98% of Standard_B1ms's limit in recorded samples over 15 min. Near a limit leaves little headroom; actual throttling or query delay is not measured by this percentage.",
            "episode disk_iops_consumed_percentage: Storage IOPS were near their limit",
            "detail disk_iops_consumed_percentage: IOPS reached 98% of Standard_B1ms's limit in recorded samples over 15 min. Near a limit leaves little headroom; actual throttling or query delay is not measured by this percentage.",
            "episode cpu_credits_remaining: CPU credits ran out",
            "detail cpu_credits_remaining: The Burstable server's CPU-credit balance was zero in samples over 15 min. Demand above baseline can be limited; these counters alone do not measure query delays.",
            "episode storage_percent: Storage nearly full",
            "detail storage_percent: Storage used reached 98% of Standard_B1ms's limit in recorded samples over 15 min. Near a limit leaves little headroom; actual throttling or query delay is not measured by this percentage.",
            "note: From Azure Monitor, one point per 5 min.",
            "tier: Standard_B1ms · Burstable · 640 IOPS",
            "summary: In the 15 min up to Sun 12:15 UTC: CPU use was high once (15 min, still going), storage IOPS were near their limit once (15 min, still going), CPU credits ran out once (15 min, still going) and storage nearly full once (15 min, still going).",
        ],
        vec![
            "series io_consumption_percent: IO used",
            "limit io_consumption_percent: tier limit",
            "episode io_consumption_percent: Storage IOPS were near their limit",
            "detail io_consumption_percent: IOPS reached 98% of this tier's limit in recorded samples over 15 min. Near a limit leaves little headroom; actual throttling or query delay is not measured by this percentage.",
            "note: Azure Monitor returned no data points for CPU, Memory, Storage used and Connections, so Culprit couldn't judge this part.",
            "note: From Azure Monitor, one point per 5 min.",
            "tier: ",
            "summary: In the 15 min up to Sun 12:15 UTC: storage IOPS were near their limit once (15 min, still going).",
        ],
    ];
    assert_eq!(azure, expected);
}

#[tokio::test]
async fn a_database_outside_the_cloud_says_which_ones_have_metrics_in_english() {
    struct NoCache;
    impl crate::MetricsCache for NoCache {
        fn read(&self) -> Option<Vec<u8>> {
            None
        }
        fn write(&self, _: &[u8]) {}
    }
    let e = crate::CloudServices::default()
        .signals(&NoCache, &info(engine_ids::POSTGRES, "db.example.com", None), 0.0, 3600.0, false)
        .await
        .unwrap_err();
    assert_eq!(e.message, "'x' isn't a cloud database Culprit can read metrics for");
    assert_eq!(
        e.hint.as_deref(),
        Some(
            "Cloud metrics cover Amazon RDS and Aurora (*.rds.amazonaws.com) and Azure SQL Database or Azure Database \
             for PostgreSQL/MySQL (*.database.windows.net, *.database.azure.com) endpoints"
        )
    );
}

/// A cloud CLI that says `answers` one after the other, and keeps what it was asked.
struct Cli {
    answers: Mutex<Vec<std::result::Result<Value, &'static str>>>,
    asked: Mutex<Vec<Vec<String>>>,
}

impl Cli {
    fn new(answers: Vec<std::result::Result<Value, &'static str>>) -> Arc<Self> {
        Arc::new(Self { answers: Mutex::new(answers), asked: Mutex::default() })
    }

    fn next(&self, args: &[&str]) -> std::result::Result<Vec<u8>, &'static str> {
        self.asked.lock().unwrap().push(args.iter().map(|arg| arg.to_string()).collect());
        self.answers.lock().unwrap().remove(0).map(|answer| answer.to_string().into_bytes())
    }

    /// The metrics each `az monitor metrics list` asked for.
    fn metrics(&self) -> Vec<Vec<String>> {
        let named = |args: &Vec<String>| {
            let names = args.iter().skip_while(|arg| *arg != "--metrics").skip(1);
            names.take_while(|arg| !arg.starts_with("--")).cloned().collect()
        };
        self.asked.lock().unwrap().iter().map(named).collect()
    }
}

#[async_trait::async_trait]
impl culprit_auth::CommandClient for Cli {
    async fn run(&self, args: &[&str]) -> Result<Vec<u8>> {
        Ok(self.next(args).unwrap())
    }
}

#[async_trait::async_trait]
impl culprit_auth::CommandRunner for Cli {
    async fn output(&self, args: &[&str], _: &[(&str, &str)]) -> Result<std::process::Output> {
        #[cfg(unix)]
        use std::os::unix::process::ExitStatusExt;
        #[cfg(windows)]
        use std::os::windows::process::ExitStatusExt;
        let answer = self.next(args);
        Ok(std::process::Output {
            status: std::process::ExitStatus::from_raw(if answer.is_ok() { 0 } else { 256 }),
            stderr: answer.as_ref().err().map(|text| text.as_bytes().to_vec()).unwrap_or_default(),
            stdout: answer.unwrap_or_default(),
        })
    }
}

const START: f64 = 1_791_720_000.0;

/// One of CloudWatch's `MetricDataResults`.
fn result(id: &str, status: &str, values: &[f64]) -> Value {
    let times: Vec<_> = points(values).into_iter().map(|point| point.at).collect();
    json!({ "Id": id, "StatusCode": status, "Timestamps": times, "Values": values })
}

async fn cloudwatch(resource: Resource, results: Vec<Value>) -> CloudSignals {
    let resource = Resource { region: Some("eu-west-1".into()), instance: Some("shop".into()), ..resource };
    let client = crate::AwsCloud::new(Cli::new(vec![Ok(json!({ "MetricDataResults": results }))]));
    rds_signals(&client, &resource, START, START + 900.0).await.unwrap()
}

fn plain_rds() -> Resource {
    Resource {
        class: Some("db.m5.large".into()),
        storage_type: Some("gp3".into()),
        allocated_gb: Some(100.0),
        iops: Some(3000.0),
        insights: true,
        ..Default::default()
    }
}

const PLAIN_RDS: [(&str, f64); 9] = [
    ("cpu", 20.0),
    ("riops", 5.0),
    ("wiops", 5.0),
    ("rlat", 0.001),
    ("wlat", 0.001),
    ("load", 0.5),
    ("mem", 1e9),
    ("conns", 5.0),
    ("storage", 50e9),
];

const RESOLUTION: &str = "From CloudWatch, one point per 1 min.";

// A metric CloudWatch has for every such instance is named when it stays silent. One that this instance doesn't have,
// or that only some sizes have, isn't.
#[tokio::test]
async fn an_rds_answer_names_the_metrics_without_data() {
    let quiet = |silent: &'static [&str]| {
        let results = PLAIN_RDS.iter().filter(move |(id, _)| !silent.contains(id));
        let mut results: Vec<_> = results.map(|(id, value)| result(id, "Complete", &[*value; 3])).collect();
        results.extend(["credits", "surplus", "burst", "ebsio", "ebsbytes"].map(|id| result(id, "Complete", &[])));
        cloudwatch(plain_rds(), results)
    };
    let whole = quiet(&[]).await;
    assert_eq!(whole.notes, [RESOLUTION]);
    assert!(whole.summary.starts_with("No sustained resource-limit warnings in the available"), "{}", whole.summary);

    let partly = quiet(&["wiops", "storage"]).await;
    let missing =
        "CloudWatch returned no data points for Write IOPS and Free storage, so Culprit couldn't judge this part.";
    assert_eq!(partly.notes, [missing, RESOLUTION]);
    assert!(partly.summary.starts_with("No sustained resource-limit warnings for the 15 min"), "{}", partly.summary);
    assert!(partly.summary.ends_with("The notes name what it couldn't."), "{}", partly.summary);
}

#[tokio::test]
async fn an_rds_answer_tells_cloudwatchs_own_status_of_each_metric() {
    let mut results: Vec<_> = PLAIN_RDS.iter().map(|(id, value)| result(id, "Complete", &[*value; 3])).collect();
    results[0] = json!({ "Id": "cpu", "StatusCode": "InternalError" });
    results[3] = result("rlat", "PartialData", &[0.001]);
    results[8] = result("storage", "InternalError", &[50e9]);
    // It applies to some sizes only, so its silence says nothing, but a failure does.
    results.push(result("ebsio", "Forbidden", &[]));
    // An instance without credits misses nothing here.
    results.push(result("credits", "Forbidden", &[]));
    let signals = cloudwatch(plain_rds(), results).await;
    assert_eq!(
        signals.notes,
        [
            "CloudWatch answered `Forbidden` for EBS IO balance, so Culprit may have missed a limit reached there.",
            "CloudWatch answered `InternalError` for CPU and Free storage, so Culprit may have missed a limit reached \
             there.",
            "CloudWatch answered `PartialData` for Read latency, so Culprit may have missed a limit reached there.",
            RESOLUTION
        ]
    );
    assert!(signals.summary.ends_with("The notes name what it couldn't."), "{}", signals.summary);
}

#[tokio::test]
async fn the_pages_of_a_long_cloudwatch_answer_are_one_answer() {
    let mut results: Vec<_> = PLAIN_RDS.iter().map(|(id, value)| result(id, "Complete", &[*value; 3])).collect();
    let all = points(&[20.0; 3]);
    let page = |status: &str, points: &[CloudPoint]| {
        let times: Vec<_> = points.iter().map(|point| &point.at).collect();
        json!({ "Id": "cpu", "StatusCode": status, "Timestamps": times, "Values": vec![20.0; points.len()] })
    };
    results[0] = page("PartialData", &all[..2]);
    results.push(page("Complete", &all[2..]));
    let signals = cloudwatch(plain_rds(), results).await;
    assert_eq!(signals.series("CPUUtilization").unwrap().points.len(), 3);
    assert_eq!(signals.notes, [RESOLUTION]);
}

#[test]
fn cloudwatch_metrics_apply_by_class_and_storage() {
    let resource = |class: &str, storage: &str, gb: f64| Resource {
        class: Some(class.into()),
        storage_type: Some(storage.into()),
        allocated_gb: Some(gb),
        ..Default::default()
    };
    let burstable = resource("db.t3.small", "gp2", 999.0);
    let steady = resource("db.m5.large", "gp2", 1000.0);
    let aurora = resource("db.r5.large", "aurora-iopt1", 1.0);
    let unknown = Resource::default();
    let told = |id: &str| [&burstable, &steady, &aurora, &unknown].map(|resource| published(id, resource));
    assert_eq!(told("credits"), [Some(true), Some(false), Some(false), Some(false)]);
    assert_eq!(told("surplus"), [None, Some(false), Some(false), Some(false)]);
    assert_eq!(told("burst"), [Some(true), None, Some(false), None]);
    assert_eq!(told("storage"), [Some(true), Some(true), Some(false), None]);
    assert_eq!(told("ebsio"), [None; 4]);
    assert_eq!(told("ebsbytes"), [None; 4]);
    assert_eq!(told("load"), [Some(false); 4]);
    assert_eq!(published("load", &plain_rds()), Some(true));
    assert_eq!(told("cpu"), [Some(true); 4]);
}

#[test]
fn an_rds_metric_without_a_known_limit_is_named() {
    let raw = || {
        let measured: Vec<_> = PLAIN_RDS.iter().map(|(id, value)| (*id, [*value; 3])).collect();
        series_of(&measured.iter().map(|(id, values)| (*id, values.as_slice())).collect::<Vec<_>>())
    };
    let judged = |resource: Resource| rds_judge(&resource, raw(), START, START + 900.0, 60).notes;
    assert_eq!(judged(plain_rds()), [RESOLUTION]);
    let unknown =
        "This instance's limit for IOPS, DB load and Free storage isn't known, so Culprit couldn't judge this part.";
    for (iops, allocated_gb) in [(None, None), (Some(0.0), Some(0.0))] {
        let class = Some("db.serverless".into());
        assert_eq!(judged(Resource { class, iops, allocated_gb, ..plain_rds() }), [unknown, RESOLUTION]);
    }
    // A gp2 volume has no provisioned limit that could be missing.
    assert_eq!(judged(Resource { storage_type: Some("gp2".into()), iops: None, ..plain_rds() }).len(), 2);
}

/// What `az monitor metrics list` says of `metrics`, each with one status and three equal values.
fn monitor(metrics: &[(&str, &str, Option<f64>)]) -> std::result::Result<Value, &'static str> {
    let metric = |(name, status, value): &(&str, &str, Option<f64>)| {
        let data: Vec<_> = value.map(|value| points(&[value; 3])).unwrap_or_default();
        let data: Vec<_> = data.iter().map(|p| json!({ "timeStamp": p.at, "average": p.value })).collect();
        json!({ "name": { "value": name }, "errorCode": status, "timeseries": [{ "data": data }] })
    };
    Ok(json!({ "value": metrics.iter().map(metric).collect::<Vec<_>>() }))
}

fn sql_target() -> Target {
    Target::AzureSql { server: "contoso".into(), database: "orders".into() }
}

async fn azure_monitor(cli: &Arc<Cli>, target: &Target, tier: &str) -> Result<CloudSignals> {
    let client = crate::AzureCloud::new(cli.clone(), Arc::new(NoIo), Arc::new(NoIo));
    let resource =
        Resource { azure_id: Some("/subscriptions/x".into()), sku_tier: Some(tier.into()), ..Default::default() };
    azure_signals(&client, target, &resource, START, START + 900.0).await
}

const REFUSED_NAME: &str = "ERROR: (BadRequest) Failed to find metric configuration for provider: Microsoft.Sql, \
                            resource Type: servers/databases, metric: workers_percent, Valid metrics: cpu_percent";
const AZURE_RESOLUTION: &str = "From Azure Monitor, one point per 1 min.";

// The second request asks for less. The note names what it asked for and what stays open, and speaks of the tier only
// when Azure refused a metric's name.
#[tokio::test]
async fn after_a_refusal_azure_says_what_it_really_shows() {
    let skipped =
        "Culprit asked again for CPU only, so this says nothing about Data IO, Log writes, Workers and Sessions.";
    for (error, reason) in [
        (REFUSED_NAME, "Some metrics aren't published for this tier."),
        ("ERROR: (ServiceUnavailable) Try again", "Azure Monitor couldn't answer the request for all metrics."),
    ] {
        let cli = Cli::new(vec![Err(error), monitor(&[("cpu_percent", "Success", Some(5.0))])]);
        let signals = azure_monitor(&cli, &sql_target(), "Basic").await.unwrap();
        assert_eq!(cli.metrics()[1], ["cpu_percent"]);
        assert_eq!(signals.series.len(), 1);
        assert_eq!(signals.notes, [format!("{reason} {skipped}"), AZURE_RESOLUTION.into()]);
        assert!(signals.summary.ends_with("The notes name what it couldn't."), "{}", signals.summary);
    }

    let flexible = flexible_target(engine_ids::POSTGRES);
    let some = [("cpu_percent", "Success", Some(5.0)), ("memory_percent", "Success", Some(5.0))];
    for (tier, skipped) in
        [("Burstable", "IOPS used, CPU credits and Connections"), ("GeneralPurpose", "IOPS used and Connections")]
    {
        let cli = Cli::new(vec![Err(REFUSED_NAME), monitor(&some)]);
        let signals = azure_monitor(&cli, &flexible, tier).await.unwrap();
        assert_eq!(cli.metrics()[1], ["cpu_percent", "memory_percent", "storage_percent"]);
        assert_eq!(
            signals.notes,
            [
                format!(
                    "Some metrics aren't published for this tier. Culprit asked again for CPU, Memory and Storage used \
                     only, so this says nothing about {skipped}."
                ),
                "Azure Monitor returned no data points for Storage used, so Culprit couldn't judge this part.".into(),
                AZURE_RESOLUTION.into()
            ]
        );
    }
}

#[tokio::test]
async fn a_smaller_azure_request_is_only_worth_it_when_sign_in_and_permission_are_fine() {
    for (error, code) in [
        ("ERROR: (AuthorizationFailed) The client can't read", ErrorCode::PermissionDenied),
        ("ERROR: Please run 'az login'", ErrorCode::AuthFailed),
    ] {
        let cli = Cli::new(vec![Err(error)]);
        assert_eq!(azure_monitor(&cli, &sql_target(), "Basic").await.unwrap_err().code, code);
        assert_eq!(cli.metrics().len(), 1);
    }
    let cli = Cli::new(vec![Err(REFUSED_NAME), Err("ERROR: (ServiceUnavailable) Try again")]);
    assert_eq!(azure_monitor(&cli, &sql_target(), "Basic").await.unwrap_err().code, ErrorCode::QueryFailed);
}

#[tokio::test]
async fn an_azure_answer_names_the_metrics_without_data() {
    let answer = |credits| {
        monitor(&[
            ("cpu_percent", "Success", Some(5.0)),
            ("memory_percent", "Success", Some(5.0)),
            ("disk_iops_consumed_percentage", "Success", None),
            ("cpu_credits_remaining", "Success", credits),
            ("storage_percent", "InternalServerError", None),
            ("active_connections", "Success", Some(5.0)),
        ])
    };
    let flexible = flexible_target(engine_ids::POSTGRES);
    let failed = "Azure Monitor answered `InternalServerError` for Storage used, so Culprit may have missed a limit reached there.";
    for (tier, credits, silent) in [
        ("Burstable", None, "IOPS used and CPU credits"),
        ("Burstable", Some(5.0), "IOPS used"),
        ("GeneralPurpose", None, "IOPS used"),
    ] {
        let signals = azure_monitor(&Cli::new(vec![answer(credits)]), &flexible, tier).await.unwrap();
        let missing =
            format!("Azure Monitor returned no data points for {silent}, so Culprit couldn't judge this part.");
        assert_eq!(signals.notes, [missing, failed.into(), AZURE_RESOLUTION.into()]);
        assert!(signals.summary.ends_with("The notes name what it couldn't."), "{}", signals.summary);
    }
}

#[test]
fn an_azure_answer_without_any_data_still_says_what_was_refused() {
    let signals = azure_judge(
        &sql_target(),
        &Resource::default(),
        Answers::new(),
        Some(Refusal::MetricName),
        START,
        START + 900.0,
        60,
    );
    assert_eq!(signals.notes.len(), 3, "{:?}", signals.notes);
    assert_eq!(signals.notes[0], "Azure Monitor returned no data points for this period.");
    assert!(signals.notes[1].starts_with("Some metrics aren't published for this tier."), "{}", signals.notes[1]);
    assert!(signals.summary.starts_with("No cloud measurements were available"), "{}", signals.summary);
}

// An answer that can't be read isn't an answer without data, and raw values never leak into the message.
#[tokio::test]
async fn an_unreadable_answer_of_the_cloud_is_an_error() {
    let resource = Resource { region: Some("eu-west-1".into()), instance: Some("shop".into()), ..plain_rds() };
    let cpu = |time: Value| json!([{ "Id": "cpu", "StatusCode": "Complete", "Timestamps": [time], "Values": [5.0] }]);
    for (answer, reason) in [
        (json!({}), "unexpected JSON schema"),
        (json!({ "MetricDataResults": cpu(json!(1_791_720_000)) }), "unexpected JSON schema"),
        (json!({ "MetricDataResults": json!("CANARY_AWS_SCHEMA_SECRET") }), "unexpected JSON schema"),
        (json!({ "MetricDataResults": cpu(json!("noon-CANARY_AWS_TIME")) }), "invalid timestamp"),
    ] {
        let client = crate::AwsCloud::new(Cli::new(vec![Ok(answer)]));
        let error = rds_signals(&client, &resource, START, START + 900.0).await.unwrap_err();
        assert_eq!(error.message, format!("Unexpected AWS CLI output: {reason}"));
        assert!(!format!("{error:?}").contains("CANARY_"));
    }

    let cpu = |time: &str| json!([{ "name": { "value": "cpu_percent" }, "timeseries": [{ "data": [{ "timeStamp": time }] }] }]);
    for (answer, reason) in [
        (json!({}), "unexpected JSON schema"),
        (json!({ "value": "CANARY_AZURE_SCHEMA_SECRET" }), "unexpected JSON schema"),
        (json!({ "value": cpu("noon-CANARY_AZURE_TIME") }), "invalid timestamp"),
    ] {
        let cli = Cli::new(vec![Ok(answer)]);
        let error = azure_monitor(&cli, &sql_target(), "Basic").await.unwrap_err();
        assert_eq!(error.message, format!("Unexpected Azure CLI output: {reason}"));
        assert!(!format!("{error:?}").contains("CANARY_"));
        assert_eq!(cli.metrics().len(), 1);
    }
    // A minute without a measurement is no mistake, and neither is a metric without a series.
    let quiet = json!([{ "name": { "value": "workers_percent" }, "timeseries": null }]);
    for value in [cpu("2026-10-11T12:00:00Z"), quiet] {
        let signals =
            azure_monitor(&Cli::new(vec![Ok(json!({ "value": value }))]), &sql_target(), "Basic").await.unwrap();
        assert_eq!(signals.notes[0], "Azure Monitor returned no data points for this period.");
    }
}

#[tokio::test]
async fn azure_monitor_cli_failures_classify_without_echoing_raw_stderr() {
    for (stderr_sequence, expected_code, expected_reason) in [
        (
            vec![Err("ERROR: Please run 'az login' -- Authorization: Bearer CANARY_AZ_BEARER")],
            ErrorCode::AuthFailed,
            "authentication required",
        ),
        (
            vec![Err("ERROR: AADSTS700082: token CANARY_AADSTS_SECRET expired")],
            ErrorCode::AuthFailed,
            "authentication required",
        ),
        (
            vec![Err("ERROR: (AuthorizationFailed) Principal CANARY_RBAC_OID lacks Monitoring Reader")],
            ErrorCode::PermissionDenied,
            "authorization failed",
        ),
        (
            vec![Err(REFUSED_NAME), Err("ERROR: https://management.azure.com/?sig=CANARY_SAS_TOKEN")],
            ErrorCode::QueryFailed,
            "command failed",
        ),
    ] {
        let cli = Cli::new(stderr_sequence);
        let error = azure_monitor(&cli, &sql_target(), "Basic").await.unwrap_err();
        assert_eq!(error.code, expected_code);
        assert_eq!(error.message, format!("Azure Monitor query failed: {expected_reason}"));
        assert!(!format!("{error:?}").contains("CANARY_"));
        assert!(!serde_json::to_string(&error).unwrap().contains("CANARY_"));
    }
}
