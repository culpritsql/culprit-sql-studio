use crate::AwsCloud;
use culprit_model::cloud::{
    CloudPoint, CloudProvider, CloudSeries, CloudSignals, CloudUnit, Rule, ThrottleEpisode, ThrottleKind, episodes,
    gp2_baseline_iops, rds_cpu_baseline, rds_vcpus, sum_series,
};
use culprit_model::{
    error::{Error, ErrorCode, Result},
    format,
    i18n::Message,
    key, message, t,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::{Answer, Answers, CloudAssessment, Gaps, Resource, finish, iso, normalize_time, period_for};

pub(crate) async fn resolve_rds(
    client: &AwsCloud,
    region: &str,
    id: &str,
    cluster: bool,
    reader: bool,
) -> Result<Resource> {
    let instance = if cluster { cluster_member(client, region, id, reader).await? } else { id.to_string() };
    let json: Value = aws_json(
        client,
        &[
            "rds",
            "describe-db-instances",
            "--db-instance-identifier",
            &instance,
            "--region",
            region,
            "--output",
            "json",
        ],
    )
    .await?;
    let i =
        json.get("DBInstances").and_then(|x| x.as_array()).and_then(|a| a.first()).ok_or_else(|| {
            Error::not_found(t!("engine.cloud.rds.no_instance", instance = &instance, region = region))
        })?;
    let text = |k: &str| i.get(k).and_then(|v| v.as_str()).map(str::to_string);
    let number = |k: &str| i.get(k).and_then(|v| v.as_f64());
    Ok(Resource {
        service: rds_service(text("Engine").as_deref().unwrap_or_default()),
        name: instance.clone(),
        region: Some(region.to_string()),
        instance: Some(instance),
        class: text("DBInstanceClass"),
        storage_type: text("StorageType"),
        allocated_gb: number("AllocatedStorage"),
        iops: number("Iops"),
        insights: i.get("PerformanceInsightsEnabled").and_then(|v| v.as_bool()).unwrap_or(false),
        ..Default::default()
    })
}

/// The AWS product's name, which no language translates.
fn rds_service(engine: &str) -> String {
    let product = match engine {
        e if e.starts_with("aurora-postgresql") => return "Amazon Aurora PostgreSQL".into(),
        e if e.starts_with("aurora") => return "Amazon Aurora MySQL".into(),
        e if e.starts_with("postgres") => "PostgreSQL",
        e if e.starts_with("mariadb") => "MariaDB",
        e if e.starts_with("mysql") => "MySQL",
        e if e.starts_with("sqlserver") => "SQL Server",
        _ => return "Amazon RDS".into(),
    };
    format!("Amazon RDS for {product}")
}

async fn cluster_member(client: &AwsCloud, region: &str, cluster: &str, reader: bool) -> Result<String> {
    let json: Value = aws_json(
        client,
        &["rds", "describe-db-clusters", "--db-cluster-identifier", cluster, "--region", region, "--output", "json"],
    )
    .await?;
    let members = json
        .get("DBClusters")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("DBClusterMembers"))
        .and_then(|m| m.as_array())
        .cloned()
        .unwrap_or_default();
    members
        .iter()
        .filter(|m| m.get("IsClusterWriter").and_then(|w| w.as_bool()) == Some(!reader))
        .chain(members.iter())
        .find_map(|m| m.get("DBInstanceIdentifier").and_then(|i| i.as_str()).map(str::to_string))
        .ok_or_else(|| {
            Error::not_found(t!("engine.cloud.rds.no_cluster_instances", cluster = cluster, region = region))
        })
}

async fn aws_json<T: DeserializeOwned>(client: &AwsCloud, args: &[&str]) -> Result<T> {
    let bytes = client.commands.run(args).await.map_err(|e| match e.code {
        ErrorCode::PermissionDenied => e.with_hint(message!("engine.cloud.rds.permissions_hint")),
        _ => e,
    })?;
    serde_json::from_slice(&bytes).map_err(|e| unreadable(super::safe_json_error(&e)))
}

fn unreadable(what: &str) -> Error {
    Error::internal(t!("engine.cloud.rds.unexpected_output", error = what))
}

/// What `aws cloudwatch get-metric-data` answers.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct MetricData {
    metric_data_results: Vec<MetricResult>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct MetricResult {
    id: String,
    status_code: Option<String>,
    #[serde(default)]
    timestamps: Vec<String>,
    #[serde(default)]
    values: Vec<f64>,
}

/// (query id, CloudWatch metric, statistic, its label's message key)
const RDS_METRICS: &[(&str, &str, &str, &str)] = &[
    ("cpu", "CPUUtilization", "Average", key!("engine.cloud.series.cpu")),
    ("credits", "CPUCreditBalance", "Minimum", key!("engine.cloud.series.cpu_credits")),
    ("surplus", "CPUSurplusCreditBalance", "Maximum", key!("engine.cloud.series.cpu_credits")),
    ("burst", "BurstBalance", "Minimum", key!("engine.cloud.rds.series.burst_balance")),
    ("riops", "ReadIOPS", "Average", key!("engine.cloud.rds.series.read_iops")),
    ("wiops", "WriteIOPS", "Average", key!("engine.cloud.rds.series.write_iops")),
    ("rlat", "ReadLatency", "Average", key!("engine.cloud.rds.series.read_latency")),
    ("wlat", "WriteLatency", "Average", key!("engine.cloud.rds.series.write_latency")),
    ("load", "DBLoad", "Average", key!("engine.cloud.rds.series.db_load")),
    ("mem", "FreeableMemory", "Minimum", key!("engine.cloud.rds.series.freeable_memory")),
    ("conns", "DatabaseConnections", "Maximum", key!("engine.cloud.series.connections")),
    ("ebsio", "EBSIOBalance%", "Minimum", key!("engine.cloud.rds.series.ebs_io_balance")),
    ("ebsbytes", "EBSByteBalance%", "Minimum", key!("engine.cloud.rds.series.ebs_throughput_balance")),
    ("storage", "FreeStorageSpace", "Minimum", key!("engine.cloud.rds.series.free_storage")),
];

/// Whether CloudWatch has the metric of query `id` for this instance; `None` when its description doesn't tell.
pub(crate) fn published(id: &str, resource: &Resource) -> Option<bool> {
    let burstable = rds_cpu_baseline(resource.class.as_deref().unwrap_or_default()).is_some();
    let storage = resource.storage_type.as_deref();
    match id {
        "credits" => Some(burstable),
        // An instance that never went over its credits may have no surplus to report.
        "surplus" => (!burstable).then_some(false),
        // From 1,000 GB on, a gp2 volume's baseline is at least what a burst reaches.
        "burst" => match storage? {
            "gp2" => (resource.allocated_gb.unwrap_or(0.0) < 1000.0).then_some(true),
            _ => Some(false),
        },
        // Only some sizes can burst, and nothing Culprit reads says which.
        "ebsio" | "ebsbytes" => None,
        // The note about Performance Insights says it when this one is missing.
        "load" => Some(resource.insights),
        // Aurora's storage grows by itself.
        "storage" => Some(!storage?.starts_with("aurora")),
        _ => Some(true),
    }
}

pub(crate) async fn rds_signals(client: &AwsCloud, resource: &Resource, start: f64, end: f64) -> Result<CloudSignals> {
    let (Some(region), Some(instance)) = (&resource.region, &resource.instance) else {
        return Err(Error::internal(message!("engine.cloud.rds.incomplete_resource")));
    };
    let period = period_for(end - start);
    let queries: Vec<Value> = RDS_METRICS
        .iter()
        .map(|(id, metric, stat, _)| {
            serde_json::json!({
                "Id": id,
                "MetricStat": {
                    "Metric": {
                        "Namespace": "AWS/RDS",
                        "MetricName": metric,
                        "Dimensions": [{ "Name": "DBInstanceIdentifier", "Value": instance }]
                    },
                    "Period": period,
                    "Stat": stat
                },
                "ReturnData": true
            })
        })
        .collect();
    let queries = Value::Array(queries).to_string();
    let (from, to) = (iso(start), iso(end));
    let data: MetricData = aws_json(
        client,
        &[
            "cloudwatch",
            "get-metric-data",
            "--region",
            region,
            "--start-time",
            &from,
            "--end-time",
            &to,
            "--scan-by",
            "TimestampAscending",
            "--metric-data-queries",
            &queries,
            "--output",
            "json",
        ],
    )
    .await?;
    let mut raw = Answers::new();
    for result in data.metric_data_results {
        // A long answer comes in pages, which the AWS CLI puts one after the other. The last one has the final status.
        let answer: &mut Answer = raw.entry(result.id).or_default();
        for (time, value) in result.timestamps.iter().zip(result.values) {
            answer
                .points
                .push(CloudPoint { at: normalize_time(time).ok_or_else(|| unreadable("invalid timestamp"))?, value });
        }
        answer.points.sort_by(|a, b| a.at.cmp(&b.at));
        answer.status = result.status_code.filter(|status| status != "Complete");
    }
    Ok(rds_judge(resource, raw, start, end, period))
}

pub(crate) fn rds_judge(resource: &Resource, raw: Answers, start: f64, end: f64, period: u32) -> CloudSignals {
    let class = resource.class.as_deref().unwrap_or_default();
    let vcpus = rds_vcpus(class);
    let baseline = rds_cpu_baseline(class);
    let gb = resource.allocated_gb.unwrap_or(0.0);

    let mut gaps = Gaps::default();
    for (id, _, _, label) in RDS_METRICS {
        gaps.check(culprit_model::i18n::t(label, &[]), raw.get(*id), published(id, resource));
    }
    let mut metrics = RdsMetrics { raw, period, series: Vec::new(), episodes: Vec::new(), gaps };
    metrics.cpu(baseline);
    metrics.iops(resource.storage_type.as_deref().unwrap_or_default(), gb, resource.iops);
    metrics.io_balances(class, gb);
    metrics.disk_latency();
    metrics.database_load(vcpus);
    metrics.free_storage(gb);
    metrics.memory_and_connections();

    let mut notes = Vec::new();
    if !resource.insights {
        notes.push(t!("engine.cloud.rds.note.no_insights"));
    }
    finish(CloudAssessment {
        provider: CloudProvider::Aws,
        resource,
        tier: rds_tier(resource, baseline.is_some(), vcpus),
        series: metrics.series,
        episodes: metrics.episodes,
        notes,
        gaps: metrics.gaps,
        start,
        end,
        period,
        // A product's name, which no language translates.
        source: "CloudWatch",
    })
}

/// Consume CloudWatch samples in display order. A series and its episodes share
/// the same metric identity, direction and sampling period.
struct RdsMetrics {
    raw: Answers,
    period: u32,
    series: Vec<CloudSeries>,
    episodes: Vec<ThrottleEpisode>,
    gaps: Gaps,
}

impl RdsMetrics {
    fn take(&mut self, id: &str) -> Vec<CloudPoint> {
        self.raw.remove(id).unwrap_or_default().points
    }

    fn assess(
        &mut self,
        series: CloudSeries,
        kind: ThrottleKind,
        threshold: f64,
        title: Message,
        said: String,
        detail: impl Fn(f64, &str) -> String,
    ) {
        // Depleted balances or space require two observations. Elevated utilization,
        // latency and load require three to distinguish sustained pressure from spikes.
        let rule = Rule {
            metric: &series.metric,
            kind,
            threshold,
            floor: series.floor,
            min_points: if series.floor { 2 } else { 3 },
            title,
            said: &said,
            detail: &detail,
        };
        self.episodes.extend(episodes(&series, self.period, &rule));
        self.series.push(series);
    }

    fn cpu(&mut self, baseline: Option<f64>) {
        let cpu =
            CloudSeries::new("CPUUtilization", &t!("engine.cloud.series.cpu"), CloudUnit::Percent, self.take("cpu"));
        let cpu = match baseline {
            Some(b) => cpu.baseline(b, t!("engine.cloud.rds.limit.cpu_baseline", percent = whole(b))),
            None => cpu,
        };
        self.assess(
            cpu,
            ThrottleKind::CpuLimit,
            90.0,
            message!("engine.cloud.episode.cpu_high"),
            t!("engine.cloud.episode_said.cpu_high"),
            |worst, lasted| t!("engine.cloud.rds.detail.cpu", lasted = lasted, worst = whole(worst)),
        );

        let Some(baseline) = baseline else { return };
        let credits = self.take("credits");
        if credits.is_empty() {
            return;
        }
        let unlimited = self.take("surplus").iter().any(|p| p.value > 0.0);
        self.assess(
            CloudSeries::new("CPUCreditBalance", &t!("engine.cloud.series.cpu_credits"), CloudUnit::Credits, credits)
                .floor(),
            ThrottleKind::CpuCredits,
            0.0,
            message!("engine.cloud.episode.cpu_credits"),
            t!("engine.cloud.episode_said.cpu_credits"),
            |_, lasted| {
                if unlimited {
                    t!("engine.cloud.rds.detail.credits_unlimited", lasted = lasted, baseline = whole(baseline))
                } else {
                    t!("engine.cloud.rds.detail.credits_standard", lasted = lasted, baseline = whole(baseline))
                }
            },
        );
    }

    fn iops(&mut self, storage: &str, gb: f64, provisioned: Option<f64>) {
        let read =
            CloudSeries::new("ReadIOPS", &t!("engine.cloud.rds.series.read_iops"), CloudUnit::Iops, self.take("riops"));
        let write = CloudSeries::new(
            "WriteIOPS",
            &t!("engine.cloud.rds.series.write_iops"),
            CloudUnit::Iops,
            self.take("wiops"),
        );
        let Some(iops) = sum_series("IOPS", &t!("engine.cloud.series.iops"), CloudUnit::Iops, &[&read, &write]) else {
            return;
        };
        let has_limit = matches!(storage, "gp3" | "io1" | "io2");
        let limit = provisioned.filter(|i| *i > 0.0 && has_limit);
        if has_limit && limit.is_none() {
            self.gaps.unknown_limit.push(iops.label.clone());
        }
        if let Some(limit) = limit {
            self.assess(
                iops.limit(limit, t!("engine.cloud.rds.limit.provisioned_iops", iops = format::count(limit))),
                ThrottleKind::IoLimit,
                limit * 0.95,
                message!("engine.cloud.rds.episode.provisioned_iops"),
                t!("engine.cloud.rds.episode_said.provisioned_iops"),
                |worst, lasted| {
                    t!(
                        "engine.cloud.rds.detail.provisioned_iops",
                        worst = format::count(worst),
                        limit = format::count(limit),
                        lasted = lasted,
                    )
                },
            );
        } else if storage == "gp2" && gb > 0.0 {
            let base = gp2_baseline_iops(gb);
            self.series
                .push(iops.baseline(base, t!("engine.cloud.rds.limit.gp2_baseline", iops = format::count(base))));
        } else {
            self.series.push(iops);
        }
    }

    fn io_balances(&mut self, class: &str, gb: f64) {
        let burst = self.take("burst");
        if !burst.is_empty() {
            let base = gp2_baseline_iops(gb);
            let label = t!("engine.cloud.rds.series.burst_balance");
            self.assess(
                CloudSeries::new("BurstBalance", &label, CloudUnit::Percent, burst).floor(),
                ThrottleKind::IoCredits,
                0.0,
                message!("engine.cloud.rds.episode.burst"),
                t!("engine.cloud.rds.episode_said.burst"),
                |_, lasted| t!("engine.cloud.rds.detail.burst", lasted = lasted, iops = format::count(base)),
            );
        }

        for (id, metric, label) in [
            ("ebsio", "EBSIOBalance%", key!("engine.cloud.rds.series.ebs_io_balance")),
            ("ebsbytes", "EBSByteBalance%", key!("engine.cloud.rds.series.ebs_throughput_balance")),
        ] {
            let points = self.take(id);
            if points.is_empty() {
                continue;
            }
            self.assess(
                CloudSeries::new(metric, &culprit_model::i18n::t(label, &[]), CloudUnit::Percent, points).floor(),
                ThrottleKind::IoCredits,
                0.0,
                message!("engine.cloud.rds.episode.ebs_burst"),
                t!("engine.cloud.rds.episode_said.ebs_burst"),
                |_, lasted| t!("engine.cloud.rds.detail.ebs_burst", class = class, lasted = lasted),
            );
        }
    }

    fn disk_latency(&mut self) {
        let read = CloudSeries::new(
            "ReadLatency",
            &t!("engine.cloud.rds.series.read_latency"),
            CloudUnit::Ms,
            scale(self.take("rlat"), 1000.0),
        );
        let write = CloudSeries::new(
            "WriteLatency",
            &t!("engine.cloud.rds.series.write_latency"),
            CloudUnit::Ms,
            scale(self.take("wlat"), 1000.0),
        );
        let label = t!("engine.cloud.rds.series.disk_latency");
        if let Some(latency) = max_series("DiskLatency", &label, CloudUnit::Ms, &read, &write) {
            self.assess(
                latency,
                ThrottleKind::DiskLatency,
                20.0,
                message!("engine.cloud.rds.episode.disk_latency"),
                t!("engine.cloud.rds.episode_said.disk_latency"),
                |worst, lasted| {
                    t!("engine.cloud.rds.detail.disk_latency", worst = format::duration(worst), lasted = lasted)
                },
            );
        }
    }

    fn database_load(&mut self, vcpus: Option<f64>) {
        let load = self.take("load");
        if load.is_empty() {
            return;
        }
        let series = CloudSeries::new("DBLoad", &t!("engine.cloud.rds.series.db_load"), CloudUnit::Sessions, load);
        let Some(v) = vcpus else {
            self.gaps.unknown_limit.push(series.label.clone());
            self.series.push(series);
            return;
        };
        self.assess(
            series.limit(v, t!("engine.cloud.rds.limit.vcpus", n = v, count = whole(v))),
            ThrottleKind::Load,
            v * 1.5,
            message!("engine.cloud.rds.episode.load"),
            t!("engine.cloud.rds.episode_said.load"),
            |worst, lasted| {
                t!(
                    "engine.cloud.rds.detail.load",
                    worst = format::digits(format!("{worst:.1}")),
                    n = v,
                    count = whole(v),
                    lasted = lasted,
                )
            },
        );
    }

    fn free_storage(&mut self, gb: f64) {
        let free = self.take("storage");
        if !free.is_empty() && gb <= 0.0 {
            self.gaps.unknown_limit.push(t!("engine.cloud.rds.series.free_storage"));
        } else if !free.is_empty() {
            let floor = gb * 1e9 * 0.05;
            let limit = t!("engine.cloud.rds.limit.free_storage", floor = format::bytes(floor), gb = whole(gb));
            self.assess(
                CloudSeries::new(
                    "FreeStorageSpace",
                    &t!("engine.cloud.rds.series.free_storage"),
                    CloudUnit::Bytes,
                    free,
                )
                .floor()
                .limit(floor, limit),
                ThrottleKind::Storage,
                floor,
                message!("engine.cloud.episode.storage_full"),
                t!("engine.cloud.episode_said.storage_full"),
                |worst, lasted| {
                    t!("engine.cloud.rds.detail.free_storage", worst = format::bytes(worst), lasted = lasted)
                },
            );
        }
    }

    fn memory_and_connections(&mut self) {
        let mem = self.take("mem");
        if !mem.is_empty() {
            let label = t!("engine.cloud.rds.series.freeable_memory");
            self.series.push(CloudSeries::new("FreeableMemory", &label, CloudUnit::Bytes, mem).floor());
        }
        let conns = self.take("conns");
        if !conns.is_empty() {
            let label = t!("engine.cloud.series.connections");
            self.series.push(CloudSeries::new("DatabaseConnections", &label, CloudUnit::Sessions, conns));
        }
    }
}

fn rds_tier(resource: &Resource, burstable: bool, vcpus: Option<f64>) -> Vec<String> {
    let class = resource.class.as_deref().unwrap_or_default();
    let storage = resource.storage_type.as_deref().unwrap_or_default();
    let gb = resource.allocated_gb.unwrap_or(0.0);
    let mut tier = vec![];
    if !class.is_empty() {
        tier.push(match (burstable, vcpus) {
            (true, Some(v)) => t!("engine.cloud.rds.tier.burstable_vcpus", class = class, n = v, count = whole(v)),
            (true, None) => t!("engine.cloud.rds.tier.burstable", class = class),
            (false, Some(v)) => t!("engine.cloud.rds.tier.vcpus", class = class, n = v, count = whole(v)),
            (false, None) => class.to_owned(),
        });
    }
    if !storage.is_empty() {
        let size = (gb > 0.0).then(|| whole(gb));
        tier.push(match (size, resource.iops.filter(|i| *i > 0.0).map(format::count)) {
            (Some(gb), Some(iops)) => {
                t!("engine.cloud.rds.tier.storage_size_iops", storage = storage, gb = gb, iops = iops)
            }
            (Some(gb), None) => t!("engine.cloud.rds.tier.storage_size", storage = storage, gb = gb),
            (None, Some(iops)) => t!("engine.cloud.rds.tier.storage_iops", storage = storage, iops = iops),
            (None, None) => storage.to_owned(),
        });
    }
    tier
}

/// `value` rounded to a whole number, in the current language's digits.
fn whole(value: f64) -> String {
    format::digits(format!("{value:.0}"))
}

fn scale(points: Vec<CloudPoint>, factor: f64) -> Vec<CloudPoint> {
    points.into_iter().map(|p| CloudPoint { value: p.value * factor, ..p }).collect()
}

/// The higher of two series at each time (read or write latency, whichever is worse).
fn max_series(metric: &str, label: &str, unit: CloudUnit, a: &CloudSeries, b: &CloudSeries) -> Option<CloudSeries> {
    let mut points: Vec<CloudPoint> = a.points.clone();
    for p in &b.points {
        match points.iter_mut().find(|x| x.at == p.at) {
            Some(x) => x.value = x.value.max(p.value),
            None => points.push(p.clone()),
        }
    }
    points.sort_by(|x, y| x.at.cmp(&y.at));
    (!points.is_empty()).then(|| CloudSeries::new(metric, label, unit, points))
}
