//! Cloud metrics for a connection, read through the person's own CLI sign-in: Amazon CloudWatch with `aws`, Azure Monitor
//! with `az`. Only metadata and metrics are read (`rds:Describe*`, `cloudwatch:GetMetricData`, Resource Graph,
//! `monitor metrics list`); Culprit stores no cloud credentials. Results are cached next to the connection's reports for
//! a few minutes, so the app, the CLI and agents share one fetch.

pub(crate) mod aws;
pub(crate) mod azure;
#[cfg(test)]
mod tests;

use crate::{CloudConnection, MetricsCache, MetricsProvider};
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::Duration;

use culprit_model::changes::{epoch, short_time};
use culprit_model::cloud::{CloudPoint, CloudProvider, CloudSeries, CloudSignals, ThrottleEpisode, summarize};
pub(crate) use culprit_model::format::iso_from_epoch as iso;
use culprit_model::{
    error::{Error, ErrorCode, Result},
    format,
    i18n::LocalizedText,
    message,
    profile::FlexibleIoMetric,
    t,
};
use serde::{Deserialize, Serialize};

use culprit_model::cloud::aws as aws_cli;

/// Metrics fetched within this long are reused.
const FRESH_SECONDS: f64 = 300.0;
/// What a resource is (class, storage, tier) changes rarely; look it up again after a day.
const RESOLVE_SECONDS: f64 = 86_400.0;
const MIN_WINDOW_SECONDS: f64 = 10.0 * 60.0;
const MAX_WINDOW_SECONDS: f64 = 30.0 * 86_400.0;
/// Resource metadata and measured periods belong to the same cache format.
const ASSESSMENT_VERSION: u8 = 3;
const CLI_TIMEOUT: Duration = Duration::from_secs(25);

/// Where a connection lives in the cloud, from its host name.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Target {
    /// An RDS instance endpoint, or an Aurora cluster endpoint (`reader` for `cluster-ro-`).
    Rds {
        region: String,
        id: String,
        cluster: bool,
        reader: bool,
    },
    AzureSql {
        server: String,
        database: String,
    },
    AzureFlexible {
        service: FlexibleService,
        server: String,
    },
}

/// What Azure calls a flexible server of one engine. The engine's profile supplies it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct FlexibleService {
    pub resource_type: String,
    pub label: String,
    pub io: FlexibleIoMetric,
}

/// The connection's cloud resource, when its host is one Culprit can read metrics for.
pub fn target(info: &CloudConnection) -> Option<Target> {
    let host = info.host.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    let first = labels.first().copied().unwrap_or_default();
    if culprit_model::authentication_endpoint::aws_iam_host_allowed(&host) {
        let region = aws_cli::region_from_host(&host)?;
        let second = labels.get(1).copied().unwrap_or_default();
        if second.starts_with("proxy-") || !valid_rds_id(first) {
            return None;
        }
        let cluster = second.starts_with("cluster-");
        return Some(Target::Rds { region, id: first.to_string(), cluster, reader: second.starts_with("cluster-ro-") });
    }
    if !culprit_model::authentication_endpoint::entra_host_allowed_for_suffixes(&host, info.host_policy.entra_suffixes)
        || !valid_azure_name(first)
    {
        return None;
    }
    let azure = info.host_policy.azure?;
    let server = first.to_string();
    if let Some(io) = azure.flexible_io {
        let resource_type = azure.resource_type.to_ascii_lowercase();
        let service = FlexibleService { resource_type, label: azure.label.to_owned(), io };
        return Some(Target::AzureFlexible { service, server });
    }
    if !azure.resource_type.eq_ignore_ascii_case(azure::SQL_SERVERS) || !host.contains(".database.") {
        return None;
    }
    let database = info.database.clone().filter(|d| valid_azure_database(d))?;
    Some(Target::AzureSql { server, database })
}

fn valid_rds_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 63
        && id.starts_with(|c: char| c.is_ascii_alphabetic())
        && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn valid_azure_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Database names are embedded in a Resource Graph query: letters, digits, `_`, `-` and `.` only.
fn valid_azure_database(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

/// What the cloud says the resource is.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub(crate) struct Resource {
    pub(crate) service: String,
    pub(crate) name: String,
    /// RDS: region and instance id. Azure: the resource id.
    pub(crate) region: Option<String>,
    pub(crate) instance: Option<String>,
    pub(crate) azure_id: Option<String>,
    pub(crate) class: Option<String>,
    pub(crate) storage_type: Option<String>,
    pub(crate) allocated_gb: Option<f64>,
    pub(crate) iops: Option<f64>,
    pub(crate) insights: bool,
    pub(crate) sku: Option<String>,
    pub(crate) sku_tier: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Cache {
    host: String,
    resource: Option<Value>,
    provider: String,
    resolved_at: Option<f64>,
    assessment_version: u8,
    /// Recent fetches at each resolution, assessed for their original period.
    fetches: Vec<Fetch>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Fetch {
    pub(crate) signals: CloudSignals,
    /// The title and the detail of each episode with their recipes. The signals keep only the words, and a shared copy
    /// hides words without a recipe.
    episodes: Vec<[LocalizedText; 2]>,
    pub(crate) at: f64,
    /// The language its words were said in: a fetch in another isn't reused.
    pub(crate) lang: String,
}

impl Fetch {
    pub(crate) fn new(signals: CloudSignals, at: f64, lang: &str) -> Self {
        let words = |episode: &ThrottleEpisode| [&episode.title, &episode.detail].map(|text| text.localized().clone());
        Self { episodes: signals.episodes.iter().map(words).collect(), signals, at, lang: lang.into() }
    }

    fn signals(&self) -> CloudSignals {
        let mut signals = self.signals.clone();
        for (episode, [title, detail]) in signals.episodes.iter_mut().zip(&self.episodes) {
            (episode.title, episode.detail) = (title.into(), detail.into());
        }
        signals
    }
}

fn read_cache(cache: &dyn MetricsCache, host: &str, provider: &str) -> Cache {
    cache
        .read()
        .and_then(|bytes| serde_json::from_slice::<Cache>(&bytes).ok())
        .filter(|cache| {
            cache.assessment_version == ASSESSMENT_VERSION && cache.host == host && cache.provider == provider
        })
        .unwrap_or_else(|| Cache {
            host: host.into(),
            provider: provider.into(),
            assessment_version: ASSESSMENT_VERSION,
            resource: None,
            resolved_at: None,
            fetches: Vec::new(),
        })
}

fn write_cache(store: &dyn MetricsCache, cache: &Cache) {
    match serde_json::to_vec(cache) {
        Ok(bytes) => store.write(&bytes),
        Err(_) => store.encoding_failed(),
    }
}

fn now() -> f64 {
    chrono::Utc::now().timestamp() as f64
}

/// CloudWatch and Azure report `2026-10-11T12:05:00+00:00` or `…Z`; keep one form so series line up.
pub(crate) fn normalize_time(text: &str) -> Option<String> {
    epoch(text).map(iso)
}

/// Closed JSON failure classification that never echoes raw values or input fragments.
pub(crate) fn safe_json_error(error: &serde_json::Error) -> &'static str {
    match error.classify() {
        serde_json::error::Category::Io => "unreadable JSON stream",
        serde_json::error::Category::Syntax => "malformed JSON",
        serde_json::error::Category::Data => "unexpected JSON schema",
        serde_json::error::Category::Eof => "truncated JSON",
    }
}

/// Seconds per point: fine enough to see a 10-minute episode, coarse enough to stay under ~400 points.
pub(crate) fn period_for(span: f64) -> u32 {
    match span {
        s if s <= 3.0 * 3600.0 => 60,
        s if s <= 26.0 * 3600.0 => 300,
        s if s <= 8.0 * 86_400.0 => 1800,
        _ => 3600,
    }
}

/// Endpoints use epoch seconds. Only relative periods such as “last hour” may move within a sample.
#[derive(Clone, Copy, Debug)]
pub struct MetricsRequest {
    pub start: f64,
    pub end: f64,
    pub rolling: bool,
    pub refresh: bool,
}

impl MetricsRequest {
    /// Both cloud adapters query whole seconds. Choose the sampling period, judge
    /// ongoing episodes and match cached results against those same endpoints.
    fn bounded(mut self, now: f64) -> Self {
        self.end = self.end.min(now).floor();
        self.start = self.start.floor().max(self.end - MAX_WINDOW_SECONDS).min(self.end - MIN_WINDOW_SECONDS);
        self
    }

    fn accepts(self, fetch: &Fetch, now: f64) -> bool {
        let signals = &fetch.signals;
        if self.refresh
            || fetch.lang != culprit_model::i18n::current().code
            || !(0.0..FRESH_SECONDS).contains(&(now - fetch.at))
            || !(1..=period_for(self.end - self.start)).contains(&signals.period_seconds)
        {
            return false;
        }
        let (Some(from), Some(to)) = (epoch(&signals.start), epoch(&signals.end)) else { return false };
        // A rolling request must advance both endpoints equally.
        let shift = self.end - to;
        let aligned = shift == 0.0 || self.rolling && (0.0..f64::from(signals.period_seconds)).contains(&shift);
        aligned
            && self.start - from == shift
            && signals
                .episodes
                .iter()
                .all(|episode| !episode.ongoing || episode.covers_period_end(to, signals.period_seconds))
    }
}

/// The cloud's view of `info` between `start` and `end` (epoch seconds), from the cache when it is fresh.
pub(crate) async fn signals(
    provider: &dyn MetricsProvider,
    store: &dyn MetricsCache,
    info: &CloudConnection,
    request: MetricsRequest,
) -> Result<CloudSignals> {
    let now = now();
    let request = request.bounded(now);
    let cache_key = format!("{}:{}/{}", info.cache_engine_label, info.host, info.database.as_deref().unwrap_or(""));
    let mut cache = read_cache(store, &cache_key, provider.name());
    if let Some(fetch) = cache.fetches.iter().find(|fetch| request.accepts(fetch, now)) {
        store.hit();
        return Ok(fetch.signals());
    }
    let resource = match (&cache.resource, cache.resolved_at) {
        (Some(r), Some(at)) if !request.refresh && now - at < RESOLVE_SECONDS => r.clone(),
        _ => {
            let r = timed(provider.resolve(info)).await?;
            cache.resource = Some(r.clone());
            cache.resolved_at = Some(now);
            r
        }
    };
    let signals = timed(provider.read(&resource, request.start, request.end)).await?;
    cache.fetches.retain(|f| f.signals.period_seconds != signals.period_seconds);
    cache.fetches.push(Fetch::new(signals.clone(), now, &culprit_model::i18n::current().code));
    write_cache(store, &cache);
    Ok(signals)
}

/// "last 24 h", or "6 h up to Tue 14:00 UTC" for a period in the past: what a sentence says after "the" (the length is
/// written with an abbreviated unit, which the words around it don't agree with).
fn span_words(start: f64, end: f64) -> String {
    let length = format::duration((end - start) * 1000.0);
    if now() - end < 900.0 {
        t!("engine.cloud.span.recent", length = length)
    } else {
        t!("engine.cloud.span.until", length = length, time = short_time(&iso(end)))
    }
}

async fn timed<T>(work: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(CLI_TIMEOUT, work).await.map_err(|_| {
        Error::new(ErrorCode::Timeout, message!("engine.cloud.timeout"))
            .with_hint(message!("engine.cloud.timeout_hint"))
    })?
}

/// What the cloud answered, by the name its metric was asked with.
pub(crate) type Answers = BTreeMap<String, Answer>;

/// What the cloud answered for one metric.
#[derive(Debug, Default)]
pub(crate) struct Answer {
    pub(crate) points: Vec<CloudPoint>,
    /// The cloud's own word for this metric when its answer isn't complete.
    pub(crate) status: Option<String>,
}

/// The metrics an assessment can't speak for, by the names a person reads.
#[derive(Default)]
pub(crate) struct Gaps {
    /// What the provider itself has to say of metrics it never asked for.
    unasked: Vec<String>,
    empty: Vec<String>,
    incomplete: BTreeMap<String, Vec<String>>,
    unknown_limit: Vec<String>,
}

impl Gaps {
    /// Take in the answer for one metric. `published` says whether the cloud has the metric for this resource; without
    /// that knowledge (`None`) a missing one proves nothing, and only an answer the cloud calls incomplete counts.
    fn check(&mut self, label: String, answer: Option<&Answer>, published: Option<bool>) {
        if published == Some(false) {
            return;
        }
        let labels = match answer {
            Some(Answer { status: Some(status), .. }) => self.incomplete.entry(status.clone()).or_default(),
            Some(answer) if !answer.points.is_empty() => return,
            _ if published.is_none() => return,
            _ => &mut self.empty,
        };
        if !labels.contains(&label) {
            labels.push(label);
        }
    }

    fn is_empty(&self) -> bool {
        self.unasked.is_empty() && self.empty.is_empty() && self.incomplete.is_empty() && self.unknown_limit.is_empty()
    }

    fn notes(self, source: &str) -> Vec<String> {
        let mut notes = self.unasked;
        if !self.empty.is_empty() {
            notes.push(t!("engine.cloud.not_measured", source = source, metrics = format::list(&self.empty)));
        }
        notes.extend(self.incomplete.iter().map(|(status, metrics)| {
            t!("engine.cloud.incomplete", source = source, status = status, metrics = format::list(metrics))
        }));
        if !self.unknown_limit.is_empty() {
            notes.push(t!("engine.cloud.unknown_limit", metrics = format::list(&self.unknown_limit)));
        }
        notes
    }
}

pub(crate) struct CloudAssessment<'a> {
    pub(crate) provider: CloudProvider,
    pub(crate) resource: &'a Resource,
    pub(crate) tier: Vec<String>,
    pub(crate) series: Vec<CloudSeries>,
    pub(crate) episodes: Vec<ThrottleEpisode>,
    pub(crate) notes: Vec<String>,
    pub(crate) gaps: Gaps,
    pub(crate) start: f64,
    pub(crate) end: f64,
    pub(crate) period: u32,
    pub(crate) source: &'a str,
}

pub(crate) fn finish(assessment: CloudAssessment<'_>) -> CloudSignals {
    let CloudAssessment {
        provider,
        resource,
        tier,
        series,
        mut episodes,
        mut notes,
        mut gaps,
        start,
        end,
        period,
        source,
    } = assessment;
    for episode in &mut episodes {
        episode.ongoing = episode.ongoing && episode.covers_period_end(end, period);
    }
    episodes.sort_by(|a, b| a.start.cmp(&b.start));
    let span = span_words(start, end);
    let no_data = series.iter().all(|s| s.points.is_empty());
    if no_data {
        notes.push(t!("engine.cloud.no_points", source = source));
        gaps.empty.clear();
    }
    let summary = if no_data {
        t!("engine.cloud.no_measurements", span = &span)
    } else if episodes.is_empty() && !gaps.is_empty() {
        t!("engine.cloud.none_in_part", span = &span)
    } else {
        summarize(&episodes, &span)
    };
    notes.extend(gaps.notes(source));
    let minutes = format::duration(f64::from(period) * 1000.0);
    notes.push(t!("engine.cloud.resolution", source = source, period = minutes));
    CloudSignals {
        provider,
        service: resource.service.clone(),
        resource: resource.name.clone(),
        tier: (!tier.is_empty()).then(|| tier.join(" · ")),
        start: iso(start),
        end: iso(end),
        period_seconds: period,
        summary,
        series,
        episodes,
        notes,
        fetched_at: iso(now()),
    }
}
