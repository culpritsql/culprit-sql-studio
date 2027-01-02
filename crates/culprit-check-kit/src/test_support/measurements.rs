//! A scan without one of its measurements. A rule that reads a value as zero when nobody measured it gives itself away.

use std::collections::BTreeMap;

use culprit_model::{
    Coverage, SnapshotBase, SnapshotBaseFields, SourceState, catalog::Setting, coverage::sources, resources::signal_id,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;

use super::FixtureScan;
use crate::evidence::requirements::{EvidencePolicy, Observation, QueryMeasure, Requirement, RoomForRequests};

/// What keeps a check quiet when it is known. Without it the check may show the problem, but only as Low: since when the
/// counters count, that an index is too new to have been read, that only a foreign table lacks its part of
/// one, and that sessions are long although many of them start. So may a check that lost a setting, because a setting says
/// how much this server tolerates.
pub(super) const MAY_SHOW_AS_LOW: [&str; 7] = [
    "pressure.signals[].counted_from",
    // It dates the wait totals of its server.
    "the signal threadpool-wait-ms",
    "deadlocks.counted_since",
    "indexes[].created_at_latest",
    "indexes[].missing_parts",
    "indexes[].missing_parts.foreign",
    "the signal session-length",
];

/// What a scan lost, when that is a setting.
pub(super) const SETTING: &str = "the setting ";

/// Says which file it is, or which statement and not all of them together. Without it the finding is about another one.
const PARTS_OF_A_NAME: [&str; 2] = ["pressure.files[].stats_reset", "workload.contributors.growing[].statement"];

/// Whether [`FixtureScan::without_each_measurement`] loses all evidence that a check requires. What an owner hands to
/// its check beside the shared rows stays whole, and so does a value that every shared row must have.
pub fn is_blanked(requires: &[Requirement<'_>]) -> bool {
    requires.iter().all(|requirement| match requirement {
        Requirement::Query(measure) => !matches!(
            measure,
            QueryMeasure::InternalRetries | QueryMeasure::FamiliesOrPlanCache | QueryMeasure::ParameterSpread
        ),
        Requirement::Observed(observation, _) => {
            matches!(observation, Observation::SyncStatsWaits | Observation::RequestCounts)
        }
        Requirement::Pressure { .. }
        | Requirement::TimeAtLimits
        | Requirement::CurrentDatabaseQueue(_)
        | Requirement::WholeServer(_)
        | Requirement::RoomForRequests
        | Requirement::Replicas
        | Requirement::Tables(_)
        | Requirement::IndexCatalog
        | Requirement::IndexHistory
        | Requirement::UnreadIndexes
        | Requirement::UnreadIndexSizes
        | Requirement::TimeOfFullReads
        | Requirement::ForeignKeys
        | Requirement::Statistics
        | Requirement::Settings
        | Requirement::SettingsGroup(_)
        | Requirement::Deadlocks => true,
        Requirement::Source(name) => *name == sources::SETTINGS,
        Requirement::Separate(questions) => is_blanked(questions),
        Requirement::Additional(_)
        | Requirement::RepeatedWaits
        | Requirement::SampledHours
        | Requirement::Posture(_)
        | Requirement::ConfigurationApplicability
        | Requirement::Unknown
        | Requirement::Incomplete(_) => false,
    })
}

/// The signals that an engine with this policy has to read before a check can say that it found nothing.
pub fn signals_asked<'a>(requires: &[Requirement<'a>], policy: &EvidencePolicy) -> Vec<&'a str> {
    let asked = |requirement: &Requirement<'a>| match requirement {
        Requirement::CurrentDatabaseQueue(key) | Requirement::Pressure { signal: Some(key), .. } => vec![*key],
        Requirement::WholeServer(keys) => keys.to_vec(),
        Requirement::RoomForRequests => match policy.room_for_requests {
            Some(RoomForRequests::Queue { waiting, waited }) => vec![waiting, waited],
            Some(RoomForRequests::MostConnections) => vec![signal_id::CONNECTIONS, signal_id::MAX_USED_CONNECTIONS],
            Some(RoomForRequests::ConnectionsNow { .. }) => vec![signal_id::CONNECTIONS],
            None => Vec::new(),
        },
        Requirement::Separate(questions) => signals_asked(questions, policy),
        _ => Vec::new(),
    };
    requires.iter().flat_map(asked).collect()
}

/// Every place in a scan, by a path that is the same for all rows of a list and all operators of a plan.
pub type Places = BTreeMap<String, Vec<String>>;

pub fn places(value: &Value) -> Places {
    let mut places = Places::new();
    find(value, "", "", &mut places);
    places
}

fn find(value: &Value, at: &str, path: &str, places: &mut Places) {
    match value {
        Value::Null => return,
        Value::Object(fields) => {
            for (name, value) in fields {
                let at = format!("{at}/{}", name.replace('~', "~0").replace('/', "~1"));
                find(value, &at, &format!("{path}.{name}"), places);
            }
        }
        Value::Array(rows) => {
            let path = path.strip_suffix(".children").map_or_else(|| format!("{path}[]"), str::to_owned);
            for (index, row) in rows.iter().enumerate() {
                find(row, &format!("{at}/{index}"), &path, places);
            }
        }
        _ => {}
    }
    places.entry(path.to_owned()).or_default().push(at.to_owned());
}

/// A number, a time, a yes-or-no, or a whole row or section that holds some.
pub fn is_measured(path: &str, value: &Value) -> bool {
    let of_a_plan = path.contains(".plan.") || path.ends_with(".plan");
    match value {
        Value::Null => false,
        Value::Number(_) | Value::Bool(_) => true,
        Value::String(text) => text.len() >= 20 && text.as_bytes()[10] == b'T' && text.ends_with('Z'),
        Value::Object(_) | Value::Array(_) => !path.is_empty() && !of_a_plan,
    }
}

/// The sections of a scan that hold measurements.
macro_rules! sections {
    ($with:ident) => {
        $with!(
            workload,
            tables,
            indexes,
            foreign_keys,
            statistics,
            constraints,
            histograms,
            missing_indexes,
            settings,
            waits,
            resources,
            pressure,
            query_families,
            deadlocks
        )
    };
}

/// `value` once without each thing it measured, in every row that has it. A value that can't say "unknown" is skipped.
fn without_each<T: Serialize + DeserializeOwned>(value: &T) -> impl Iterator<Item = (String, T)> {
    let whole = serde_json::to_value(value).unwrap();
    let measured: Vec<_> =
        places(&whole).into_iter().filter(|(path, at)| is_measured(path, whole.pointer(&at[0]).unwrap())).collect();
    measured.into_iter().filter_map(move |(path, places)| {
        let mut less = whole.clone();
        for place in &places {
            // What lies inside something that was already blanked is gone with it.
            if let Some(value) = less.pointer_mut(place) {
                *value = Value::Null;
            }
        }
        Some((path, serde_json::from_value(less).ok()?))
    })
}

/// JSON doesn't give this value back, because a number in it isn't one (NaN) or has no end. Nothing in it can be blanked.
fn is_unwritable<T: Serialize + DeserializeOwned>(value: &T) -> bool {
    serde_json::from_value::<T>(serde_json::to_value(value).unwrap()).is_err()
}

impl FixtureScan {
    /// The sections that [`Self::without_each_measurement`] leaves whole because no report could hold them. A provider can
    /// still hand such a number to a check, so a test may try one, and then there is no scan with less evidence.
    pub(super) fn unwritable_sections(&self) -> Vec<&'static str> {
        let fields = self.base().fields();
        let mut unwritable = Vec::new();
        macro_rules! look_at {
            ($($section:ident),*) => {$(
                if is_unwritable(&fields.$section) {
                    unwritable.push(stringify!($section));
                }
            )*};
        }
        sections!(look_at);
        unwritable
    }

    /// This scan once without each thing its shared rows measured, and the name of what is gone.
    pub(super) fn without_each_measurement(&self) -> Vec<(String, Self)> {
        let with = |fields| self.with_base(SnapshotBase::assemble(fields, Coverage::default()).unwrap());
        let mut scans = Vec::new();
        macro_rules! blank {
            ($($section:ident),*) => {$(
                for (path, less) in without_each(&self.base().fields().$section) {
                    let fields = SnapshotBaseFields { $section: less, ..self.base().fields().clone() };
                    scans.push((format!("{}{path}", stringify!($section)), with(fields)));
                }
            )*};
        }
        sections!(blank);
        scans.retain(|(lost, _)| !PARTS_OF_A_NAME.contains(&lost.as_str()));
        // A signal has no value to lose: nobody measured it when its row is missing.
        let signals = self.base().fields().pressure.iter().flat_map(|pressure| &pressure.signals);
        scans.extend(signals.enumerate().map(|(at, signal)| {
            let mut fields = self.base().fields().clone();
            fields.pressure.as_mut().unwrap().signals.remove(at);
            (format!("the signal {}", signal.key), with(fields))
        }));
        // Nor has a setting. Its source says so when it didn't give a row, or gave none.
        let without_settings = |settings: Vec<Setting>, state| {
            let mut fields = self.base().fields().clone();
            fields.settings = settings;
            fields
                .sources
                .iter_mut()
                .filter(|read| read.source == sources::SETTINGS)
                .for_each(|read| read.state = state);
            with(fields)
        };
        let settings = &self.base().fields().settings;
        // Two rows that contradict each other are lost together. One of them alone would settle what the scan left open.
        let is_same = |one: &Setting, other: &Setting| one.name == other.name && one.scope == other.scope;
        let first_rows =
            settings.iter().enumerate().filter(|(at, row)| !settings[..*at].iter().any(|r| is_same(r, row)));
        scans.extend(first_rows.map(|(_, setting)| {
            let others = settings.iter().filter(|row| !is_same(row, setting)).cloned().collect();
            (format!("{SETTING}{}", setting.name), without_settings(others, SourceState::Partial))
        }));
        if settings.len() > 1 {
            scans.push((format!("{SETTING}and any other"), without_settings(Vec::new(), SourceState::Unavailable)));
        }
        scans
    }
}
