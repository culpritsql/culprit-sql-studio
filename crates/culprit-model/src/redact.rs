//! Portable keyless redaction and sensitive-identity traversal for model values.
//!
//! Workspace ingress uses these visitors to stamp domain-separated HMAC tokens once at entry;
//! model redaction applies pre-stamped lookups without hashing sensitive labels.

use std::collections::BTreeMap;

use crate::Result;
use crate::error_detail::CollectionStop;
use crate::i18n::{LocalizedText, Message, MessageValue};
use crate::identity::{
    BaselineReference, DatabaseIdentity, DatabaseLocation, NativeIdentity, ScanReference, SharedResourceIdentity,
};
use crate::native_counters::NativeCounterSet;
use crate::redaction_token::{REDACTED_PLACEHOLDER, RedactionStamps, RedactionToken, SensitiveKind, StampLookup};
use crate::replication::NativeReplicationSample;
use crate::resources::ResourceMetricSample;
use crate::time::{MeasurementContext, MeasurementSource, ResetMarker};

/// Canonical endpoint string shared by ingress stamping and sharing redaction.
pub fn canonical_server_endpoint(host: &str, port: u16) -> String {
    let canonical = host.trim().trim_end_matches('.').to_ascii_lowercase();
    format!("{canonical}:{port}")
}

/// Keep stamped database equality without retaining names, endpoints or file paths.
pub fn redact_identity(identity: &mut DatabaseIdentity) {
    redact_identity_with(identity, &StampLookup::unstamped());
}

pub fn redact_identity_with(identity: &mut DatabaseIdentity, lookup: &StampLookup<'_>) {
    identity.database = lookup.mask(SensitiveKind::DatabaseName, &identity.database);
    match &mut identity.location {
        DatabaseLocation::Server { host, port, instance } => {
            if !host.trim().is_empty() {
                *host = if lookup.is_already_shared() && *port == 1 && RedactionToken::parse(host).is_ok() {
                    host.clone()
                } else {
                    lookup.mask(SensitiveKind::HostEndpoint, &canonical_server_endpoint(host, *port))
                };
            }
            if *port != 0 {
                *port = 1;
            }
            *instance = instance.as_deref().map(|value| lookup.mask(SensitiveKind::Node, value));
        }
        DatabaseLocation::Socket { directory, port } => {
            if !directory.is_empty() {
                *directory = if lookup.is_already_shared() && *port == 1 && RedactionToken::parse(directory).is_ok() {
                    directory.clone()
                } else {
                    lookup.mask(SensitiveKind::SocketEndpoint, &format!("{directory}:{port}"))
                };
            }
            if *port != 0 {
                *port = 1;
            }
        }
        DatabaseLocation::File { path } if !path.is_empty() => *path = lookup.mask(SensitiveKind::FilePath, path),
        _ => {}
    }
    identity.incarnation = identity.incarnation.as_deref().map(|value| lookup.mask(SensitiveKind::Incarnation, value));
}

pub fn visit_identity(identity: &DatabaseIdentity, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit(SensitiveKind::DatabaseName, &identity.database);
    match &identity.location {
        DatabaseLocation::Server { host, port, instance } => {
            if !host.trim().is_empty() {
                visit(SensitiveKind::HostEndpoint, &canonical_server_endpoint(host, *port));
            }
            if let Some(instance) = instance {
                visit(SensitiveKind::Node, instance);
            }
        }
        DatabaseLocation::Socket { directory, port } => {
            if !directory.is_empty() {
                visit(SensitiveKind::SocketEndpoint, &format!("{directory}:{port}"));
            }
        }
        DatabaseLocation::File { path } if !path.is_empty() => visit(SensitiveKind::FilePath, path),
        _ => {}
    }
    if let Some(incarnation) = &identity.incarnation {
        visit(SensitiveKind::Incarnation, incarnation);
    }
}

/// Keep a shared resource's kind and equality relationships without publishing its physical native identity.
pub fn redact_resource_identity(identity: &mut SharedResourceIdentity, lookup: &StampLookup<'_>) {
    for native in [&mut identity.namespace, &mut identity.native] {
        redact_native_identity(native, lookup);
    }
}

pub fn visit_resource_identity(identity: &SharedResourceIdentity, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit_native_identity(&identity.namespace, visit);
    visit_native_identity(&identity.native, visit);
}

/// Keep equality and repeat-sharing stability without publishing a physical source's native identity.
pub fn redact_native_identity(identity: &mut NativeIdentity, lookup: &StampLookup<'_>) {
    identity.id = lookup.mask(SensitiveKind::NativeIdentity, &identity.id);
    redact_native_qualifiers(identity, lookup);
}

pub fn visit_native_identity(identity: &NativeIdentity, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit(SensitiveKind::NativeIdentity, &identity.id);
    visit_native_qualifiers(identity, visit);
}

pub fn redact_native_qualifiers(identity: &mut NativeIdentity, lookup: &StampLookup<'_>) {
    for value in identity.qualifiers.values_mut() {
        *value = lookup.mask(SensitiveKind::NativeQualifierValue, value);
    }
}

pub fn visit_native_qualifiers(identity: &NativeIdentity, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    for value in identity.qualifiers.values() {
        visit(SensitiveKind::NativeQualifierValue, value);
    }
}

pub fn redact_measurement(measurement: &mut MeasurementContext) {
    redact_measurement_with(measurement, &StampLookup::unstamped());
}

pub fn redact_measurement_with(measurement: &mut MeasurementContext, lookup: &StampLookup<'_>) {
    redact_identity_with(&mut measurement.database, lookup);
    if let Some(population) = &mut measurement.population {
        redact_native_identity(population, lookup);
    }
    if let MeasurementSource::Named(source) = &mut measurement.source {
        *source = redact_scope(source, lookup);
    }
}

pub fn visit_measurement(measurement: &MeasurementContext, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit_identity(&measurement.database, visit);
    if let Some(population) = &measurement.population {
        visit_native_identity(population, visit);
    }
    if let MeasurementSource::Named(source) = &measurement.source {
        visit_scope(source, visit);
    }
}

/// Native scope labels retain node/role visibility without publishing physical UUIDs or catalog role ids.
pub fn redact_scope(text: &str, lookup: &StampLookup<'_>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((at, label)) = ["node ", "role "]
        .into_iter()
        .filter_map(|label| rest.find(label).map(|at| (at, label)))
        .min_by_key(|(at, _)| *at)
    {
        out.push_str(&rest[..at + label.len()]);
        let boundary = rest[..at].chars().next_back().is_none_or(|c| !c.is_alphanumeric() && c != '_');
        rest = &rest[at + label.len()..];
        let end = rest
            .bytes()
            .take_while(|b| if label == "node " { b.is_ascii_hexdigit() || *b == b'-' } else { b.is_ascii_digit() })
            .count();
        let value = &rest[..end];
        let valid = boundary && if label == "node " { value.replace('-', "").len() == 32 } else { !value.is_empty() };
        if valid {
            out.push_str(&if label == "node " {
                lookup.mask(SensitiveKind::Node, value)
            } else {
                REDACTED_PLACEHOLDER.into()
            });
        } else {
            out.push_str(value);
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

pub fn visit_scope(text: &str, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    let mut rest = text;
    while let Some((at, label)) = ["node ", "role "]
        .into_iter()
        .filter_map(|label| rest.find(label).map(|at| (at, label)))
        .min_by_key(|(at, _)| *at)
    {
        let boundary = rest[..at].chars().next_back().is_none_or(|c| !c.is_alphanumeric() && c != '_');
        rest = &rest[at + label.len()..];
        let end = rest
            .bytes()
            .take_while(|b| if label == "node " { b.is_ascii_hexdigit() || *b == b'-' } else { b.is_ascii_digit() })
            .count();
        let value = &rest[..end];
        if boundary && label == "node " && value.replace('-', "").len() == 32 {
            visit(SensitiveKind::Node, value);
        }
        rest = &rest[end..];
    }
}

/// Closed allow-list of separators permitted on `Message::Sequence` across redaction boundaries.
pub fn is_allowed_sequence_separator(separator: &str) -> bool {
    matches!(separator, "" | " " | ", " | "\n" | " · ")
}

/// Maximum total ASCII digits accepted in [`is_valid_digits`] (matches `u128::MAX` width).
pub const MAX_VALID_DIGITS: usize = 39;

/// True when `raw` is a canonical bounded ASCII signed integer or decimal (`^-?[0-9]+(\.[0-9]+)?$`, <= 39 digits).
pub fn is_valid_digits(raw: &str) -> bool {
    if raw.len() > MAX_VALID_DIGITS + 2 {
        return false;
    }
    let body = raw.strip_prefix('-').unwrap_or(raw);
    if body.is_empty() {
        return false;
    }
    match body.split_once('.') {
        Some((whole, frac)) => {
            !whole.is_empty()
                && !frac.is_empty()
                && whole.len().saturating_add(frac.len()) <= MAX_VALID_DIGITS
                && whole.bytes().all(|b| b.is_ascii_digit())
                && frac.bytes().all(|b| b.is_ascii_digit())
        }
        None => body.len() <= MAX_VALID_DIGITS && body.bytes().all(|b| b.is_ascii_digit()),
    }
}

fn parse_ascii_u16(bytes: &[u8]) -> Option<u16> {
    if bytes.is_empty() {
        return None;
    }
    let mut value = 0u16;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u16::from(b - b'0'))?;
    }
    Some(value)
}

fn days_in_month(year: u16, month: u16) -> u16 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// True when calendar/clock components represent a real date and time (supporting leap second `60`).
pub fn is_valid_calendar_clock(year: u16, month: u16, day: u16, hour: u16, minute: u16, second: u16) -> bool {
    (1..=12).contains(&month)
        && (1..=days_in_month(year, month)).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 60
}

/// True when `raw` is a validated ISO-8601 / RFC-3339 or SQL offset-free timestamp (`YYYY-MM-DD[T ]HH:MM:SS[.f{1..=9}][Z|±HH:MM]`).
pub fn is_valid_timestamp(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if !(19..=35).contains(&bytes.len()) {
        return false;
    }
    if !(bytes[4] == b'-'
        && bytes[7] == b'-'
        && matches!(bytes[10], b'T' | b' ')
        && bytes[13] == b':'
        && bytes[16] == b':')
    {
        return false;
    }
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        parse_ascii_u16(&bytes[0..4]),
        parse_ascii_u16(&bytes[5..7]),
        parse_ascii_u16(&bytes[8..10]),
        parse_ascii_u16(&bytes[11..13]),
        parse_ascii_u16(&bytes[14..16]),
        parse_ascii_u16(&bytes[17..19]),
    ) else {
        return false;
    };
    if !is_valid_calendar_clock(year, month, day, hour, minute, second) {
        return false;
    }
    let mut rest = &bytes[19..];
    if let Some(after_dot) = rest.strip_prefix(b".") {
        let frac = after_dot.iter().take_while(|b| b.is_ascii_digit()).count();
        if !(1..=9).contains(&frac) {
            return false;
        }
        rest = &after_dot[frac..];
    }
    if rest.is_empty() || rest == b"Z" {
        return true;
    }
    if rest.len() == 6 && matches!(rest[0], b'+' | b'-') && rest[3] == b':' {
        if let (Some(tz_hour), Some(tz_minute)) = (parse_ascii_u16(&rest[1..3]), parse_ascii_u16(&rest[4..6])) {
            return tz_hour <= 23 && tz_minute <= 59;
        }
    }
    false
}

/// Shared recursive message redaction walker used by snapshot redaction (`redact_scoped_message`)
/// and presentation masking (`mask_message`), ensuring every entry enforces the same rules at every depth:
/// - Unregistered catalog keys become `Message::Text { text: REDACTED_PLACEHOLDER }`.
/// - Disallowed sequence separators become `" "`.
/// - `MessageValue::Keyword` clamps to `"other"` unless listed in the catalog key's declared `select` branches.
/// - Every non-empty uncataloged `Message::Text` leaf at any depth (direct, in `Sequence`, in `MessageValue::Message`,
///   or via `LocalizedText::raw`) is withheld to [`REDACTED_PLACEHOLDER`].
/// - `MessageValue::EngineError` is withheld to [`REDACTED_PLACEHOLDER`].
/// - `MessageValue::Digits` and `MessageValue::DateSpan` are strictly validated and replaced with
///   [`REDACTED_PLACEHOLDER`] when invalid.
/// - Non-empty `MessageValue::Text` arguments are masked through `mask_arg(arg_name, text)`.
pub fn redact_message_with(message: &mut Message, mask_arg: &mut dyn FnMut(&str, &str) -> String) {
    use crate::i18n::MessageLeafMut;
    message.redact_leaves_mut(REDACTED_PLACEHOLDER, &mut |leaf| match leaf {
        MessageLeafMut::Text(text) => {
            if !text.is_empty() {
                *text = REDACTED_PLACEHOLDER.into();
            }
        }
        MessageLeafMut::Argument(name, MessageValue::Text(text)) => {
            if !text.is_empty() {
                *text = mask_arg(name, text);
            }
        }
        MessageLeafMut::Argument(_, value) => redact_recorded_value(value, &|_| REDACTED_PLACEHOLDER.into()),
    });
}

/// Retained observation labels carry private scope identifiers separately from translated words.
///
/// Uses [`redact_message_with`] so uncataloged text leaves at any depth and non-empty `MessageValue::Text`
/// arguments are withheld by default (`node` via `SensitiveKind::Node`, every other text argument with
/// [`REDACTED_PLACEHOLDER`]); closed static strings must be carried as validated [`MessageValue::Keyword`]
/// select branches.
pub fn redact_scoped_message(message: &mut Message, lookup: &StampLookup<'_>) {
    redact_message_with(message, &mut |name, text| {
        if name == "node" { lookup.mask(SensitiveKind::Node, text) } else { REDACTED_PLACEHOLDER.into() }
    });
}

/// Redact a recorded catalog message by each argument's declared kind: unregistered catalog keys
/// become `[redacted]`, arbitrary separators are replaced, keywords are clamped to declared select
/// branches, engine error text is withheld, text arguments pass through `redact_text`, nested
/// messages recurse, and validated measurements are kept.
pub fn redact_recorded_message(message: &mut Message, redact_text: &impl Fn(&str) -> String) {
    use crate::i18n::MessageLeafMut;
    message.redact_leaves_mut(REDACTED_PLACEHOLDER, &mut |leaf| match leaf {
        MessageLeafMut::Text(text) => *text = redact_text(text),
        MessageLeafMut::Argument(_, value) => redact_recorded_value(value, redact_text),
    });
}

/// Redact one recorded message argument value by its declared kind.
pub fn redact_recorded_value(value: &mut MessageValue, redact_text: &impl Fn(&str) -> String) {
    match value {
        MessageValue::EngineError(text) => *text = REDACTED_PLACEHOLDER.into(),
        MessageValue::Text(text) => *text = redact_text(text),
        MessageValue::Timestamp(text) => {
            if !is_valid_timestamp(text) {
                *text = REDACTED_PLACEHOLDER.into();
            }
        }
        MessageValue::DateSpan { from, to } => {
            if !is_valid_timestamp(from) {
                *from = REDACTED_PLACEHOLDER.into();
            }
            if !is_valid_timestamp(to) {
                *to = REDACTED_PLACEHOLDER.into();
            }
        }
        MessageValue::Digits(text) => {
            if !is_valid_digits(text) {
                *text = REDACTED_PLACEHOLDER.into();
            }
        }
        MessageValue::Keyword(kw) => kw.clamp_to_other(),
        MessageValue::Message(nested) => redact_recorded_message(nested, redact_text),
        MessageValue::Number(_)
        | MessageValue::Count(_)
        | MessageValue::Duration(_)
        | MessageValue::Bytes(_)
        | MessageValue::Percent(_) => {}
    }
}

pub fn visit_scoped_message(message: &Message, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    use crate::i18n::MessageLeaf;
    message.visit_leaves(&mut |leaf| match leaf {
        MessageLeaf::Text(text) => visit_scope(text, visit),
        MessageLeaf::Argument(name, value) => match value {
            MessageValue::Text(text) if name == "node" && !text.is_empty() => {
                visit(SensitiveKind::Node, text);
            }
            MessageValue::Text(_)
            | MessageValue::EngineError(_)
            | MessageValue::Keyword(_)
            | MessageValue::Number(_)
            | MessageValue::Count(_)
            | MessageValue::Duration(_)
            | MessageValue::Bytes(_)
            | MessageValue::Percent(_)
            | MessageValue::Digits(_)
            | MessageValue::Timestamp(_)
            | MessageValue::DateSpan { .. }
            | MessageValue::Message(_) => {}
        },
    });
}

pub fn visit_localized_text(text: &LocalizedText, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit_scoped_message(&text.message(), visit);
}

pub fn visit_if_path(value: &str, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    if value.contains(['/', '\\']) {
        visit(SensitiveKind::FilePath, value);
    }
}

pub fn redact_reference(reference: &mut ScanReference, lookup: &StampLookup<'_>) {
    reference.id = reference.id.as_deref().map(|value| lookup.mask(SensitiveKind::ScanId, value));
    if let Some(database) = &mut reference.database {
        redact_identity_with(database, lookup);
    }
}

pub fn visit_reference(reference: &ScanReference, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    if let Some(id) = &reference.id {
        visit(SensitiveKind::ScanId, id);
    }
    if let Some(database) = &reference.database {
        visit_identity(database, visit);
    }
}

pub fn redact_baseline(reference: &mut BaselineReference) {
    let stamps = reference.redaction_stamps.take().unwrap_or_default();
    let lookup = stamps.lookup();
    redact_baseline_with(reference, &lookup);
}

pub fn redact_baseline_with(reference: &mut BaselineReference, lookup: &StampLookup<'_>) {
    let own = reference.redaction_stamps.take();
    if let Some(stamps) = &own {
        let own_lookup = stamps.lookup();
        redact_reference(&mut reference.scan, &own_lookup);
        if let Some(measurement) = &mut reference.measurement {
            redact_measurement_with(measurement, &own_lookup);
        }
    } else {
        redact_reference(&mut reference.scan, lookup);
        if let Some(measurement) = &mut reference.measurement {
            redact_measurement_with(measurement, lookup);
        }
    }
    reference.redaction_stamps = Some(RedactionStamps::shared());
}

/// Visit every sensitive identity carried by a baseline reference.
pub fn visit_baseline_sensitive(reference: &BaselineReference, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit_reference(&reference.scan, visit);
    if let Some(measurement) = &reference.measurement {
        visit_measurement(measurement, visit);
    }
}

/// Canonical machine keys that describe public database-resource dimensions.
/// CPU and memory each also have a separately scoped server value; a public schema name grants neither scope nor
/// ownership.
pub fn is_public_resource_metric_key(key: &str) -> bool {
    matches!(
        key,
        "cpu" | "data-io" | "log-write" | "memory" | "workers" | "sessions" | "xtp-storage" | "dtu-limit" | "cpu-limit"
    )
}

pub fn redact_resource_measurement_fields(
    replica_id: &mut Option<String>,
    metrics: &mut [ResourceMetricSample],
    lookup: &StampLookup<'_>,
) {
    *replica_id = replica_id.as_deref().map(|value| lookup.mask(SensitiveKind::Replica, value));
    for metric in metrics {
        if !is_public_resource_metric_key(&metric.key) {
            metric.key = lookup.mask(SensitiveKind::MetricName, &metric.key);
        }
    }
}

pub fn visit_resource_measurement_fields(
    replica_id: Option<&str>,
    metrics: &[ResourceMetricSample],
    visit: &mut dyn FnMut(SensitiveKind, &str),
) {
    if let Some(replica_id) = replica_id {
        visit(SensitiveKind::Replica, replica_id);
    }
    for metric in metrics {
        visit(SensitiveKind::MetricName, &metric.key);
    }
}

/// Retain counter relationships through sharing without exposing native object/instance or arbitrary properties.
pub fn redact_resource_counters(
    mut samples: Vec<NativeCounterSet>,
    withheld_property: &str,
    validate_withheld: impl Fn(&NativeCounterSet) -> Result<bool>,
    lookup: &StampLookup<'_>,
) -> Result<Vec<NativeCounterSet>> {
    if samples.iter().any(|sample| !sample.is_valid()) {
        return Err(CollectionStop::InvalidPage.error());
    }
    for sample in &mut samples {
        let already_withheld = sample.properties.get(withheld_property).is_some_and(|value| value == "true");
        let matched = validate_withheld(sample)?;
        let withheld = already_withheld || matched;
        redact_native_identity(&mut sample.identity, lookup);
        sample.identity.qualifiers = sample
            .identity
            .qualifiers
            .iter()
            .map(|(key, value)| (lookup.mask(SensitiveKind::NativeQualifierKey, key), value.clone()))
            .collect();
        for ratio in &mut sample.ratios {
            ratio.numerator = ratio.numerator.as_deref().map(|value| lookup.mask(SensitiveKind::CounterKey, value));
            ratio.base = ratio.base.as_deref().map(|value| lookup.mask(SensitiveKind::CounterKey, value));
        }
        for counter in &mut sample.counters {
            counter.key = lookup.mask(SensitiveKind::CounterKey, &counter.key);
            counter.native_object = lookup.mask(SensitiveKind::CounterObject, &counter.native_object);
            counter.native_name = lookup.mask(SensitiveKind::CounterName, &counter.native_name);
            counter.native_instance =
                counter.native_instance.as_deref().map(|value| lookup.mask(SensitiveKind::CounterInstance, value));
            if let Some(value) = &mut counter.native_type
                && value.parse::<i32>().ok().is_none_or(|code| code.to_string() != *value)
            {
                *value = lookup.mask(SensitiveKind::CounterType, value);
            }
            if let ResetMarker::Generation(value) = &mut counter.reset {
                *value = lookup.mask(SensitiveKind::ResetGeneration, value);
            }
        }
        for gap in &mut sample.ratio_gaps {
            gap.key = lookup.mask(SensitiveKind::CounterKey, &gap.key);
            gap.native_object = lookup.mask(SensitiveKind::CounterObject, &gap.native_object);
            gap.native_name = lookup.mask(SensitiveKind::CounterName, &gap.native_name);
            gap.native_instance =
                gap.native_instance.as_deref().map(|value| lookup.mask(SensitiveKind::CounterInstance, value));
        }
        let mut properties = BTreeMap::new();
        for (key, value) in std::mem::take(&mut sample.properties) {
            if key == withheld_property {
                continue;
            }
            if properties
                .insert(
                    lookup.mask(SensitiveKind::PropertyKey, &key),
                    lookup.mask(SensitiveKind::PropertyValue, &value),
                )
                .is_some()
            {
                return Err(CollectionStop::InvalidPage.error());
            }
        }
        if withheld {
            properties.insert(withheld_property.into(), "true".into());
        }
        sample.properties = properties;
    }
    samples.iter().all(NativeCounterSet::is_valid).then_some(samples).ok_or_else(|| CollectionStop::InvalidPage.error())
}

pub fn visit_resource_counter_set(sample: &NativeCounterSet, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit_native_identity(&sample.identity, visit);
    for key in sample.identity.qualifiers.keys() {
        visit(SensitiveKind::NativeQualifierKey, key);
    }
    for ratio in &sample.ratios {
        if let Some(numerator) = &ratio.numerator {
            visit(SensitiveKind::CounterKey, numerator);
        }
        if let Some(base) = &ratio.base {
            visit(SensitiveKind::CounterKey, base);
        }
    }
    for counter in &sample.counters {
        visit(SensitiveKind::CounterKey, &counter.key);
        visit(SensitiveKind::CounterObject, &counter.native_object);
        visit(SensitiveKind::CounterName, &counter.native_name);
        if let Some(instance) = &counter.native_instance {
            visit(SensitiveKind::CounterInstance, instance);
        }
        if let Some(native_type) = &counter.native_type {
            visit(SensitiveKind::CounterType, native_type);
        }
        if let ResetMarker::Generation(generation) = &counter.reset {
            visit(SensitiveKind::ResetGeneration, generation);
        }
    }
    for gap in &sample.ratio_gaps {
        visit(SensitiveKind::CounterKey, &gap.key);
        visit(SensitiveKind::CounterObject, &gap.native_object);
        visit(SensitiveKind::CounterName, &gap.native_name);
        if let Some(instance) = &gap.native_instance {
            visit(SensitiveKind::CounterInstance, instance);
        }
    }
    for (key, value) in &sample.properties {
        visit(SensitiveKind::PropertyKey, key);
        visit(SensitiveKind::PropertyValue, value);
    }
}

/// Sensitive domain classification for native replication sample identity qualifiers.
pub fn replication_qualifier_kind(row_kind: Option<&str>, key: &str) -> SensitiveKind {
    match key {
        "native_id" if row_kind == Some("sender") => SensitiveKind::SessionId,
        "native_id" if row_kind == Some("slot") => SensitiveKind::ReplicationSlot,
        "backend_start" => SensitiveKind::SessionGeneration,
        _ => SensitiveKind::NativeQualifierValue,
    }
}

/// Sensitive domain classification for native replication sample property values.
pub fn replication_property_value_kind(row_kind: Option<&str>, name: &str) -> SensitiveKind {
    match name {
        "slot_name" => SensitiveKind::ReplicationSlot,
        "name" if row_kind == Some("slot") => SensitiveKind::ReplicationSlot,
        "active_pid" => SensitiveKind::SessionId,
        _ => SensitiveKind::PropertyValue,
    }
}

pub fn redact_native_replication_sample(sample: &mut NativeReplicationSample, lookup: &StampLookup<'_>) -> Result<()> {
    let row_kind = sample.measurements.properties.get("kind").cloned();
    sample.measurements.identity.id = lookup.mask(SensitiveKind::NativeIdentity, &sample.measurements.identity.id);
    for (key, value) in &mut sample.measurements.identity.qualifiers {
        *value = lookup.mask(replication_qualifier_kind(row_kind.as_deref(), key), value);
    }
    redact_replication_properties(&mut sample.measurements.properties, row_kind.as_deref(), lookup);
    for counter in &mut sample.measurements.counters {
        // Names identify native counter schemas; instances and reset generations can identify physical owners.
        if !schema_name(&counter.key) {
            counter.key = lookup.mask(SensitiveKind::CounterKey, &counter.key);
        }
        if !schema_name(&counter.native_object) {
            counter.native_object = lookup.mask(SensitiveKind::CounterObject, &counter.native_object);
        }
        if !schema_name(&counter.native_name) {
            counter.native_name = lookup.mask(SensitiveKind::CounterName, &counter.native_name);
        }
        pseudonymize_option(&mut counter.native_instance, SensitiveKind::CounterInstance, lookup);
        if let Some(native_type) = &mut counter.native_type
            && !native_type.bytes().all(|byte| byte.is_ascii_digit())
        {
            *native_type = lookup.mask(SensitiveKind::CounterType, native_type);
        }
        if let ResetMarker::Generation(generation) = &mut counter.reset {
            *generation = lookup.mask(SensitiveKind::ResetGeneration, generation);
        }
    }
    if let Some(session) = &mut sample.session {
        session.id = lookup.mask(SensitiveKind::SessionId, &session.id);
        session.generation = lookup.mask(SensitiveKind::SessionGeneration, &session.generation);
    }
    pseudonymize_option(&mut sample.unresolved_session_id, SensitiveKind::SessionId, lookup);
    pseudonymize_option(&mut sample.slot_name, SensitiveKind::ReplicationSlot, lookup);
    sample.key = sample.measurements.key()?;
    Ok(())
}

pub fn visit_native_replication_sample(sample: &NativeReplicationSample, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    let row_kind = sample.measurements.properties.get("kind").map(String::as_str);
    visit(SensitiveKind::NativeIdentity, &sample.measurements.identity.id);
    for (key, value) in &sample.measurements.identity.qualifiers {
        visit(replication_qualifier_kind(row_kind, key), value);
    }
    for (key, value) in &sample.measurements.properties {
        visit(SensitiveKind::PropertyKey, key);
        if !value.is_empty() {
            visit(replication_property_value_kind(row_kind, key), value);
        }
    }
    for counter in &sample.measurements.counters {
        visit(SensitiveKind::CounterKey, &counter.key);
        visit(SensitiveKind::CounterObject, &counter.native_object);
        visit(SensitiveKind::CounterName, &counter.native_name);
        if let Some(instance) = &counter.native_instance {
            visit(SensitiveKind::CounterInstance, instance);
        }
        if let Some(native_type) = &counter.native_type {
            visit(SensitiveKind::CounterType, native_type);
        }
        if let ResetMarker::Generation(generation) = &counter.reset {
            visit(SensitiveKind::ResetGeneration, generation);
        }
    }
    if let Some(session) = &sample.session {
        visit(SensitiveKind::SessionId, &session.id);
        visit(SensitiveKind::SessionGeneration, &session.generation);
    }
    if let Some(id) = &sample.unresolved_session_id {
        visit(SensitiveKind::SessionId, id);
    }
    if let Some(slot) = &sample.slot_name {
        visit(SensitiveKind::ReplicationSlot, slot);
    }
}

fn pseudonymize_option(value: &mut Option<String>, kind: SensitiveKind, lookup: &StampLookup<'_>) {
    if let Some(value) = value {
        *value = lookup.mask(kind, value);
    }
}

fn schema_name(value: &str) -> bool {
    value.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn redact_replication_properties(
    values: &mut BTreeMap<String, String>,
    row_kind: Option<&str>,
    lookup: &StampLookup<'_>,
) {
    *values = std::mem::take(values)
        .into_iter()
        .map(|(name, value)| {
            let public = public_replication_property(&name, &value);
            let known = public.is_some() || private_replication_property(&name);
            let redacted = if value.is_empty() || public == Some(true) {
                value
            } else {
                lookup.mask(replication_property_value_kind(row_kind, &name), &value)
            };
            (if known { name } else { lookup.mask(SensitiveKind::PropertyKey, &name) }, redacted)
        })
        .collect();
}

fn private_replication_property(name: &str) -> bool {
    matches!(
        name,
        "name"
            | "slot_name"
            | "active_pid"
            | "database"
            | "database_oid"
            | "read_database_oid"
            | "plugin"
            | "channel"
            | "source_host"
            | "source_uuid"
            | "source_log_file"
            | "relay_source_log_file"
            | "relay_log_file"
            | "until_log_file"
            | "replicate_do_db"
            | "replicate_ignore_db"
            | "replicate_do_table"
            | "replicate_ignore_table"
            | "replicate_wild_do_table"
            | "replicate_wild_ignore_table"
            | "replicate_ignore_server_ids"
            | "replicate_rewrite_db"
            | "replicate_do_domain_ids"
            | "replicate_ignore_domain_ids"
            | "io_state"
            | "sql_running_state"
            | "sql_state"
    )
}

fn public_replication_property(name: &str, value: &str) -> Option<bool> {
    Some(match name {
        "kind" => matches!(value, "sender" | "standby" | "slot"),
        "slot_type" => matches!(value, "logical" | "physical"),
        "state" => matches!(value, "startup" | "catchup" | "streaming" | "backup" | "stopping"),
        "sync_state" => matches!(value, "async" | "potential" | "sync" | "quorum"),
        "wal_status" => matches!(value, "reserved" | "extended" | "unreserved" | "lost"),
        "invalidation_reason" => {
            matches!(value, "wal_removed" | "rows_removed" | "wal_level_insufficient" | "idle_timeout")
        }
        "receiver" => matches!(value, "startup" | "streaming" | "waiting" | "restarting" | "stopping" | "stopped"),
        "replay_pause_state" => matches!(value, "not paused" | "pause requested" | "paused"),
        "io_running" | "sql_running" => matches!(value, "Yes" | "No" | "Connecting"),
        "until_condition" => matches!(
            value,
            "None" | "Source" | "Master" | "Relay" | "SQL_BEFORE_GTIDS" | "SQL_AFTER_GTIDS" | "SQL_AFTER_MTS_GAPS"
        ),
        "using_gtid" => matches!(value, "No" | "Current_Pos" | "Slave_Pos"),
        "parallel_mode" => matches!(value, "none" | "minimal" | "conservative" | "optimistic" | "aggressive"),
        "active"
        | "logical"
        | "failover"
        | "synced"
        | "temporary"
        | "two_phase"
        | "conflicting"
        | "streaming_configured"
        | "replay_paused"
        | "replay_pause_requested"
        | "read_standby"
        | "full_visibility" => {
            matches!(value, "true" | "false")
        }
        "xmin" | "catalog_xmin" | "backend_xmin" | "sync_priority" | "receive_start_tli" | "received_tli"
        | "server_version_num" => !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()),
        "restart_lsn"
        | "confirmed_flush_lsn"
        | "sent_lsn"
        | "write_lsn"
        | "flush_lsn"
        | "replay_lsn"
        | "receive_lsn"
        | "current_lsn"
        | "two_phase_at"
        | "receive_start_lsn"
        | "receiver_received_lsn"
        | "written_lsn"
        | "flushed_lsn"
        | "latest_end_lsn" => wal_lsn_position(value),
        "backend_start"
        | "reply_time"
        | "inactive_since"
        | "last_replay_commit_at"
        | "last_msg_send_time"
        | "last_msg_receipt_time"
        | "latest_end_time"
        | "observed_at" => chrono::DateTime::parse_from_rfc3339(value).is_ok(),
        "io_error_at_without_offset"
        | "sql_error_at_without_offset"
        | "source_last_event_at_without_offset"
        | "applied_last_event_at_without_offset" => local_clock(value),
        "write_lag" | "flush_lag" | "replay_lag" => interval(value),
        "behind_native"
        | "kept_native"
        | "safe_wal_size_native"
        | "lag_s_native"
        | "write_lag_s_native"
        | "flush_lag_s_native"
        | "inactive_s_native"
        | "since_replay_native"
        | "delay_s_native" => value.parse::<f64>().is_ok_and(f64::is_finite),
        "column_availability" => visibility(value, COLUMN_AVAILABILITY),
        "replay_pause_access" => visibility(value, &["paused", "requested", "state"]),
        "withheld_fields" => value.split(',').all(private_replication_property),
        _ => return None,
    })
}

const COLUMN_AVAILABILITY: &[&str] = &[
    "reply_time",
    "wal_status",
    "safe_wal_size",
    "two_phase",
    "two_phase_at",
    "conflicting",
    "inactive_since",
    "invalidation_reason",
    "failover",
    "synced",
    "receiver_received_lsn",
    "written_lsn",
    "flushed_lsn",
    "replay_pause_state",
];

fn visibility(value: &str, fields: &[&str]) -> bool {
    serde_json::from_str::<BTreeMap<String, serde_json::Value>>(value).is_ok_and(|values| {
        values.iter().all(|(name, value)| fields.contains(&name.as_str()) && (value.is_boolean() || value.is_null()))
    })
}

fn wal_lsn_position(value: &str) -> bool {
    value.split_once('/').is_some_and(|(high, low)| {
        [high, low]
            .into_iter()
            .all(|part| (1..=8).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_hexdigit()))
    })
}

fn local_clock(value: &str) -> bool {
    ["%y%m%d %H:%M:%S", "%Y-%m-%d %H:%M:%S"]
        .into_iter()
        .any(|format| chrono::NaiveDateTime::parse_from_str(value, format).is_ok())
        || matches!(value, "000000 00:00:00" | "0000-00-00 00:00:00")
}

fn interval(value: &str) -> bool {
    let scalar = value.replace(" days ", " ").replace(" day ", " ");
    scalar.contains(':')
        && scalar.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b':' | b'.' | b' ' | b'-' | b'+'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{BaselinePurpose, NativeActivityIdentity};
    use crate::measurement::CounterUnit;
    use crate::native_counters::{CounterNature, MeasurementValue, NativeCounterSample};
    use crate::{EngineId, MeasurementScope};

    fn stamps_for(visit_fn: impl FnOnce(&mut dyn FnMut(SensitiveKind, &str))) -> RedactionStamps {
        let mut entries = BTreeMap::new();
        let mut next = 0u64;
        visit_fn(&mut |kind, raw| {
            entries.entry((kind, raw.to_owned())).or_insert_with(|| {
                next += 1;
                RedactionToken::parse(&format!("redacted-{next:064x}")).unwrap()
            });
        });
        RedactionStamps::from_entries(entries)
    }

    #[test]
    fn identity_visit_and_redaction_preserve_equivalence_and_idempotence() {
        let owner = EngineId::from_static("fixture-owner");
        let mut a =
            DatabaseIdentity::server(owner.clone(), "shop", "DB.INTERNAL.INVALID.", 5432, Some("INST_1".into()));
        a.incarnation = Some("gen-42".into());
        let mut b = DatabaseIdentity::server(owner, "shop", "db.internal.invalid", 5432, Some("INST_1".into()));
        b.incarnation = Some("gen-42".into());

        let stamps = stamps_for(|visit| {
            visit_identity(&a, visit);
            visit_identity(&b, visit);
        });
        redact_identity_with(&mut a, &stamps.lookup());
        redact_identity_with(&mut b, &stamps.lookup());
        assert_eq!(a, b);
        let wire = serde_json::to_string(&a).unwrap();
        assert!(!wire.contains("db.internal.invalid"));
        assert!(!wire.contains("INST_1"));
        assert!(!wire.contains("gen-42"));

        redact_identity_with(&mut a, &StampLookup::shared());
        assert_eq!(serde_json::to_string(&a).unwrap(), wire);
    }

    #[test]
    fn endpoint_stamps_without_a_database_name_never_establish_a_match() {
        let engine = EngineId::from_static("fixture-owner");
        for endpoint in ["orders.invalid", "/private/socket"] {
            let database = |name| DatabaseIdentity::server(engine.clone(), name, endpoint, 5432, None);
            let mut first = database("orders");
            let mut second = database("reports");
            let stamps = stamps_for(|visit| {
                visit_identity(&first, &mut |kind, raw| {
                    if kind != SensitiveKind::DatabaseName {
                        visit(kind, raw);
                    }
                });
            });
            redact_identity_with(&mut first, &stamps.lookup());
            redact_identity_with(&mut second, &stamps.lookup());
            assert_eq!(first.location, second.location);
            assert_eq!(first.database, REDACTED_PLACEHOLDER);
            assert_eq!(second.database, REDACTED_PLACEHOLDER);
            assert!(!first.comparison(&second).allows_comparison());

            for missing in ["  ", REDACTED_PLACEHOLDER] {
                let mut unknown = database(missing);
                let stamps = stamps_for(|visit| visit_identity(&unknown, visit));
                redact_identity_with(&mut unknown, &stamps.lookup());
                assert!(!unknown.comparison(&unknown).allows_comparison());
            }
        }
    }

    #[test]
    fn scope_and_baseline_visit_match_redaction() {
        let owner = EngineId::from_static("fixture-owner");
        let node = "01234567-89ab-cdef-0123-456789abcdef";
        let mut baseline = BaselineReference {
            purpose: BaselinePurpose::WorkloadTrend,
            scan: ScanReference {
                id: Some("scan-private-9".into()),
                taken_at: "2026-01-01T00:00:00Z".into(),
                database: Some(DatabaseIdentity::file(owner.clone(), "shop", "/var/private/shop.db".into())),
            },
            measurement: Some(MeasurementContext {
                database: DatabaseIdentity {
                    engine: owner,
                    database: "shop".into(),
                    location: DatabaseLocation::Socket { directory: "/run/private".into(), port: 5432 },
                    incarnation: None,
                },
                population: Some(NativeIdentity::new("pop-7").qualified("host", "node-a")),
                source: MeasurementSource::Named(format!("node {node} role 12345")),
                scope: MeasurementScope::Database,
                period: crate::MeasurementPeriod::Unknown,
                reset: ResetMarker::Unknown,
            }),
            redaction_stamps: None,
        };
        let stamps = stamps_for(|visit| visit_baseline_sensitive(&baseline, visit));
        baseline.redaction_stamps = Some(stamps);
        redact_baseline(&mut baseline);
        let wire = serde_json::to_string(&baseline).unwrap();
        for secret in ["scan-private-9", "/var/private/shop.db", "/run/private", "pop-7", "node-a", node, "12345"] {
            assert!(!wire.contains(secret), "leaked {secret}");
        }
        assert!(baseline.redaction_stamps.as_ref().is_some_and(RedactionStamps::is_already_shared));
    }

    #[test]
    fn resource_counters_and_native_replication_redact_cleanly() {
        let sample = NativeCounterSet {
            identity: NativeIdentity::new("private-obj").qualified("secret_q", "secret_v"),
            scope: MeasurementScope::Server,
            counters: vec![NativeCounterSample {
                key: "private_key".into(),
                native_object: "PrivateObject".into(),
                native_name: "PrivateCounter".into(),
                native_instance: Some("inst-1".into()),
                native_type: Some("custom_type".into()),
                scope: MeasurementScope::Server,
                unit: CounterUnit::Count,
                nature: CounterNature::Cumulative,
                value: MeasurementValue::Integer("42".into()),
                reset: ResetMarker::Generation("boot-1".into()),
            }],
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            properties: BTreeMap::from([("owner".into(), "private-owner".into())]),
        };
        let stamps = stamps_for(|visit| visit_resource_counter_set(&sample, visit));
        let redacted =
            redact_resource_counters(vec![sample], "withheld_marker", |_| Ok(true), &stamps.lookup()).unwrap();
        let wire = serde_json::to_string(&redacted).unwrap();
        for secret in ["private-obj", "secret_q", "secret_v", "PrivateObject", "inst-1", "boot-1", "private-owner"] {
            assert!(!wire.contains(secret), "leaked {secret}");
        }
        assert_eq!(redacted[0].properties.get("withheld_marker").map(String::as_str), Some("true"));

        let mut repl = NativeReplicationSample::new(NativeCounterSet {
            identity: NativeIdentity::new("sender-1")
                .qualified("native_id", "9001")
                .qualified("backend_start", "2026-01-01T00:00:00Z"),
            scope: MeasurementScope::Server,
            counters: vec![NativeCounterSample {
                key: "write_lag_bytes".into(),
                native_object: "replication_sender".into(),
                native_name: "write_lag_bytes".into(),
                native_instance: Some("slot-alpha".into()),
                native_type: None,
                scope: MeasurementScope::Server,
                unit: CounterUnit::Bytes,
                nature: CounterNature::Gauge,
                value: MeasurementValue::Integer("1024".into()),
                reset: ResetMarker::Unknown,
            }],
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            properties: BTreeMap::from([
                ("kind".into(), "sender".into()),
                ("state".into(), "streaming".into()),
                ("sent_lsn".into(), "0/16B3748".into()),
                ("slot_name".into(), "private_slot".into()),
                ("active_pid".into(), "9001".into()),
            ]),
        })
        .unwrap();
        repl.session = Some(NativeActivityIdentity { id: "9001".into(), generation: "2026-01-01T00:00:00Z".into() });
        repl.slot_name = Some("private_slot".into());

        let stamps = stamps_for(|visit| visit_native_replication_sample(&repl, visit));
        redact_native_replication_sample(&mut repl, &stamps.lookup()).unwrap();
        assert_eq!(repl.measurements.properties.get("state").map(String::as_str), Some("streaming"));
        assert_eq!(repl.measurements.properties.get("sent_lsn").map(String::as_str), Some("0/16B3748"));
        // Qualifier native_id, property active_pid, and session.id share SensitiveKind::SessionId token.
        assert_eq!(
            repl.measurements.identity.qualifiers.get("native_id"),
            repl.measurements.properties.get("active_pid")
        );
        assert_eq!(
            repl.measurements.identity.qualifiers.get("native_id").map(String::as_str),
            repl.session.as_ref().map(|session| session.id.as_str())
        );
        // Property slot_name and sample.slot_name share SensitiveKind::ReplicationSlot token.
        assert_eq!(repl.measurements.properties.get("slot_name"), repl.slot_name.as_ref());
        assert!(repl.is_valid());
    }

    #[test]
    fn redact_recorded_value_validates_timestamps_date_spans_and_digits() {
        let mask_all = |_: &str| "…".to_owned();

        let mut valid_ts = MessageValue::Timestamp("2020-01-01T10:00:00Z".into());
        redact_recorded_value(&mut valid_ts, &mask_all);
        assert_eq!(valid_ts, MessageValue::Timestamp("2020-01-01T10:00:00Z".into()));

        let mut tampered_ts = MessageValue::Timestamp("CANARY_TS_999".into());
        redact_recorded_value(&mut tampered_ts, &mask_all);
        assert_eq!(tampered_ts, MessageValue::Timestamp(REDACTED_PLACEHOLDER.into()));

        let mut tampered_span =
            MessageValue::DateSpan { from: "2020-01-01T10:00:00Z".into(), to: "CANARY_SPAN_999".into() };
        redact_recorded_value(&mut tampered_span, &mask_all);
        assert_eq!(
            tampered_span,
            MessageValue::DateSpan { from: "2020-01-01T10:00:00Z".into(), to: REDACTED_PLACEHOLDER.into() }
        );

        let mut valid_digits = MessageValue::Digits("12.345".into());
        redact_recorded_value(&mut valid_digits, &mask_all);
        assert_eq!(valid_digits, MessageValue::Digits("12.345".into()));

        let mut max_digits = MessageValue::Digits("9".repeat(39));
        redact_recorded_value(&mut max_digits, &mask_all);
        assert_eq!(max_digits, MessageValue::Digits("9".repeat(39)));

        for bad in ["CANARY_DIGITS_999".to_owned(), "1".repeat(40), format!("{}.{}", "1".repeat(20), "2".repeat(20))] {
            let mut tampered_digits = MessageValue::Digits(bad);
            redact_recorded_value(&mut tampered_digits, &mask_all);
            assert_eq!(tampered_digits, MessageValue::Digits(REDACTED_PLACEHOLDER.into()));
        }
    }

    #[test]
    fn redact_scoped_message_validates_timestamp_date_span_and_digits_r46a_h1() {
        let mut msg = Message::catalog(
            crate::catalog_key!("engine.query_log.statements"),
            &[
                ("ts_bad", MessageValue::Timestamp("CANARY_TS_999".into())),
                ("ts_bad_date", MessageValue::Timestamp("2026-02-31T00:00:00Z".into())),
                ("ts_ok", MessageValue::Timestamp("2020-01-01T10:00:00Z".into())),
                (
                    "span_bad",
                    MessageValue::DateSpan { from: "2020-01-01T10:00:00Z".into(), to: "CANARY_SPAN_999".into() },
                ),
                ("digits_bad", MessageValue::Digits("CANARY_DIGITS_999".into())),
                ("digits_long", MessageValue::Digits("1".repeat(40))),
                ("digits_ok", MessageValue::Digits("12.345".into())),
            ],
        );
        redact_scoped_message(&mut msg, &StampLookup::unstamped());
        let wire = serde_json::to_string(&msg).unwrap();
        for leak in ["CANARY_TS_999", "2026-02-31T00:00:00Z", "CANARY_SPAN_999", "CANARY_DIGITS_999", &"1".repeat(40)] {
            assert!(!wire.contains(leak), "redact_scoped_message leaked {leak:?} in {wire}");
        }
        assert!(wire.contains("2020-01-01T10:00:00Z"), "valid timestamp must survive: {wire}");
        assert!(wire.contains("12.345"), "valid digits must survive: {wire}");
    }

    #[cfg(not(culprit_browser_catalog))]
    #[test]
    fn redact_scoped_message_masks_every_text_argument_across_every_registered_catalog_key_and_keeps_closed_relation_keywords()
     {
        const CANARY: &str = "CANARY_SCOPED_TEXT_SECRET_9876543";
        let english = crate::i18n::english();
        let stamps = stamps_for(|visit| {
            visit(SensitiveKind::Node, CANARY);
            visit(SensitiveKind::Node, "01234567-89ab-cdef-0123-456789abcdef");
        });
        let lookup = stamps.lookup();

        for key in english.keys() {
            let template = english.message(key).expect("english key has template");
            let arg_kinds = crate::i18n::argument_kinds(template).expect("english template parses");
            let mut arguments: BTreeMap<String, MessageValue> =
                arg_kinds.keys().map(|name| (name.clone(), MessageValue::Text(CANARY.to_owned()))).collect();
            arguments.insert("extra_undeclared".to_owned(), MessageValue::Text(CANARY.to_owned()));
            let mut msg = Message::Catalog { key: key.to_owned(), arguments };
            redact_scoped_message(&mut msg, &lookup);
            let wire = serde_json::to_string(&msg).unwrap();
            let rendered = msg.render();
            assert!(!wire.contains(CANARY), "redact_scoped_message leaked canary in wire JSON for {key}: {wire}");
            assert!(
                !rendered.contains(CANARY),
                "redact_scoped_message leaked canary in rendered text for {key}: {rendered}"
            );
        }

        // Closed static YSQL relation labels carried as MessageValue::Keyword survive redaction,
        // while tampered Text or arbitrary deserialized Keyword values are withheld.
        let node = "01234567-89ab-cdef-0123-456789abcdef";
        for relation in ["yb_active_session_history", "yb_pg_stat_plans", "yb_terminated_queries"] {
            let mut msg = crate::message!(
                "model.observation.source.ysql",
                relation = MessageValue::keyword(relation),
                scope = MessageValue::keyword("node"),
                node = node,
                limited = MessageValue::keyword("no"),
                role = ""
            );
            redact_scoped_message(&mut msg, &lookup);
            let rendered = msg.render();
            assert!(
                rendered.contains(relation),
                "closed relation keyword `{relation}` must survive redaction: {rendered}"
            );
            assert!(!rendered.contains(node), "node UUID leaked: {rendered}");
            assert!(rendered.contains("redacted-"), "node must be masked: {rendered}");
        }

        let mut tampered_text = crate::message!(
            "model.observation.source.ysql",
            relation = CANARY,
            scope = MessageValue::keyword("cluster"),
            node = "",
            limited = MessageValue::keyword("no"),
            role = ""
        );
        redact_scoped_message(&mut tampered_text, &lookup);
        assert!(!tampered_text.render().contains(CANARY));
        assert!(!serde_json::to_string(&tampered_text).unwrap().contains(CANARY));

        let tampered_kw_json = serde_json::json!({
            "kind": "catalog",
            "key": "model.observation.source.ysql",
            "arguments": {
                "relation": { "kind": "keyword", "value": CANARY },
                "scope": { "kind": "keyword", "value": "cluster" },
                "node": { "kind": "text", "value": "" },
                "limited": { "kind": "keyword", "value": "no" },
                "role": { "kind": "text", "value": "" }
            }
        });
        let mut tampered_kw: Message = serde_json::from_value(tampered_kw_json).unwrap();
        redact_scoped_message(&mut tampered_kw, &lookup);
        assert!(!tampered_kw.render().contains(CANARY));
        assert!(!serde_json::to_string(&tampered_kw).unwrap().contains(CANARY));
    }

    #[cfg(not(culprit_browser_catalog))]
    #[test]
    fn redact_scoped_message_withholds_nested_and_raw_text_leaves_at_every_depth() {
        const CANARY: &str = "CANARY_NESTED_TEXT_LEAF_9876543";
        let english = crate::i18n::english();
        let stamps = stamps_for(|visit| {
            visit(SensitiveKind::Node, CANARY);
        });
        let lookup = stamps.lookup();
        let (sample_key, sample_arg) = english
            .keys()
            .find_map(|key| {
                let template = english.message(key)?;
                let arg_kinds = crate::i18n::argument_kinds(template).ok()?;
                let arg = arg_kinds.keys().find(|arg| {
                    let probe = Message::Catalog {
                        key: key.to_owned(),
                        arguments: BTreeMap::from([(arg.to_string(), MessageValue::Text(CANARY.to_owned()))]),
                    };
                    probe.render().contains(CANARY)
                })?;
                Some((key.to_owned(), arg.clone()))
            })
            .expect("catalog has at least one key that renders a text argument");

        // Depth 1, 2, and 3 nested uncataloged Message::Text leaves in every argument of every registered key.
        let depth_3 = Message::Catalog {
            key: sample_key.clone(),
            arguments: BTreeMap::from([(
                sample_arg.clone(),
                MessageValue::Message(Box::new(Message::Sequence {
                    messages: vec![Message::Text { text: CANARY.to_owned() }],
                    separator: ", ".to_owned(),
                })),
            )]),
        };
        assert!(
            depth_3.render().contains(CANARY),
            "depth-3 sample key `{sample_key}` arg `{sample_arg}` must interpolate into render() before redaction"
        );
        let depth_values = [
            (1, MessageValue::Message(Box::new(Message::Text { text: CANARY.to_owned() }))),
            (
                2,
                MessageValue::Message(Box::new(Message::Sequence {
                    messages: vec![Message::Text { text: CANARY.to_owned() }],
                    separator: " ".to_owned(),
                })),
            ),
            (3, MessageValue::Message(Box::new(depth_3))),
        ];

        for key in english.keys() {
            let template = english.message(key).expect("english key has template");
            let arg_kinds = crate::i18n::argument_kinds(template).expect("english template parses");
            for (depth, val) in &depth_values {
                let mut arguments: BTreeMap<String, MessageValue> =
                    arg_kinds.keys().map(|name| (name.clone(), val.clone())).collect();
                arguments.insert("extra_undeclared".to_owned(), val.clone());
                let mut msg = Message::Catalog { key: key.to_owned(), arguments };
                redact_scoped_message(&mut msg, &lookup);
                let wire = serde_json::to_string(&msg).unwrap();
                let rendered = msg.render();
                assert!(
                    !wire.contains(CANARY),
                    "redact_scoped_message leaked depth-{depth} nested Text leaf in wire JSON for {key}: {wire}"
                );
                assert!(
                    !rendered.contains(CANARY),
                    "redact_scoped_message leaked depth-{depth} nested Text leaf in rendered text for {key}: {rendered}"
                );
            }
        }

        // Three raw uncataloged forms: Message::Text, Message::Sequence([Message::Text]), LocalizedText::raw.
        let mut raw_text = Message::Text { text: CANARY.to_owned() };
        redact_scoped_message(&mut raw_text, &lookup);
        assert!(!raw_text.render().contains(CANARY));
        assert!(!serde_json::to_string(&raw_text).unwrap().contains(CANARY));

        let mut raw_seq =
            Message::Sequence { messages: vec![Message::Text { text: CANARY.to_owned() }], separator: " ".to_owned() };
        redact_scoped_message(&mut raw_seq, &lookup);
        assert!(!raw_seq.render().contains(CANARY));
        assert!(!serde_json::to_string(&raw_seq).unwrap().contains(CANARY));

        let mut raw_localized = crate::i18n::LocalizedText::raw(CANARY);
        raw_localized.redact(|msg| redact_scoped_message(msg, &lookup));
        assert!(!raw_localized.text().contains(CANARY));
        assert!(!serde_json::to_string(&raw_localized).unwrap().contains(CANARY));
    }

    #[test]
    fn is_valid_digits_and_is_valid_timestamp_enforce_tight_bounds_and_calendar_ranges() {
        assert!(is_valid_digits("0"));
        assert!(is_valid_digits("-42"));
        assert!(is_valid_digits("123456.789"));
        assert!(is_valid_digits(&"9".repeat(39)));
        assert!(!is_valid_digits(""));
        assert!(!is_valid_digits("-"));
        assert!(!is_valid_digits("123."));
        assert!(!is_valid_digits(".45"));
        assert!(!is_valid_digits(&"9".repeat(40)));
        assert!(!is_valid_digits(&format!("{}.{}", "9".repeat(20), "9".repeat(20))));

        assert!(is_valid_timestamp("2026-02-28T23:59:59Z"));
        assert!(is_valid_timestamp("2024-02-29T23:59:60.123456789+05:30"));
        assert!(is_valid_timestamp("2026-10-24 06:52:49.123456"));
        for bad in [
            "9999-99-99T99:99:99Z",
            "2026-00-10T00:00:00Z",
            "2026-13-10T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:60:00Z",
            "2026-01-01T00:00:61Z",
            "2026-01-01T00:00:00.1234567890Z",
            "2026-01-01T00:00:00+24:00",
            "2026-01-01T00:00:00-00:60",
        ] {
            assert!(!is_valid_timestamp(bad), "invalid timestamp `{bad}` was accepted");
        }
    }

    #[cfg(all(not(culprit_browser_catalog), feature = "locales"))]
    #[test]
    fn tuning_code_select_keys_exist_in_every_shipped_locale() {
        let langs = crate::i18n::languages();
        assert!(langs.len() >= 9, "expected all 9 shipped locales, got {}", langs.len());
        for lang in &langs {
            for key in ["view.tuning.failure_code", "view.tuning.option_reason_code"] {
                assert!(lang.message(key).is_some(), "locale `{}` is missing catalog key `{key}`", lang.code);
            }
        }
    }
}
