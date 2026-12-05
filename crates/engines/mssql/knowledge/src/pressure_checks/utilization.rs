pub struct ResourceUsage {
    pub average: f64,
    pub peak: f64,
    pub at_limit: f64,
    pub hours: f64,
    pub measured: bool,
}

/// Azure's samples cover 15 seconds each. A sparse set of points spread over an hour is not an hour of evidence;
/// each dimension needs half an hour of actual samples and at least 80% coverage before it carries a verdict.
pub fn resource_usage<'a>(samples: impl IntoIterator<Item = (&'a str, Option<f64>)>) -> Option<ResourceUsage> {
    let mut values: Vec<_> = samples
        .into_iter()
        .filter_map(|(at, value)| {
            let value = value.filter(|v| v.is_finite() && (0.0..=100.0).contains(v))?;
            let at = culprit_model::format::epoch_seconds(at)?.floor() as i64;
            Some((at, value))
        })
        .collect();
    values.sort_by_key(|(at, _)| *at);
    values.dedup_by_key(|(at, _)| *at);
    let seconds = (values.last()?.0 - values.first()?.0 + 15).max(15) as f64;
    let n = values.len() as f64;
    Some(ResourceUsage {
        average: values.iter().map(|(_, v)| v).sum::<f64>() / n,
        peak: values.iter().map(|(_, v)| *v).fold(0.0, f64::max),
        at_limit: values.iter().filter(|(_, v)| *v >= 95.0).count() as f64 / n,
        hours: seconds / 3600.0,
        measured: n >= 120.0 && seconds >= 1800.0 && n * 15.0 / seconds >= 0.8,
    })
}
