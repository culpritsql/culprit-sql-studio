//! Compare modifications with the admitted table's native maintenance trigger.

use culprit_check_kit::statistics::StaleStatistics;

pub fn assess(
    schema: &str,
    name: &str,
    rows: f64,
    modifications: f64,
    last_updated: Option<&str>,
    analyze_trigger: Option<f64>,
) -> Option<StaleStatistics> {
    let trigger = analyze_trigger.map_or(0.0, |trigger| trigger * 2.0);
    if rows < 10_000.0 || modifications < (rows * 0.2).max(10_000.0).max(trigger) {
        return None;
    }
    Some(StaleStatistics {
        schema: schema.to_owned(),
        table: name.to_owned(),
        rows,
        modifications,
        last_updated: last_updated.map(str::to_owned),
        names: Vec::new(),
        each: Vec::new(),
    })
}
