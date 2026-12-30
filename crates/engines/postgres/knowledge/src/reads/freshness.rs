//! Explicit materialization objectives belong to this PostgreSQL connection.
use crate::timescale::jobs::evidence::{MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS, TimescaleRelationLabel};
use culprit_model::{Error, Result};
use culprit_postgres_portable::TIMESCALE_FRESHNESS_OPTION;
use culprit_protocol::connection::ConnectionSpec;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Clone, Default)]
pub struct FreshnessObjectives(BTreeMap<String, BTreeMap<String, u32>>);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfiguredView {
    schema: String,
    view: String,
    max_lag_minutes: u32,
}
impl FreshnessObjectives {
    pub fn from_connection(spec: &ConnectionSpec) -> Result<Self> {
        let Some(raw) = spec.options.get(TIMESCALE_FRESHNESS_OPTION) else { return Ok(Self::default()) };
        let invalid = || Error::invalid(culprit_model::t!("provider.postgres.jobs.freshness_configuration"));
        // Two PostgreSQL identifiers per entry plus the JSON syntax, with room for escaping.
        if raw.len() > 64 * 1024 {
            return Err(invalid());
        }
        let views: Vec<ConfiguredView> = serde_json::from_str(raw).map_err(|_| invalid())?;
        if views.len() > MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS as usize {
            return Err(invalid());
        }
        let mut objectives = Self::default();
        for entry in views {
            let label = TimescaleRelationLabel { schema: entry.schema, name: entry.view };
            if !label.is_valid()
                || entry.max_lag_minutes == 0
                || objectives.0.entry(label.schema).or_default().insert(label.name, entry.max_lag_minutes).is_some()
            {
                return Err(invalid());
            }
        }
        Ok(objectives)
    }
    /// The names of the views, each as a JSON array of its schema and its name.
    pub fn views(&self) -> Vec<String> {
        let views = self.0.iter().flat_map(|(schema, views)| views.keys().map(move |view| (schema, view)));
        views.map(|view| serde_json::json!(view).to_string()).collect()
    }
    pub fn for_view(&self, view: &TimescaleRelationLabel) -> Option<u32> {
        self.0.get(&view.schema)?.get(&view.name).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn objectives_are_scoped_to_exact_qualified_names_and_ambiguous_or_invalid_configuration_is_rejected() {
        let parse = |input: &str| {
            let mut spec = ConnectionSpec::default();
            spec.options.insert(TIMESCALE_FRESHNESS_OPTION.into(), input.into());
            FreshnessObjectives::from_connection(&spec)
        };
        let entry = r#"{"schema":"Sales.eu","view":"Hourly","max_lag_minutes":63}"#;
        let objectives = parse(&format!("[{entry}]")).unwrap();
        for (schema, view, expected) in
            [("Sales.eu", "Hourly", Some(63)), ("sales.eu", "Hourly", None), ("Sales", "eu.Hourly", None)]
        {
            assert_eq!(
                objectives.for_view(&TimescaleRelationLabel { schema: schema.into(), name: view.into() }),
                expected
            );
        }
        assert_eq!(objectives.views(), [r#"["Sales.eu","Hourly"]"#]);
        for invalid in
            [format!("[{entry},{entry}]"), format!("[{}]", entry.replace("63", "0")), "[{}]".into(), "invalid".into()]
        {
            assert!(parse(&invalid).is_err());
        }
    }
}
