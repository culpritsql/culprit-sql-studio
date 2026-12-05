//! Native error records retain their source vocabulary. A captured row is neither a current pressure assessment
//! nor a globally unique incident; connection numbers without a generation never establish a query owner.
use super::*;
use std::collections::BTreeSet;

const MAX_NATIVE_MESSAGE_BYTES: usize = 65_535;

macro_rules! native_failure_snapshot {
    ($name:ident, $row:ident, $engine:expr, $extra_sharing:expr) => {
        /// Capture bounds qualify intake, not native event clocks or historical completeness.
        #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
        #[serde(deny_unknown_fields)]
        #[ts(export)]
        #[derive(crate::EngineOwners)]
        #[engine_owners(owner = Self::admission_owner)]
        pub struct $name {
            pub source: String,
            pub observed_from: String,
            pub observed_until: String,
            pub resource: Option<SharedResourceIdentity>,
            pub observations: Vec<$row>,
        }

        impl $name {
            fn admission_owner(&self) -> Option<crate::EngineId> {
                Some($engine)
            }

            pub fn is_valid(&self) -> bool {
                let mut positions = BTreeSet::new();
                valid_key(&self.source)
                    && self.observed_from.len() <= 64
                    && self.observed_until.len() <= 64
                    && matches!(
                        (
                            DateTime::parse_from_rfc3339(&self.observed_from),
                            DateTime::parse_from_rfc3339(&self.observed_until),
                        ),
                        (Ok(from), Ok(until)) if from <= until
                            && from.offset().local_minus_utc() == 0 && until.offset().local_minus_utc() == 0
                    )
                    && self.resource.as_ref().is_none_or(|resource| {
                        resource.is_valid()
                            && resource.kind == SharedResourceKind::Instance
                            && resource.engine == $engine
                    })
                    && self.observations.len() <= MAX_NATIVE_FAILURE_OBSERVATIONS
                    && self.observations.iter().all(|row| row.is_valid() && positions.insert(row.position))
            }

            pub fn redact_for_sharing(&mut self) {
                self.redact();
                let clear_extra: fn(&mut $row) = $extra_sharing;
                for row in &mut self.observations {
                    clear_extra(row);
                }
            }

            pub fn redact(&mut self) {
                for row in &mut self.observations {
                    row.redact();
                }
            }
        }
    };
}

mod mssql;
pub use mssql::*;
mod mysql;
pub use culprit_postgres_knowledge::native_failures::log::*;
pub use mysql::*;

fn bounded_label(value: &str, max_characters: usize) -> bool {
    value.len() <= max_characters * 4
        && value.chars().take(max_characters + 1).count() <= max_characters
        && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests;
