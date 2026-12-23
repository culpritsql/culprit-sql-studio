//! Independent retained Query Store measurements. Native float averages are approximate; native bigint last
//! values remain exact counts. Stages need not exhaust compilation and are never summed into total CPU.
use crate::row::fits_bigint;
use culprit_model::Counter;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlCompilationTimings {
    pub last_duration_us: Option<Counter>,
    pub binding: MssqlCompilationStage,
    pub optimization: MssqlCompilationStage,
}
impl MssqlCompilationTimings {
    pub fn is_valid(&self) -> bool {
        fits_bigint(self.last_duration_us) && self.binding.is_valid() && self.optimization.is_valid()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlCompilationStage {
    pub average_duration_us: Option<f64>,
    pub last_duration_us: Option<Counter>,
    pub average_cpu_us: Option<f64>,
    pub last_cpu_us: Option<Counter>,
}
impl MssqlCompilationStage {
    fn is_valid(&self) -> bool {
        average(self.average_duration_us)
            && fits_bigint(self.last_duration_us)
            && average(self.average_cpu_us)
            && fits_bigint(self.last_cpu_us)
    }
}
fn average(value: Option<f64>) -> bool {
    value.is_none_or(|value| value.is_finite() && value >= 0.0)
}

#[cfg(test)]
mod tests;
