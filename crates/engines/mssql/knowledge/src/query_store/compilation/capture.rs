//! A finished compilation inventory keeps native query lifetimes separate from the client's read bounds.
use super::{
    Compilation, MssqlQueryCompilation,
    baseline::{MAX_QUERY_COMPILATION_OBSERVATIONS, compilation_context_is_valid},
};
use culprit_model::{ObservationBounds, Result};
use culprit_protocol::NativeReadContext;
use std::collections::BTreeSet;

pub struct CompilationRead {
    pub context: Option<NativeReadContext>,
    pub observed_from: String,
    pub observed_until: String,
    pub observations: Vec<CompilationPoint>,
}

/// A query incarnation is keyed from the original native counters before report binding.
pub struct CompilationPoint {
    key: String,
    native: MssqlQueryCompilation,
}
impl CompilationPoint {
    pub fn new(native: MssqlQueryCompilation) -> Result<Self> {
        Ok(Self { key: native.key()?, native })
    }
    pub fn into_parts(self) -> (String, MssqlQueryCompilation) {
        (self.key, self.native)
    }
}

pub fn valid_read_bounds(context: Option<&NativeReadContext>, from: &str, until: &str, rows: usize) -> bool {
    context.is_none_or(compilation_context_is_valid)
        && ObservationBounds::new(from, until).is_some()
        && rows <= MAX_QUERY_COMPILATION_OBSERVATIONS
}

impl CompilationRead {
    pub fn from_readings(
        compilations: &[Compilation],
        observed_from: String,
        observed_until: String,
        context: Option<NativeReadContext>,
    ) -> Result<Self> {
        if !valid_read_bounds(context.as_ref(), &observed_from, &observed_until, compilations.len()) {
            return Err(crate::row::invalid_data());
        }
        let mut keys = BTreeSet::new();
        let mut observations = Vec::with_capacity(compilations.len());
        for compilation in compilations {
            let point = CompilationPoint::new(compilation.observation())?;
            if !keys.insert(point.key.clone()) {
                return Err(crate::row::invalid_data());
            }
            observations.push(point);
        }
        Ok(Self { context, observed_from, observed_until, observations })
    }
}
