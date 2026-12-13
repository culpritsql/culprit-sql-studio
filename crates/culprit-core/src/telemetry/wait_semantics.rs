/// Bind portable counter evidence to the native mechanism and admitted collection.
pub trait WaitCounterBinding {
    fn is_valid_for(&self, engine: culprit_model::EngineId) -> bool;
    fn fits_source(&self, source: &super::CollectionDescription) -> bool;
}

#[cfg(test)]
mod tests;
