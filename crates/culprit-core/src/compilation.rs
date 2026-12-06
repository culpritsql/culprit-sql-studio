pub use culprit_model::resources::CompilationMemory;

#[cfg(test)]
mod tests {
    use super::CompilationMemory;

    #[test]
    fn unknown_memory_is_distinct_from_zero_and_invalid_native_values_are_rejected() {
        let mut memory = CompilationMemory::default();
        assert!(memory.is_valid());
        assert!(!memory.is_measured());
        memory.last_kb = Some(0.0);
        assert!(memory.is_valid() && memory.is_measured());
        for invalid in [-1.0, f64::INFINITY, f64::NAN] {
            memory.average_kb = Some(invalid);
            assert!(!memory.is_valid());
        }
    }
}
