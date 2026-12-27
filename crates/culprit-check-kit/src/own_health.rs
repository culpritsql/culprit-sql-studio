//! What an engine records about the health of its server or its file, apart from the counters that all engines share.

pub trait OwnHealth {
    /// What the fact says to a person who looks at the waits. `None` if it's not about health.
    fn health_text(&self) -> Option<String>;
}
