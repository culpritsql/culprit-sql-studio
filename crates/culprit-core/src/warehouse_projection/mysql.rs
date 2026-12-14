pub(super) const MEMORY: super::operational::MemoryProjection = super::operational::MemoryProjection {
    kind: culprit_protocol::WindowMemoryGrantKind::SessionMemory,
    analyze: crate::retained_synthesis::collected_resources::session_memory_in,
};
