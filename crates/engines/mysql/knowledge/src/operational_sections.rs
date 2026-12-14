//! Stable positions in the combined report. Concrete evidence readers bind to the owner's slots.
use culprit_check_kit::preparation::PreparationSlot;

pub const SESSION_MEMORY: PreparationSlot = PreparationSlot::new(4);
pub const GROUP_REPLICATION: PreparationSlot = PreparationSlot::new(41);
pub const GALERA: PreparationSlot = PreparationSlot::new(42);
