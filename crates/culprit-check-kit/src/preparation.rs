//! The owner chooses each position. The host binds the concrete interpreter at assembly.
//! A conflicting position cannot silently change report ordering in optimized builds.
use culprit_model::EngineRefusal;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PreparationSlot(u8);

impl PreparationSlot {
    pub const fn new(position: u8) -> Self {
        Self(position)
    }

    pub const fn bind<Run>(self, run: Run) -> PreparationStep<Run> {
        PreparationStep { slot: self, run }
    }
}

#[derive(Clone, Copy)]
pub struct PreparationStep<Run> {
    slot: PreparationSlot,
    run: Run,
}

impl<Run> PreparationStep<Run> {
    pub fn map<Other>(self, run: impl FnOnce(Run) -> Other) -> PreparationStep<Other> {
        self.slot.bind(run(self.run))
    }
}

pub fn ordered<Run>(steps: impl IntoIterator<Item = PreparationStep<Run>>) -> Result<Vec<Run>, EngineRefusal> {
    let mut positions = std::collections::BTreeMap::new();
    for step in steps {
        if positions.insert(step.slot, step.run).is_some() {
            return Err(EngineRefusal::InvalidSource);
        }
    }
    Ok(positions.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn report_slots_keep_explicit_order_and_reject_collisions_across_contributors() {
        let first = PreparationSlot::new(0);
        let last = PreparationSlot::new(7);
        let another = PreparationSlot::new(0);
        assert_eq!(ordered([last.bind(2), first.bind(1)]).unwrap(), [1, 2]);
        assert!(matches!(ordered([first.bind(1), another.bind(2)]), Err(EngineRefusal::InvalidSource)));
    }
}
