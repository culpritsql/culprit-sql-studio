//! Ordered contributions to an admitted report. A stage can add evidence or a coverage note.

pub struct PreparationStep<Run> {
    order: u8,
    run: Run,
}

impl<Run> PreparationStep<Run> {
    pub const fn new(order: u8, run: Run) -> Self {
        Self { order, run }
    }
}

pub fn prepare<Context>(context: &mut Context, steps: impl IntoIterator<Item = PreparationStep<fn(&mut Context)>>) {
    let mut steps: Vec<_> = steps.into_iter().collect();
    steps.sort_by_key(|step| step.order);
    debug_assert!(
        steps.windows(2).all(|pair| pair[0].order < pair[1].order),
        "two contributors share a report preparation position",
    );
    for step in steps {
        (step.run)(context);
    }
}
