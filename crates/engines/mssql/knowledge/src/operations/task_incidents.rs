use culprit_model::{ActivityKey, EngineId, NativeIdentity};

pub struct RetainedTaskAllocation<'a> {
    pub user_allocated: Option<&'a str>,
    pub user_released: Option<&'a str>,
    pub internal_allocated: Option<&'a str>,
    pub internal_released: Option<&'a str>,
    pub checked_at_both_bounds: bool,
    pub statement: Option<&'a NativeIdentity>,
}

pub struct TaskRequest<'a> {
    pub key: &'a ActivityKey,
    pub statement: Option<&'a NativeIdentity>,
    pub session_generation_known: bool,
}

impl RetainedTaskAllocation<'_> {
    /// Attribute positive retained pages only to the independently checked request context.
    /// This does not identify which statement originally allocated the pages.
    pub fn retaining_request<'a>(
        &self,
        owner: &EngineId,
        request: TaskRequest<'a>,
    ) -> Option<(&'a ActivityKey, &'a NativeIdentity)> {
        let statement = request.statement?;
        (owner == &crate::ID
            && self.checked_at_both_bounds
            && self.remaining_pages().is_some_and(|pages| pages > 0)
            && request.session_generation_known
            && self.statement == Some(statement))
        .then_some((request.key, statement))
    }

    fn remaining_pages(&self) -> Option<u64> {
        fn remaining(allocated: Option<&str>, released: Option<&str>) -> Option<u64> {
            allocated?.parse::<u64>().ok()?.checked_sub(released?.parse::<u64>().ok()?)
        }

        remaining(self.user_allocated, self.user_released)?
            .checked_add(remaining(self.internal_allocated, self.internal_released)?)
    }
}
