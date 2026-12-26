use culprit_model::{ActivityKey, Counter, EngineId, NativeIdentity};

pub struct RetainedTaskAllocation<'a> {
    pub user_allocated: Option<Counter>,
    pub user_released: Option<Counter>,
    pub internal_allocated: Option<Counter>,
    pub internal_released: Option<Counter>,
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

    /// Allocated and not given back yet. `None` if the server left one of the counters out.
    pub fn remaining_pages(&self) -> Option<u64> {
        let (user, internal) = self.remaining_objects()?;
        user.checked_add(internal)
    }

    /// The pages of temporary tables and table variables, and those that the server needs for its own work.
    pub fn remaining_objects(&self) -> Option<(u64, u64)> {
        fn remaining(allocated: Option<Counter>, released: Option<Counter>) -> Option<u64> {
            allocated?.get().checked_sub(released?.get())
        }

        remaining(self.user_allocated, self.user_released)
            .zip(remaining(self.internal_allocated, self.internal_released))
    }
}
