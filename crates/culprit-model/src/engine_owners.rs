//! Typed, ordered admission of engine ownership. Neither wire spelling nor Serde participates.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    marker::PhantomData,
    rc::Rc,
    sync::Arc,
};

pub use culprit_engine_owners_derive::EngineOwners;

/// Maximum object nesting, including the root. Transparent containers reuse the same depth.
pub const MAX_OWNER_DEPTH: u16 = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnerWalkError {
    Refused,
    DepthLimit,
    InvalidContext,
}

pub type OwnerWalkResult<T = ()> = Result<T, OwnerWalkError>;

pub trait EngineOwners<Id> {
    /// The fixed owner declared by this type, if it has one independently of the value.
    const FIXED_OWNER: Option<Id> = None;

    fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, Id>) -> OwnerWalkResult;
}

type SourceCheck<Id> = fn(&Id) -> bool;

enum Claim<'a, Id> {
    Owner(&'a Id),
    SourceCheck(&'a Id, SourceCheck<Id>),
}

/// A structurally valid value's distinct owner claims in first-occurrence order.
pub struct OwnerClaims<Id> {
    owners: Vec<Id>,
    source_checks: Vec<(Id, SourceCheck<Id>)>,
}

impl<Id> OwnerClaims<Id> {
    /// Give an established entry point's priority to owners already found by the structural walk.
    pub fn prioritize(&mut self, ids: impl IntoIterator<Item = Id>)
    where
        Id: Eq,
    {
        let mut next = 0;
        for id in ids {
            if let Some(position) = self.owners[next..].iter().position(|owner| *owner == id) {
                self.owners[next..=next + position].rotate_right(1);
                next += 1;
            }
        }
    }

    pub fn admit<E>(
        self,
        mut require: impl FnMut(&Id) -> Result<(), E>,
        invalid_source: impl FnOnce() -> E,
    ) -> Result<(), E> {
        for id in &self.owners {
            require(id)?;
        }
        if self.source_checks.iter().any(|(id, check)| !check(id)) {
            return Err(invalid_source());
        }
        Ok(())
    }
}

pub struct OwnerVisitor<'a, Id> {
    record: &'a mut dyn FnMut(Claim<'_, Id>),
    remaining: u16,
    declared_source: Option<Id>,
    error: Option<OwnerWalkError>,
}

impl<'a, Id> OwnerVisitor<'a, Id> {
    pub fn walk(value: &(impl EngineOwners<Id> + ?Sized), admit: &mut dyn FnMut(&Id) -> bool) -> OwnerWalkResult
    where
        Id: Clone + Eq,
    {
        Self::collect(value)?.admit(
            |id| if admit(id) { Ok(()) } else { Err(OwnerWalkError::Refused) },
            || OwnerWalkError::InvalidContext,
        )
    }

    pub fn collect(value: &(impl EngineOwners<Id> + ?Sized)) -> OwnerWalkResult<OwnerClaims<Id>>
    where
        Id: Clone + Eq,
    {
        let mut claims = OwnerClaims { owners: Vec::new(), source_checks: Vec::new() };
        let mut record = |claim: Claim<'_, Id>| match claim {
            Claim::Owner(id) => {
                if !claims.owners.contains(id) {
                    claims.owners.push(id.clone());
                }
            }
            Claim::SourceCheck(id, check) => {
                if !claims.source_checks.iter().any(|(seen, prior)| seen == id && std::ptr::fn_addr_eq(*prior, check)) {
                    claims.source_checks.push((id.clone(), check));
                }
            }
        };
        let mut visitor =
            OwnerVisitor { record: &mut record, remaining: MAX_OWNER_DEPTH, declared_source: None, error: None };
        let result = value.visit_engine_owners(&mut visitor);
        visitor.error.map_or(result, Err)?;
        Ok(claims)
    }

    pub fn claim(&mut self, id: &Id) -> OwnerWalkResult {
        self.ensure_running()?;
        (self.record)(Claim::Owner(id));
        Ok(())
    }

    /// The enclosing record's declared source for structural comparisons. This carries no admission or policy.
    pub fn owner(&self) -> Option<&Id> {
        self.declared_source.as_ref()
    }

    pub fn check_context(&mut self, accepts: impl FnOnce(&Id) -> bool) -> OwnerWalkResult {
        self.ensure_running()?;
        if self.owner().is_some_and(accepts) { Ok(()) } else { self.stop(OwnerWalkError::InvalidContext) }
    }

    /// Validate record integrity before claiming the owner established by that record.
    pub fn check_integrity(&mut self, valid: bool) -> OwnerWalkResult {
        self.ensure_running()?;
        if valid { Ok(()) } else { self.stop(OwnerWalkError::InvalidContext) }
    }

    /// Defer a source-specific capability check until every collected owner has been admitted.
    pub fn check_admitted_source(&mut self, check: fn(&Id) -> bool) -> OwnerWalkResult {
        self.ensure_running()?;
        let Some(id) = self.declared_source.as_ref() else { return self.stop(OwnerWalkError::InvalidContext) };
        (self.record)(Claim::SourceCheck(id, check));
        Ok(())
    }

    pub fn in_owner(&mut self, id: Option<Id>, visit: impl FnOnce(&mut Self) -> OwnerWalkResult) -> OwnerWalkResult {
        let Some(id) = id else { return visit(self) };
        self.claim(&id)?;
        let enclosing = self.declared_source.replace(id);
        let result = visit(self);
        self.declared_source = enclosing;
        result
    }

    pub fn descend(&mut self, visit: impl FnOnce(&mut Self) -> OwnerWalkResult) -> OwnerWalkResult {
        self.ensure_running()?;
        if self.remaining == 0 {
            return self.stop(OwnerWalkError::DepthLimit);
        }
        self.remaining -= 1;
        let result = visit(self);
        self.remaining += 1;
        result
    }

    fn ensure_running(&self) -> OwnerWalkResult {
        self.error.map_or(Ok(()), Err)
    }

    fn stop(&mut self, error: OwnerWalkError) -> OwnerWalkResult {
        self.error = Some(error);
        Err(error)
    }
}

macro_rules! leaves {
    ($($type:ty),+ $(,)?) => {$(
        impl<Id> EngineOwners<Id> for $type {
            fn visit_engine_owners(&self, _: &mut OwnerVisitor<'_, Id>) -> OwnerWalkResult {
                Ok(())
            }
        }
    )+};
}

leaves!(
    (),
    bool,
    char,
    str,
    String,
    u8,
    u16,
    u32,
    u64,
    u128,
    usize,
    i8,
    i16,
    i32,
    i64,
    i128,
    isize,
    f32,
    f64,
    std::time::Duration,
    std::num::NonZeroU16,
    chrono::DateTime<chrono::Utc>,
    chrono::DateTime<chrono::FixedOffset>,
    chrono::NaiveDate,
    chrono::NaiveTime,
    chrono::NaiveDateTime,
);

macro_rules! transparent {
    ($($container:ty),+ $(,)?) => {$(
        impl<Id, T: EngineOwners<Id> + ?Sized> EngineOwners<Id> for $container {
            const FIXED_OWNER: Option<Id> = T::FIXED_OWNER;

            fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, Id>) -> OwnerWalkResult {
                (**self).visit_engine_owners(visitor)
            }
        }
    )+};
}

transparent!(&T, Box<T>, Arc<T>, Rc<T>);

impl<Id, T: EngineOwners<Id> + ToOwned + ?Sized> EngineOwners<Id> for Cow<'_, T> {
    fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, Id>) -> OwnerWalkResult {
        (**self).visit_engine_owners(visitor)
    }
}

impl<Id, T> EngineOwners<Id> for PhantomData<T> {
    fn visit_engine_owners(&self, _: &mut OwnerVisitor<'_, Id>) -> OwnerWalkResult {
        Ok(())
    }
}

impl<Id, T: EngineOwners<Id>> EngineOwners<Id> for Option<T> {
    const FIXED_OWNER: Option<Id> = T::FIXED_OWNER;

    fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, Id>) -> OwnerWalkResult {
        if let Some(value) = self {
            value.visit_engine_owners(visitor)?;
        }
        Ok(())
    }
}

impl<Id, T: EngineOwners<Id>, E: EngineOwners<Id>> EngineOwners<Id> for Result<T, E> {
    fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, Id>) -> OwnerWalkResult {
        match self {
            Ok(value) => value.visit_engine_owners(visitor),
            Err(error) => error.visit_engine_owners(visitor),
        }
    }
}

impl<Id, T: EngineOwners<Id>> EngineOwners<Id> for [T] {
    fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, Id>) -> OwnerWalkResult {
        for value in self {
            value.visit_engine_owners(visitor)?;
        }
        Ok(())
    }
}

impl<Id, T: EngineOwners<Id>, const N: usize> EngineOwners<Id> for [T; N] {
    fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, Id>) -> OwnerWalkResult {
        self.as_slice().visit_engine_owners(visitor)
    }
}

impl<Id, T: EngineOwners<Id>> EngineOwners<Id> for Vec<T> {
    const FIXED_OWNER: Option<Id> = T::FIXED_OWNER;

    fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, Id>) -> OwnerWalkResult {
        self.as_slice().visit_engine_owners(visitor)
    }
}

impl<Id, K: EngineOwners<Id>, V: EngineOwners<Id>> EngineOwners<Id> for BTreeMap<K, V> {
    fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, Id>) -> OwnerWalkResult {
        for (key, value) in self {
            key.visit_engine_owners(visitor)?;
            value.visit_engine_owners(visitor)?;
        }
        Ok(())
    }
}

impl<Id, T: EngineOwners<Id>> EngineOwners<Id> for BTreeSet<T> {
    fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, Id>) -> OwnerWalkResult {
        for value in self {
            value.visit_engine_owners(visitor)?;
        }
        Ok(())
    }
}

macro_rules! tuples {
    ($($($name:ident:$index:tt),+);+ $(;)?) => {$(
        impl<Id, $($name: EngineOwners<Id>),+> EngineOwners<Id> for ($($name,)+) {
            fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, Id>) -> OwnerWalkResult {
                $(self.$index.visit_engine_owners(visitor)?;)+
                Ok(())
            }
        }
    )+};
}

tuples!(A:0; A:0, B:1; A:0, B:1, C:2; A:0, B:1, C:2, D:3);

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum FixtureId {
        First,
        Second,
        Third,
    }

    impl EngineOwners<FixtureId> for FixtureId {
        fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, FixtureId>) -> OwnerWalkResult {
            visitor.claim(self)
        }
    }

    #[derive(EngineOwners)]
    #[engine_owners(api = crate, id = FixtureId)]
    struct Recursive<T> {
        owner: T,
        next: Option<Box<Self>>,
        #[engine_owners(ignore = "a display callback supplies no ownership evidence")]
        _display: fn() -> String,
    }

    #[test]
    fn admits_distinct_claims_in_first_occurrence_order() {
        let value = (
            Recursive {
                owner: FixtureId::First,
                next: Some(Box::new(Recursive { owner: FixtureId::Second, next: None, _display: String::new })),
                _display: String::new,
            },
            BTreeMap::from([(FixtureId::Second, FixtureId::Third)]),
        );
        let mut visited = Vec::new();
        let result = OwnerVisitor::walk(&value, &mut |id| {
            visited.push(*id);
            visited.len() < 3
        });
        assert_eq!(result, Err(OwnerWalkError::Refused));
        assert_eq!(visited, [FixtureId::First, FixtureId::Second, FixtureId::Third]);
    }

    #[test]
    fn caps_semantic_depth_without_charging_boxes_or_options() {
        let mut value = None;
        for _ in 0..MAX_OWNER_DEPTH {
            value = Some(Box::new(Recursive { owner: FixtureId::First, next: value, _display: String::new }));
        }
        assert_eq!(OwnerVisitor::walk(&value, &mut |_| true), Ok(()));
        let deeper = Recursive { owner: FixtureId::First, next: value, _display: String::new };
        assert_eq!(OwnerVisitor::walk(&deeper, &mut |_| true), Err(OwnerWalkError::DepthLimit));
    }

    #[test]
    fn restores_the_record_owner_after_visiting_a_child() {
        let mut record = |_: Claim<'_, FixtureId>| {};
        let mut visitor = OwnerVisitor { record: &mut record, remaining: 3, declared_source: None, error: None };
        visitor
            .in_owner(Some(FixtureId::First), |visitor| {
                visitor.in_owner(Some(FixtureId::Second), |visitor| {
                    visitor.check_context(|id| *id == FixtureId::Second)
                })?;
                visitor.check_context(|id| *id == FixtureId::First)
            })
            .unwrap();
        assert_eq!(visitor.check_context(|_| true), Err(OwnerWalkError::InvalidContext));
    }

    #[test]
    fn derive_validates_with_the_enclosing_source_before_entering_a_child_source() {
        #[derive(EngineOwners)]
        #[engine_owners(api = crate, id = FixtureId, fixed = FixtureId::First)]
        struct Parent(Child);

        #[derive(EngineOwners)]
        #[engine_owners(api = crate, id = FixtureId, fixed = FixtureId::Second, validate = Self::validate)]
        struct Child;

        impl Child {
            fn validate(&self, visitor: &mut OwnerVisitor<'_, FixtureId>) -> OwnerWalkResult {
                visitor.check_context(|id| *id == FixtureId::First)
            }
        }

        let mut owners = Vec::new();
        OwnerVisitor::walk(&Parent(Child), &mut |id| {
            owners.push(*id);
            true
        })
        .unwrap();
        assert_eq!(owners, [FixtureId::First, FixtureId::Second]);
    }
}
