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
pub const MAX_DISTINCT_OWNERS: usize = 128;
pub const MAX_DEFERRED_SOURCE_CHECKS: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnerWalkError {
    Refused,
    DepthLimit,
    ClaimLimit,
    InvalidContext,
}

pub type OwnerWalkResult<T = ()> = Result<T, OwnerWalkError>;

pub trait EngineOwners<Id> {
    /// The fixed owner declared by this type, if it has one independently of the value.
    const FIXED_OWNER: Option<Id> = None;

    fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, Id>) -> OwnerWalkResult;
}

mod erased {
    pub trait Sealed<Id> {}
    impl<Id, T: super::EngineOwners<Id>> Sealed<Id> for T {}
}

/// Object-safe traversal for evidence whose concrete owner is selected at runtime.
pub trait ErasedEngineOwners<Id>: erased::Sealed<Id> {
    fn visit_erased_owners(&self, visitor: &mut OwnerVisitor<'_, Id>) -> OwnerWalkResult;
}

impl<Id, T: EngineOwners<Id>> ErasedEngineOwners<Id> for T {
    fn visit_erased_owners(&self, visitor: &mut OwnerVisitor<'_, Id>) -> OwnerWalkResult {
        self.visit_engine_owners(visitor)
    }
}

/// A shared trait object traverses its concrete fields on every admission.
pub struct SharedEvidence<T: ?Sized>(pub Arc<T>);

impl<T: ?Sized> Clone for SharedEvidence<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<Id, T: ErasedEngineOwners<Id> + ?Sized> EngineOwners<Id> for SharedEvidence<T> {
    fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, Id>) -> OwnerWalkResult {
        self.0.visit_erased_owners(visitor)
    }
}

/// A deferred source policy's static identity and callback travel together.
pub struct SourceCheck<Id> {
    pub name: &'static str,
    pub check: fn(&Id) -> bool,
}

// Copy the static address and callback so collecting claims doesn't require every Id type to be 'static.
type DeferredCheck<Id> = (usize, fn(&Id) -> bool);

enum Claim<'a, Id> {
    Owner(&'a Id),
    SourceCheck(&'a Id, DeferredCheck<Id>),
}

/// A structurally valid value's distinct owner claims in first-occurrence order.
pub struct OwnerClaims<Id> {
    owners: Vec<Id>,
    source_checks: Vec<(Id, DeferredCheck<Id>)>,
}

impl<Id> OwnerClaims<Id> {
    pub fn owners(&self) -> &[Id] {
        &self.owners
    }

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
        if self.source_checks.iter().any(|(id, (_, check))| !check(id)) {
            return Err(invalid_source());
        }
        Ok(())
    }
}

pub struct OwnerVisitor<'a, Id> {
    record: &'a mut dyn FnMut(Claim<'_, Id>) -> OwnerWalkResult,
    remaining: u16,
    declared_source: Option<Id>,
    bound_source: Option<Id>,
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
                push_distinct(&mut claims.owners, MAX_DISTINCT_OWNERS, |seen| seen == id, || id.clone())
            }
            Claim::SourceCheck(id, (identity, check)) => push_distinct(
                &mut claims.source_checks,
                MAX_DEFERRED_SOURCE_CHECKS,
                |(seen, (prior, _))| seen == id && *prior == identity,
                || (id.clone(), (identity, check)),
            ),
        };
        let mut visitor = OwnerVisitor {
            record: &mut record,
            remaining: MAX_OWNER_DEPTH,
            declared_source: None,
            bound_source: None,
            error: None,
        };
        let result = value.visit_engine_owners(&mut visitor);
        visitor.error.map_or(result, Err)?;
        Ok(claims)
    }

    pub fn claim(&mut self, id: &Id) -> OwnerWalkResult
    where
        Id: PartialEq,
    {
        self.ensure_running()?;
        if self.bound_source.as_ref().is_some_and(|source| source != id) {
            return self.stop(OwnerWalkError::InvalidContext);
        }
        (self.record)(Claim::Owner(id)).or_else(|error| self.stop(error))
    }

    /// The enclosing record's declared source for structural comparisons. This carries no admission or policy.
    pub fn owner(&self) -> Option<&Id> {
        self.declared_source.as_ref()
    }

    pub fn check_context(&mut self, accepts: impl FnOnce(&Id) -> bool) -> OwnerWalkResult {
        self.ensure_running()?;
        if self.owner().is_some_and(accepts) { Ok(()) } else { self.stop(OwnerWalkError::InvalidContext) }
    }

    /// A native value must match the enclosing source. A standalone value declares its own owner.
    pub fn check_or_claim_owner(&mut self, expected: &Id) -> OwnerWalkResult
    where
        Id: PartialEq,
    {
        if self.owner().is_some() { self.check_context(|owner| owner == expected) } else { self.claim(expected) }
    }

    /// Validate record integrity before claiming the owner established by that record.
    pub fn check_integrity(&mut self, valid: bool) -> OwnerWalkResult {
        self.ensure_running()?;
        if valid { Ok(()) } else { self.stop(OwnerWalkError::InvalidContext) }
    }

    /// Nominal levels available to children of the current object.
    pub fn remaining_depth(&self) -> u16 {
        self.remaining
    }

    pub fn check_depth(&mut self, within_limit: bool) -> OwnerWalkResult {
        self.ensure_running()?;
        if within_limit { Ok(()) } else { self.stop(OwnerWalkError::DepthLimit) }
    }

    /// Defer a source-specific capability check until every collected owner has been admitted.
    pub fn check_admitted_source(&mut self, descriptor: &'static SourceCheck<Id>) -> OwnerWalkResult {
        self.ensure_running()?;
        let Some(id) = self.declared_source.as_ref() else { return self.stop(OwnerWalkError::InvalidContext) };
        let identity = std::ptr::from_ref(descriptor).addr();
        (self.record)(Claim::SourceCheck(id, (identity, descriptor.check))).or_else(|error| self.stop(error))
    }

    /// A snapshot's native descendants belong to the same source, including nested records that
    /// declare their own owner. Claiming a different engine inside this scope is a structural error.
    pub fn in_source(&mut self, id: Id, visit: impl FnOnce(&mut Self) -> OwnerWalkResult) -> OwnerWalkResult
    where
        Id: Clone + Eq,
    {
        self.claim(&id)?;
        let enclosing = self.bound_source.replace(id.clone());
        let result = self.visit_owner(id, visit);
        self.bound_source = enclosing;
        result
    }

    /// The parser can require additional roster entries in its admission hook. The
    /// stored fields still belong to the parser, including when a hook names another engine.
    pub fn in_attachment(
        &mut self,
        id: Id,
        admit: impl FnOnce(&mut Self) -> OwnerWalkResult,
        visit: impl FnOnce(&mut Self) -> OwnerWalkResult,
    ) -> OwnerWalkResult
    where
        Id: Clone + Eq,
    {
        let enclosing = self.bound_source.take();
        let result = self.in_owner(Some(id.clone()), |visitor| {
            admit(visitor)?;
            visitor.bound_source = Some(id);
            visit(visitor)
        });
        self.bound_source = enclosing;
        result
    }

    pub fn in_owner(&mut self, id: Option<Id>, visit: impl FnOnce(&mut Self) -> OwnerWalkResult) -> OwnerWalkResult
    where
        Id: PartialEq,
    {
        let Some(id) = id else { return visit(self) };
        self.claim(&id)?;
        self.visit_owner(id, visit)
    }

    fn visit_owner(&mut self, id: Id, visit: impl FnOnce(&mut Self) -> OwnerWalkResult) -> OwnerWalkResult {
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

fn push_distinct<T>(
    seen: &mut Vec<T>,
    capacity: usize,
    matches: impl FnMut(&T) -> bool,
    entry: impl FnOnce() -> T,
) -> OwnerWalkResult {
    if seen.iter().any(matches) {
        return Ok(());
    }
    if seen.len() == capacity {
        return Err(OwnerWalkError::ClaimLimit);
    }
    seen.push(entry());
    Ok(())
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
    std::num::NonZeroU32,
    std::num::NonZeroU64,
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

    #[test]
    fn erased_evidence_preserves_every_nested_owner() {
        let evidence: Arc<dyn ErasedEngineOwners<FixtureId>> = Arc::new((FixtureId::First, FixtureId::Second));
        let shared = SharedEvidence(evidence);
        assert!(OwnerVisitor::walk(&shared, &mut |_| true).is_ok());
        assert_eq!(
            OwnerVisitor::walk(&shared.clone(), &mut |id| *id == FixtureId::First),
            Err(OwnerWalkError::Refused)
        );
    }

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
    fn limits_distinct_owners_before_any_admission() {
        struct Owners(Vec<usize>);
        impl EngineOwners<usize> for Owners {
            fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, usize>) -> OwnerWalkResult {
                for id in &self.0 {
                    visitor.claim(id)?;
                }
                Ok(())
            }
        }

        let mut value = Owners((0..MAX_DISTINCT_OWNERS).chain(0..MAX_DISTINCT_OWNERS).collect());
        let mut seen = Vec::new();
        assert_eq!(
            OwnerVisitor::walk(&value, &mut |id| {
                seen.push(*id);
                true
            }),
            Ok(())
        );
        assert_eq!(seen, (0..MAX_DISTINCT_OWNERS).collect::<Vec<_>>());
        value.0.push(MAX_DISTINCT_OWNERS);
        assert_eq!(
            OwnerVisitor::walk(&value, &mut |_| panic!("capacity failure must precede membership")),
            Err(OwnerWalkError::ClaimLimit)
        );
    }

    #[test]
    fn deferred_checks_have_their_own_bound_and_keep_distinct_checks_for_one_owner() {
        use std::cell::{Cell, RefCell};
        thread_local! {
            static COUNT: Cell<usize> = const { Cell::new(0) };
            static TRACE: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
        }
        static CHECKS: [SourceCheck<FixtureId>; MAX_DEFERRED_SOURCE_CHECKS + 1] =
            [const { SourceCheck { name: "test check", check: count } }; MAX_DEFERRED_SOURCE_CHECKS + 1];
        fn count(_: &FixtureId) -> bool {
            COUNT.set(COUNT.get() + 1);
            true
        }
        fn first(_: &FixtureId) -> bool {
            TRACE.with(|trace| trace.borrow_mut().push("first"));
            true
        }
        fn second(_: &FixtureId) -> bool {
            TRACE.with(|trace| trace.borrow_mut().push("second"));
            false
        }
        static FIRST: SourceCheck<FixtureId> = SourceCheck { name: "test check", check: first };
        static SECOND: SourceCheck<FixtureId> = SourceCheck { name: "test check", check: second };
        struct Deferred(usize);
        impl EngineOwners<FixtureId> for Deferred {
            fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, FixtureId>) -> OwnerWalkResult {
                visitor.in_owner(Some(FixtureId::First), |visitor| {
                    for check in CHECKS.iter().take(self.0) {
                        visitor.check_admitted_source(check)?;
                        visitor.check_admitted_source(check)?;
                    }
                    Ok(())
                })
            }
        }
        assert_eq!(OwnerVisitor::walk(&Deferred(MAX_DEFERRED_SOURCE_CHECKS), &mut |_| true), Ok(()));
        assert_eq!(COUNT.get(), MAX_DEFERRED_SOURCE_CHECKS);
        assert_eq!(
            OwnerVisitor::walk(&Deferred(MAX_DEFERRED_SOURCE_CHECKS + 1), &mut |_| panic!("overfull")),
            Err(OwnerWalkError::ClaimLimit)
        );
        assert_eq!(COUNT.get(), MAX_DEFERRED_SOURCE_CHECKS);

        struct Trace;
        impl EngineOwners<FixtureId> for Trace {
            fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, FixtureId>) -> OwnerWalkResult {
                visitor.in_owner(Some(FixtureId::First), |visitor| {
                    visitor.check_admitted_source(&FIRST)?;
                    visitor.check_admitted_source(&FIRST)?;
                    visitor.check_admitted_source(&SECOND)?;
                    visitor.claim(&FixtureId::Second)
                })
            }
        }
        assert_eq!(
            OwnerVisitor::walk(&Trace, &mut |id| {
                TRACE
                    .with(|trace| trace.borrow_mut().push(if *id == FixtureId::First { "owner 1" } else { "owner 2" }));
                *id != FixtureId::Second
            }),
            Err(OwnerWalkError::Refused)
        );
        assert_eq!(TRACE.take(), ["owner 1", "owner 2"]);
        assert_eq!(OwnerVisitor::walk(&Trace, &mut |_| true), Err(OwnerWalkError::InvalidContext));
        assert_eq!(TRACE.take(), ["first", "second"]);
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
    fn a_source_constrains_nested_owners_and_restores_its_scope_after_an_attachment() {
        #[derive(EngineOwners)]
        #[engine_owners(api = crate, id = FixtureId, source = Self::owner)]
        struct Source(Attachment, FixtureId);

        impl Source {
            fn owner(&self) -> FixtureId {
                FixtureId::First
            }
        }

        #[derive(EngineOwners)]
        #[engine_owners(api = crate, id = FixtureId, attachment = Self::owner, validate = Self::admit)]
        struct Attachment(FixtureId);
        impl Attachment {
            fn admit(&self, visitor: &mut OwnerVisitor<'_, FixtureId>) -> OwnerWalkResult {
                visitor.check_context(|id| id == &FixtureId::Second)?;
                visitor.claim(&FixtureId::Third)
            }

            fn owner(&self) -> FixtureId {
                FixtureId::Second
            }
        }
        let valid = Source(Attachment(FixtureId::Second), FixtureId::First);
        let claims = OwnerVisitor::collect(&valid).unwrap();
        assert_eq!(claims.owners(), &[FixtureId::First, FixtureId::Second, FixtureId::Third]);
        assert_eq!(OwnerVisitor::walk(&valid, &mut |id| id == &FixtureId::First), Err(OwnerWalkError::Refused));
        for invalid in [
            Source(Attachment(FixtureId::First), FixtureId::First),
            Source(Attachment(FixtureId::Second), FixtureId::Second),
        ] {
            assert_eq!(OwnerVisitor::walk(&invalid, &mut |_| true), Err(OwnerWalkError::InvalidContext));
        }
    }

    #[test]
    fn restores_the_record_owner_after_visiting_a_child() {
        let mut record = |_: Claim<'_, FixtureId>| Ok(());
        let mut visitor =
            OwnerVisitor { record: &mut record, remaining: 3, declared_source: None, bound_source: None, error: None };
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
