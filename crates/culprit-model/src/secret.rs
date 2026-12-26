use std::ops::Deref;

use serde::{Deserialize, Deserializer};
pub use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Owned credential material. Its allocation is wiped when the owner drops it.
#[derive(Default)]
pub struct Secret<T: Zeroize = String>(Zeroizing<T>);

impl<T: Zeroize> ZeroizeOnDrop for Secret<T> {}
// The line above is only a promise. This is what keeps it.
const _: fn(Secret) -> Zeroizing<String> = |secret| secret.0;

/// Stop the build when the type has this trait, by a derive or by hand. For a type that holds a credential.
///
/// Rust allows two implementations of `Never` only as long as they can't meet, so as long as the type has no such trait.
#[macro_export]
macro_rules! never_implements {
    ($holder:ty: $forbidden:path $(; $param:ident: $bound:path)?) => {
        const _: () = {
            #[allow(dead_code, reason = "Nobody uses it. It has to compile")]
            trait Never {}
            impl<T: $forbidden + ?Sized> Never for T {}
            impl$(<$param: $bound>)? Never for $holder {}
        };
    };
}
// Whoever holds a secret can't derive these either.
never_implements!(Secret<T>: std::fmt::Debug; T: Zeroize);
never_implements!(Secret<T>: std::fmt::Display; T: Zeroize);
never_implements!(Secret<T>: serde::Serialize; T: Zeroize);
never_implements!(Secret<T>: Clone; T: Zeroize);
// It would open a secret without a call that dev/budgets.py could count.
never_implements!(Secret<T>: Deref; T: Zeroize);

impl<T: Zeroize> Secret<T> {
    pub fn new(value: T) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose_value(&self) -> &T {
        &self.0
    }

    pub fn expose_value_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl Secret<String> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<T: Zeroize + Deref> Secret<T> {
    pub fn expose_secret(&self) -> &T::Target {
        &self.0
    }
}

impl<T: Zeroize + Clone> Secret<T> {
    pub fn copy_secret(&self) -> Self {
        Self(self.0.clone())
    }
}

impl From<String> for Secret {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for Secret {
    fn from(value: &str) -> Self {
        Self::new(value.to_owned())
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::from)
    }
}
