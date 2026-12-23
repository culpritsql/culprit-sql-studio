use std::ops::Deref;

use serde::{Deserialize, Deserializer};
pub use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Owned credential material. Its allocation is wiped when the owner drops it.
#[derive(Default)]
pub struct Secret<T: Zeroize = String>(Zeroizing<T>);

impl<T: Zeroize> ZeroizeOnDrop for Secret<T> {}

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
