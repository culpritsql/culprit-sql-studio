//! Why nobody knows which server an answer came from. Both a source's coverage and a refused read say it.
use crate::{i18n::Message, redact::is_state_word};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// An answer whose rows can't be tied to one server process, because the server gave no usable value that
/// names it. Names only.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub struct UnplacedAnswer {
    /// The missing value, by the server's own name for it.
    pub missing: String,
    /// The product or service tier that the server named. Absent if it named none, or none that can be shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub product: Option<String>,
    /// The right that shows the value, if that is what the login lacks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub right: Option<String>,
}

impl UnplacedAnswer {
    pub fn new(missing: &str, product: Option<&str>) -> Self {
        let product = product.filter(|name| is_state_word(name));
        Self { missing: missing.into(), product: product.map(str::to_owned), right: None }
    }

    pub fn needs(mut self, right: &str) -> Self {
        self.right = Some(right.into());
        self
    }

    pub fn message(&self) -> Message {
        let missing = &self.missing;
        match (&self.product, &self.right) {
            (Some(product), Some(right)) => {
                crate::message!(
                    "collection.unplaced.product_permission",
                    product = product,
                    missing = missing,
                    permission = right
                )
            }
            (Some(product), None) => {
                crate::message!("collection.unplaced.product", product = product, missing = missing)
            }
            (None, Some(right)) => {
                crate::message!("collection.unplaced.permission", missing = missing, permission = right)
            }
            (None, None) => crate::message!("collection.unplaced.value", missing = missing),
        }
    }

    pub(crate) fn is_valid(&self) -> bool {
        !self.missing.is_empty()
            && self.product.as_deref().is_none_or(is_state_word)
            && self.right.as_deref().is_none_or(|right| !right.is_empty())
    }
}
