//! Names of tables, indexes and columns in an answer. Everybody may read them, unless one holds a password.
use culprit_model::without_secrets;

pub(super) fn masked(name: &str) -> String {
    without_secrets(name).into_owned()
}
