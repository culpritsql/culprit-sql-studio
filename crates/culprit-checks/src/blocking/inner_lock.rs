//! A statement can take a lock through something that it runs or uses: a function, a trigger, a foreign key. Whoever reads
//! its text can't see why it is said to have the lock, so the answer explains that.
use culprit_model::sql::leading_keyword;
use culprit_protocol::derived_diagnosis::participants::DerivedInnerLock;

/// What the reader has to know beside this whole `text`. `objects` are those that others wait for behind the statement, as
/// far as the server names them.
pub(super) fn of<'o>(text: &str, objects: impl IntoIterator<Item = &'o str>) -> Option<DerivedInnerLock> {
    if only_calls(text) {
        return Some(DerivedInnerLock::Call);
    }
    let text = text.to_lowercase();
    let mut objects = objects.into_iter();
    let object = objects.find(|object| !text.contains(&own_name(object)))?;
    Some(DerivedInnerLock::Unnamed { object: object.to_owned() })
}

/// A `SELECT` that reads no table has no lock of its own either.
fn only_calls(text: &str) -> bool {
    let has_from =
        || text.split(|c: char| !c.is_alphanumeric() && c != '_').any(|word| word.eq_ignore_ascii_case("FROM"));
    match leading_keyword(text).as_deref() {
        Some("call" | "do") => true,
        Some("select") => !has_from(),
        _ => false,
    }
}

/// Without its schema and its quotes, because a text can leave them out. Any trace of it in the text counts.
fn own_name(object: &str) -> String {
    let name = object.rsplit('.').next().unwrap_or_default();
    name.trim_matches(['"', '`', '[', ']']).to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whoever_reads_the_text_learns_why_a_lock_that_it_does_not_show_is_of_the_statement() {
        let on = |text: &str, object: &'static str| of(text, [object]);
        for text in
            ["CALL close_shop($1)", "DO $$ BEGIN UPDATE orders SET n=1; END $$", "/* app */ select close_shop(42)"]
        {
            assert_eq!(on(text, "shop.orders"), Some(DerivedInnerLock::Call), "{text}");
        }
        let unnamed = |object: &str| Some(DerivedInnerLock::Unnamed { object: object.into() });
        assert_eq!(on("DELETE FROM customers WHERE id = $1", "shop.orders"), unnamed("shop.orders"));
        assert_eq!(on("SELECT close_shop(id) FROM shops", "shop.orders"), unnamed("shop.orders"));
        assert_eq!(of("UPDATE orders SET n = 1", ["shop.orders", "shop.log"]), unnamed("shop.log"));

        for text in
            ["UPDATE orders SET n = 1", "UPDATE \"shop\".\"Orders\" SET n = 1", "UPDATE [dbo].[orders] SET n = 1"]
        {
            assert_eq!(on(text, "shop.orders"), None, "{text}");
        }
        assert_eq!(on("UPDATE \"open.orders\" SET n = 1", "shop.\"open.orders\""), None);
        assert_eq!(of("UPDATE orders SET n = 1", []), None, "the server doesn't say on what the lock is");
    }
}
