//! Text helpers shared by the rules that classify untyped remote parameters.
//!
//! A remote parameter carries every tag, so a rule cannot tell a string from a table
//! or a number. These helpers only guess when the binding name says what the value is;
//! an ambiguous name is left to a rule with a typed source.

/// The kind a binding name suggests, or `None` when the name says nothing.
#[must_use]
pub(crate) fn ambiguous_kind(value: &str) -> Option<&'static str> {
    let value = value.to_ascii_lowercase();
    if [
        "payload", "table", "data", "list", "items", "settings", "config",
    ]
    .iter()
    .any(|word| value.contains(word))
    {
        return Some("table");
    }
    if [
        "name",
        "text",
        "message",
        "label",
        "title",
        "description",
        "string",
        "str",
    ]
    .iter()
    .any(|word| value.contains(word))
    {
        return Some("string");
    }
    if [
        "amount", "price", "quantity", "count", "damage", "coins", "value", "number", "num",
    ]
    .iter()
    .any(|word| value.contains(word))
    {
        return Some("number");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::ambiguous_kind;

    #[test]
    fn a_name_that_says_text_is_a_string() {
        assert_eq!(ambiguous_kind("message"), Some("string"));
        assert_eq!(ambiguous_kind("playerName"), Some("string"));
    }

    #[test]
    fn a_name_that_says_payload_is_a_table() {
        assert_eq!(ambiguous_kind("payload"), Some("table"));
    }

    #[test]
    fn a_name_that_says_nothing_is_unknown() {
        assert_eq!(ambiguous_kind("x"), None);
    }
}
