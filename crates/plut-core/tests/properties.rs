//! Property tests for the invariants the rest of the tool assumes.
//!
//! These are small and deterministic: the hash is stable, a client suffix is
//! client code, and a span survives the JSON report.

use std::path::Path;

use plut_core::{RunContext, Span, source_hash};
use proptest::prelude::*;

proptest! {
    #[test]
    fn a_source_hash_is_stable(source in ".*") {
        prop_assert_eq!(source_hash(&source), source_hash(&source));
    }

    #[test]
    fn a_source_hash_distinguishes_an_append(source in "[a-z]{0,32}", suffix in "[a-z]{1,8}") {
        prop_assume!(!source.ends_with(&suffix));
        prop_assert_ne!(source_hash(&source), source_hash(&format!("{source}{suffix}")));
    }

    #[test]
    fn a_client_suffix_is_client(
        segments in proptest::collection::vec("[a-zA-Z0-9_]{1,20}", 0..4),
        name in "[a-zA-Z0-9_]{1,20}",
    ) {
        let prefix = if segments.is_empty() {
            String::new()
        } else {
            format!("{}/", segments.join("/"))
        };
        let path = format!("{prefix}{name}.client.luau");
        prop_assert_eq!(RunContext::resolve(Path::new(&path), ""), RunContext::Client);
    }

    #[test]
    fn a_span_round_trips(start in 0usize..1_000_000, end in 0usize..1_000_000) {
        let text = serde_json::to_string(&Span::new(start, end)).expect("serialize");
        let back: Span = serde_json::from_str(&text).expect("deserialize");
        prop_assert_eq!(back.start, start);
        prop_assert_eq!(back.end, end);
    }
}
