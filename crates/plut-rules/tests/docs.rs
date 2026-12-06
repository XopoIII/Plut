//! Every built-in rule has a doc page with a rendered finding example.

use std::fs;
use std::path::Path;

#[test]
fn every_rule_has_a_doc_page_with_a_rendered_example() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let docs = root.join("docs/src/content/docs/rules");

    for rule in plut_rules::registry() {
        let meta = rule.meta();
        let path = docs.join(format!("{}.md", meta.id));
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|_| panic!("missing doc page for {}", meta.id));

        let rendered = text.contains(&format!("warning[{}]", meta.id))
            || text.contains(&format!("error[{}]", meta.id));
        assert!(
            rendered,
            "{} has no rendered finding example in {}",
            meta.id,
            path.display()
        );
    }
}
