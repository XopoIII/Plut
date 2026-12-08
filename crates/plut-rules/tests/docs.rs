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

#[test]
fn the_rule_catalog_matches_the_rule_set() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = fs::read_to_string(root.join("docs/src/rule-catalog.json"))
        .expect("docs/src/rule-catalog.json; run sh scripts/rule-catalog.sh");
    let document: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");

    let categories = document["categories"].as_array().expect("categories");
    let actual: Vec<&str> = categories
        .iter()
        .map(|category| category["slug"].as_str().expect("slug"))
        .collect();
    let expected: Vec<&str> = plut_rules::Category::ALL
        .iter()
        .copied()
        .map(plut_rules::Category::slug)
        .collect();
    assert_eq!(actual, expected, "category order or names changed");

    let rules = document["rules"].as_array().expect("rules");
    let mut ids: Vec<&str> = rules
        .iter()
        .map(|rule| rule["id"].as_str().expect("id"))
        .collect();
    ids.sort_unstable();
    let mut expected_ids: Vec<&str> = plut_rules::all_meta().iter().map(|meta| meta.id).collect();
    expected_ids.push("GB000");
    expected_ids.sort_unstable();
    assert_eq!(ids, expected_ids, "the catalog is stale");

    for rule in rules {
        let id = rule["id"].as_str().expect("id");
        let category = rule["category"].as_str().expect("category");
        assert_eq!(
            Some(category),
            plut_rules::category_for(id).map(plut_rules::Category::slug),
            "{id} has the wrong category"
        );
        let doc = format!("rules/{}", id.to_ascii_lowercase());
        assert_eq!(
            rule["doc"].as_str(),
            Some(doc.as_str()),
            "{id} has the wrong doc"
        );
    }
}

#[test]
fn the_rules_index_table_matches_the_catalog() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = fs::read_to_string(root.join("docs/src/content/docs/rules/index.md"))
        .expect("docs/src/content/docs/rules/index.md");

    for meta in plut_rules::all_meta() {
        let link = format!("| [{}]", meta.id);
        let row = text
            .lines()
            .find(|line| line.starts_with(&link))
            .unwrap_or_else(|| panic!("no table row for {}", meta.id));
        let columns: Vec<&str> = row.split('|').map(str::trim).collect();
        let cwe = meta
            .cwe
            .map_or_else(|| "-".to_owned(), |cwe| cwe.to_string());

        assert_eq!(columns[3], meta.severity.as_str(), "{} severity", meta.id);
        assert_eq!(
            columns[4],
            meta.confidence.as_str(),
            "{} confidence",
            meta.id
        );
        assert_eq!(columns[6], cwe, "{} CWE", meta.id);
        assert_eq!(
            columns[7],
            if meta.default_enabled { "on" } else { "off" },
            "{} default",
            meta.id
        );
    }
}
