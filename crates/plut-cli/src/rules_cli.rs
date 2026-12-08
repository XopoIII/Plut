//! `--list-rules`, `--explain` and SARIF rule descriptors.

use std::process::ExitCode;

use crate::{Cli, OutputFormat, TargetLevel};

/// Resolve `[project] targets` and the `--target` overrides.
pub(crate) fn resolve_targets(
    config: &plut_core::Config,
    plain: bool,
    cli_targets: &[TargetLevel],
) -> Vec<plut_core::Target> {
    if cli_targets.is_empty() {
        config.project.targets.resolve(plain)
    } else {
        cli_targets.iter().copied().map(Into::into).collect()
    }
}

/// Build the SARIF `tool.driver.rules` descriptors.
pub(crate) fn rule_infos() -> Vec<plut_report::sarif::RuleInfo> {
    let mut rules: Vec<plut_report::sarif::RuleInfo> = plut_rules::all_meta()
        .into_iter()
        .map(|meta| plut_report::sarif::RuleInfo {
            id: meta.id.to_owned(),
            name: meta.name.to_owned(),
            summary: meta.summary.to_owned(),
            severity: meta.severity,
            confidence: meta.confidence,
            cwe: meta.cwe,
        })
        .collect();
    rules.push(plut_report::sarif::RuleInfo {
        id: "GB000".to_owned(),
        name: "file-not-analyzed".to_owned(),
        summary: "a file could not be read or parsed".to_owned(),
        severity: plut_core::Severity::Error,
        confidence: plut_core::Confidence::High,
        cwe: None,
    });
    rules
}

/// The rule catalog as a JSON document: the categories in documentation order and one
/// entry per rule, `GB000` included. Consumed by the documentation generator.
pub(crate) fn catalog_json() -> Result<String, serde_json::Error> {
    let mut rules = vec![serde_json::json!({
        "id": "GB000",
        "name": "file-not-analyzed",
        "severity": "error",
        "confidence": "high",
        "default": true,
        "targets": ["roblox", "lute", "luneblox", "bare"],
        "cwe": null,
        "category": "infrastructure",
        "doc": "rules/gb000",
    })];
    rules.extend(plut_rules::all_meta().into_iter().map(|meta| {
        serde_json::json!({
            "id": meta.id,
            "name": meta.name,
            "severity": meta.severity.as_str(),
            "confidence": meta.confidence.as_str(),
            "default": meta.default_enabled,
            "targets": meta.targets.targets().into_iter().map(plut_core::Target::as_str).collect::<Vec<_>>(),
            "cwe": meta.cwe,
            "category": meta.category().map(plut_rules::Category::slug),
            "doc": format!("rules/{}", meta.id.to_ascii_lowercase()),
        })
    }));
    let categories: Vec<serde_json::Value> = plut_rules::Category::ALL
        .iter()
        .map(|category| serde_json::json!({"slug": category.slug(), "label": category.label()}))
        .collect();

    serde_json::to_string_pretty(&serde_json::json!({
        "categories": categories,
        "rules": rules,
    }))
}

/// Print the rule catalog or one rule and exit.
pub(crate) fn rules_info(cli: &Cli) -> ExitCode {
    if let Some(id) = &cli.explain {
        let Some(meta) = plut_rules::all_meta()
            .into_iter()
            .find(|meta| meta.id.eq_ignore_ascii_case(id))
        else {
            eprintln!("plut: unknown rule '{id}'");
            return ExitCode::from(2);
        };

        println!("{}  {}", meta.id, meta.name);
        println!("severity: {}", meta.severity.as_str());
        println!("confidence: {}", meta.confidence.as_str());
        println!(
            "category: {}",
            meta.category().map_or("-", |category| category.slug())
        );
        println!("targets: {}", meta.targets.label());
        println!(
            "default: {}",
            if meta.default_enabled { "on" } else { "off" }
        );
        if let Some(cwe) = meta.cwe {
            println!("cwe: {cwe}");
        }
        println!("{}", meta.summary);
        println!(
            "docs: https://xopoiii.github.io/Plut/rules/{}/",
            meta.id.to_ascii_lowercase()
        );
        return ExitCode::SUCCESS;
    }

    if cli.format == OutputFormat::Json {
        return match catalog_json() {
            Ok(text) => {
                println!("{text}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("plut: could not serialize the rule catalog: {error}");
                ExitCode::from(2)
            }
        };
    }

    println!(
        "{:<8} {:<10} {:<8} {:<8} {:<7} {:<5} {:<22} NAME",
        "ID", "SEVERITY", "CONF", "DEFAULT", "TARGETS", "CWE", "CATEGORY"
    );
    for meta in plut_rules::all_meta() {
        println!(
            "{:<8} {:<10} {:<8} {:<8} {:<7} {:<5} {:<22} {}",
            meta.id,
            meta.severity.as_str(),
            meta.confidence.as_str(),
            if meta.default_enabled { "on" } else { "off" },
            meta.targets.label(),
            meta.cwe
                .map_or_else(|| "-".to_owned(), |cwe| cwe.to_string()),
            meta.category().map_or("-", |category| category.slug()),
            meta.name
        );
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::catalog_json;

    #[test]
    fn the_catalog_has_every_category_and_every_rule() {
        let text = catalog_json().expect("catalog");
        let document: serde_json::Value = serde_json::from_str(&text).expect("json");

        assert_eq!(
            document["categories"].as_array().expect("categories").len(),
            plut_rules::Category::ALL.len()
        );

        let rules = document["rules"].as_array().expect("rules");
        assert_eq!(rules.len(), plut_rules::all_meta().len() + 1);
        assert_eq!(rules[0]["id"], "GB000");
        assert!(rules.iter().all(|rule| rule["category"].is_string()));
    }
}
