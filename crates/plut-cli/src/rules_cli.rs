//! `--list-rules`, `--explain` and SARIF rule descriptors.

use std::process::ExitCode;

use crate::color::{outln, report_error, theme};
use crate::{Cli, OutputFormat, TargetLevel};
use plut_report::style::{Role, Theme};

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
        return explain(id);
    }

    if cli.format == OutputFormat::Json {
        return match catalog_json() {
            Ok(text) => {
                println!("{text}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                report_error(format_args!(
                    "could not serialize the rule catalog: {error}"
                ));
                ExitCode::from(2)
            }
        };
    }

    print_table();
    ExitCode::SUCCESS
}

/// Print one rule and exit.
fn explain(id: &str) -> ExitCode {
    let Some(meta) = plut_rules::all_meta()
        .into_iter()
        .find(|meta| meta.id.eq_ignore_ascii_case(id))
    else {
        report_error(format_args!("unknown rule '{id}'"));
        return ExitCode::from(2);
    };

    let theme = theme();
    outln!(
        "{}  {}",
        theme.paint(Role::Accent, true, meta.id),
        theme.paint(Role::Strong, true, meta.name)
    );
    let field = |label: &str, value: &str| {
        outln!(
            "{} {value}",
            theme.paint(Role::Muted, false, &format!("{label}:"))
        );
    };
    field(
        "severity",
        &theme.paint(
            Role::of_severity(meta.severity),
            false,
            meta.severity.as_str(),
        ),
    );
    field("confidence", meta.confidence.as_str());
    field(
        "category",
        meta.category().map_or("-", |category| category.slug()),
    );
    field("targets", meta.targets.label());
    field(
        "default",
        &if meta.default_enabled {
            theme.paint(Role::Accent, false, "on")
        } else {
            theme.paint(Role::Muted, false, "off")
        },
    );
    if let Some(cwe) = meta.cwe {
        field("cwe", &cwe.to_string());
    }
    outln!("{}", meta.summary);
    field(
        "docs",
        &format!(
            "https://xopoiii.github.io/Plut/rules/{}/",
            meta.id.to_ascii_lowercase()
        ),
    );
    ExitCode::SUCCESS
}

/// Print the catalog table.
fn print_table() {
    let theme = theme();
    outln!(
        "{} {} {} {} {} {} {} NAME",
        cell(theme, "ID", 8, Role::Strong, true),
        cell(theme, "SEVERITY", 10, Role::Strong, true),
        cell(theme, "CONF", 8, Role::Strong, true),
        cell(theme, "DEFAULT", 8, Role::Strong, true),
        cell(theme, "TARGETS", 7, Role::Strong, true),
        cell(theme, "CWE", 5, Role::Strong, true),
        cell(theme, "CATEGORY", 22, Role::Strong, true),
    );
    for meta in plut_rules::all_meta() {
        outln!(
            "{} {} {} {} {} {} {} {}",
            cell(theme, meta.id, 8, Role::Accent, true),
            cell(
                theme,
                meta.severity.as_str(),
                10,
                Role::of_severity(meta.severity),
                false
            ),
            cell(theme, meta.confidence.as_str(), 8, Role::Muted, false),
            cell(
                theme,
                if meta.default_enabled { "on" } else { "off" },
                8,
                Role::Muted,
                false
            ),
            cell(theme, meta.targets.label(), 7, Role::Muted, false),
            cell(
                theme,
                &meta
                    .cwe
                    .map_or_else(|| "-".to_owned(), |cwe| cwe.to_string()),
                5,
                Role::Muted,
                false
            ),
            cell(
                theme,
                meta.category().map_or("-", |category| category.slug()),
                22,
                Role::Muted,
                false
            ),
            meta.name
        );
    }
}

/// One padded table cell, painted after padding so the columns stay aligned.
fn cell(theme: Theme, text: &str, width: usize, role: Role, bold: bool) -> String {
    theme.paint(role, bold, &format!("{text:<width$}"))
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
