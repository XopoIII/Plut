//! Rule switches from the config, the environment and the command line.

use std::collections::BTreeMap;

use plut_core::Config;

/// Rule switches, with `PLUT_ALL_RULES=1` turning every rule on. Development mode
/// shows what the scanner has before a rule's default is decided.
pub(crate) fn switches(config: &Config) -> BTreeMap<String, String> {
    switches_with(config, false)
}

/// Rule switches with an explicit `--all-rules` flag in addition to the environment.
pub(crate) fn switches_with(config: &Config, force_all: bool) -> BTreeMap<String, String> {
    switches_selected(config, force_all, &[], &[])
}

/// The first test or skip ID that no built-in rule owns. A typo must not silently turn
/// the whole scan off, so the command line rejects it before analysis starts.
pub(crate) fn unknown_selection(tests: &[String], skips: &[String]) -> Option<String> {
    let known = plut_rules::all_on();
    tests
        .iter()
        .chain(skips)
        .find(|id| !known.keys().any(|key| key.eq_ignore_ascii_case(id)))
        .cloned()
}

/// The catalog spelling of an ID: `gb403` becomes `GB403`. A value the catalog does not
/// own is returned unchanged; `unknown_selection` has already refused it on the CLI.
fn canonical(known: &BTreeMap<String, String>, id: &str) -> String {
    known
        .keys()
        .find(|key| key.eq_ignore_ascii_case(id))
        .cloned()
        .unwrap_or_else(|| id.to_owned())
}

/// Rule switches with CLI test/skip selection.
pub(crate) fn switches_selected(
    config: &Config,
    force_all: bool,
    tests: &[String],
    skips: &[String],
) -> BTreeMap<String, String> {
    let all = force_all
        || std::env::var("PLUT_ALL_RULES").is_ok_and(|value| value == "1" || value == "true");

    let known = plut_rules::all_on();
    let mut switches = if all || !tests.is_empty() {
        known.clone()
    } else {
        config.rules.clone()
    };

    if !tests.is_empty() {
        for value in switches.values_mut() {
            "off".clone_into(value);
        }
        for id in tests {
            switches.insert(canonical(&known, id), "on".to_owned());
        }
    }
    for id in skips {
        switches.insert(canonical(&known, id), "off".to_owned());
    }

    switches
}

#[cfg(test)]
mod tests {
    use super::{switches_selected, unknown_selection};
    use plut_core::Config;

    #[test]
    fn tests_select_only_the_named_rules() {
        let config = Config::default();
        let switches = switches_selected(&config, false, &["GB201".to_owned()], &[]);
        assert_eq!(switches.get("GB201").map(String::as_str), Some("on"));
        assert_eq!(switches.get("GB101").map(String::as_str), Some("off"));
    }

    #[test]
    fn skips_turn_a_rule_off() {
        let config = Config::default();
        let switches = switches_selected(&config, false, &[], &["GB204".to_owned()]);
        assert_eq!(switches.get("GB204").map(String::as_str), Some("off"));
    }

    #[test]
    fn rule_ids_are_case_insensitive() {
        let config = Config::default();
        let switches = switches_selected(&config, false, &["gb403".to_owned()], &[]);
        assert_eq!(switches.get("GB403").map(String::as_str), Some("on"));
        assert_eq!(switches.get("gb403"), None);
    }

    #[test]
    fn an_unknown_test_id_is_reported() {
        assert_eq!(
            unknown_selection(&["ZZ999".to_owned()], &[]),
            Some("ZZ999".to_owned())
        );
        assert_eq!(unknown_selection(&["GB403".to_owned()], &[]), None);
    }

    #[test]
    fn an_unknown_skip_id_is_reported() {
        assert_eq!(
            unknown_selection(&[], &["ZZ999".to_owned()]),
            Some("ZZ999".to_owned())
        );
        assert_eq!(unknown_selection(&[], &["LNB001".to_owned()]), None);
    }

    #[test]
    fn every_builtin_id_is_known() {
        let ids: Vec<String> = plut_rules::all_on().into_keys().collect();
        assert_eq!(unknown_selection(&ids, &ids), None);
    }
}
