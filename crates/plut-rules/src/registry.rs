//! Built-in rule registry, target filtering and `all_meta` / `all_on` helpers.

use std::collections::BTreeMap;

use crate::{
    Rule, RuleMeta, TargetMask, gb101, gb102, gb103, gb104, gb105, gb106, gb107, gb108, gb109,
    gb110, gb111, gb112, gb113, gb114, gb115, gb116, gb117, gb118, gb119, gb120, gb121, gb122,
    gb123, gb124, gb125, gb126, gb127, gb128, gb129, gb130, gb201, gb202, gb203, gb204, gb205,
    gb206, gb207, gb208, gb209, gb210, gb301, gb302, gb303, gb304, gb306, gb307, gb308, gb309,
    gb310, gb311, gb401, gb402, gb403, gb404, gb501, gb502, gb503, gb504, gb601, gb602, gb603,
    gb604, gb605, gb901, gb902, gb903, gb904, gb905, gb906, idl, luneblox, lute,
};

static RULES: &[&dyn Rule] = &[
    &gb101::Gb101,
    &gb102::Gb102,
    &gb104::Gb104,
    &gb105::Gb105,
    &gb106::Gb106,
    &gb107::Gb107,
    &gb108::Gb108,
    &gb109::Gb109,
    &gb110::Gb110,
    &gb111::Gb111,
    &gb112::Gb112,
    &gb113::Gb113,
    &gb114::Gb114,
    &gb115::Gb115,
    &gb117::Gb117,
    &gb118::Gb118,
    &gb119::Gb119,
    &gb121::Gb121,
    &gb122::Gb122,
    &gb123::Gb123,
    &gb124::Gb124,
    &gb125::Gb125,
    &gb126::Gb126,
    &gb127::Gb127,
    &gb128::Gb128,
    &gb129::Gb129,
    &gb130::Gb130,
    &gb201::Gb201,
    &gb202::Gb202,
    &gb203::Gb203,
    &gb204::Gb204,
    &gb205::Gb205,
    &gb206::Gb206,
    &gb207::Gb207,
    &gb208::Gb208,
    &gb209::Gb209,
    &gb210::Gb210,
    &gb301::Gb301,
    &gb302::Gb302,
    &gb303::Gb303,
    &gb304::Gb304,
    &gb306::Gb306,
    &gb307::Gb307,
    &gb308::Gb308,
    &gb309::Gb309,
    &gb310::Gb310,
    &gb401::Gb401,
    &gb402::Gb402,
    &gb403::Gb403,
    &gb404::Gb404,
    &gb501::Gb501,
    &gb502::Gb502,
    &gb503::Gb503,
    &gb504::Gb504,
    &gb602::Gb602,
    &gb901::Gb901,
    &gb903::Gb903,
    &gb904::Gb904,
    &gb905::Gb905,
    &gb906::Gb906,
    &luneblox::Lnb001,
    &luneblox::Lnb002,
    &luneblox::Lnb003,
    &luneblox::Lnb004,
    &luneblox::Lnb005,
    &lute::Lt001,
    &lute::Lt002,
    &lute::Lt003,
    &lute::Lt004,
    &lute::Lt005,
];

/// The built-in rules, in report order.
#[must_use]
pub fn registry() -> &'static [&'static dyn Rule] {
    RULES
}

/// The runtimes a rule applies to, taken from its metadata.
#[must_use]
pub fn targets_for(id: &str) -> TargetMask {
    all_meta()
        .into_iter()
        .find(|meta| meta.id == id)
        .map_or(TargetMask::ROBLOX, |meta| meta.targets)
}

/// Every built-in rule description, including the project-level rules that are not in
/// [`registry`]. Used by `--list-rules`, `--explain` and SARIF metadata.
#[must_use]
pub fn all_meta() -> Vec<&'static RuleMeta> {
    let mut rules: Vec<&'static RuleMeta> = registry().iter().map(|rule| rule.meta()).collect();
    rules.extend(idl::rules().iter().map(|rule| rule.meta));
    rules.push(&gb103::GB103);
    rules.push(&gb120::GB120);
    rules.push(&gb116::GB116);
    rules.push(&gb902::GB902);
    rules.push(&gb311::GB311);
    rules.push(&gb601::GB601);
    rules.push(&gb603::GB603);
    rules.push(&gb604::GB604);
    rules.push(&gb605::GB605);
    rules.push(&idl::GB921);
    rules.sort_by_key(|meta| meta.id);
    rules
}

/// Every rule switched on, including the ones that are off by default.
///
/// Development mode: `PLUT_ALL_RULES=1` makes the scanner show everything it has, so a
/// rule can be measured on a real project before its default is decided.
#[must_use]
pub fn all_on() -> BTreeMap<String, String> {
    let mut switches = BTreeMap::new();
    for meta in all_meta() {
        switches.insert(meta.id.to_owned(), "on".to_owned());
    }
    switches
}

/// The rules that should run, given per-rule switches such as `[rules] GB204 = "off"`.
///
/// `on` forces a rule that is off by default; `off` disables one that is on. Any other
/// value leaves the rule's own default in place.
#[must_use]
pub fn enabled(switches: &BTreeMap<String, String>) -> Vec<&'static dyn Rule> {
    registry()
        .iter()
        .copied()
        .filter(|rule| {
            let meta = rule.meta();
            match switches.get(meta.id).map(String::as_str) {
                Some("off") => false,
                Some("on") => true,
                _ => meta.default_enabled,
            }
        })
        .collect()
}

/// The rules that should run for these targets.
#[must_use]
pub fn enabled_for(
    switches: &BTreeMap<String, String>,
    targets: TargetMask,
) -> Vec<&'static dyn Rule> {
    enabled(switches)
        .into_iter()
        .filter(|rule| rule.meta().targets.intersects(targets))
        .collect()
}
