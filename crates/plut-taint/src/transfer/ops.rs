//! Pure value operations for the transfer function.
//!
//! These helpers do not read or write the state: they join, retag and clamp a
//! [`TaintValue`]. Keeping them out of `transfer.rs` keeps that file under the size cap.

use plut_syntax::full_moon::ast::{BinOp, CompoundOp, UnOp};

use crate::lattice::{Taint, TaintValue};
use crate::tags::Tags;

pub(super) fn compound(left: TaintValue, right: TaintValue, operator: &CompoundOp) -> TaintValue {
    let joined = join_payload(left, right);
    match operator {
        CompoundOp::TwoDotsEqual(_) => retag(joined, Tags::STRING),
        CompoundOp::PlusEqual(_)
        | CompoundOp::MinusEqual(_)
        | CompoundOp::StarEqual(_)
        | CompoundOp::SlashEqual(_)
        | CompoundOp::CaretEqual(_)
        | CompoundOp::DoubleSlashEqual(_)
        | CompoundOp::PercentEqual(_) => retag(joined, Tags::NUMBER),
        _ => joined,
    }
}

pub(super) fn binary(left: TaintValue, operator: &BinOp, right: TaintValue) -> TaintValue {
    match operator {
        BinOp::TwoDots(_) => retag(join_payload(left, right), Tags::STRING),
        BinOp::TwoEqual(_)
        | BinOp::TildeEqual(_)
        | BinOp::LessThan(_)
        | BinOp::LessThanEqual(_)
        | BinOp::GreaterThan(_)
        | BinOp::GreaterThanEqual(_) => TaintValue::CLEAN,
        BinOp::Plus(_)
        | BinOp::Minus(_)
        | BinOp::Star(_)
        | BinOp::Slash(_)
        | BinOp::DoubleSlash(_)
        | BinOp::Percent(_)
        | BinOp::Caret(_) => retag(join_payload(left, right), Tags::NUMBER),
        _ => join_payload(left, right),
    }
}

pub(super) fn unary(operator: &UnOp, value: TaintValue) -> TaintValue {
    match operator {
        UnOp::Hash(_) | UnOp::Minus(_) => retag(value, Tags::NUMBER),
        UnOp::Not(_) => TaintValue::CLEAN,
        _ => value,
    }
}

pub(super) fn add_tag(value: TaintValue, tag: Tags) -> TaintValue {
    TaintValue {
        level: value.level,
        tags: value.tags.union(tag),
    }
}

pub(super) fn join_payload(left: TaintValue, right: TaintValue) -> TaintValue {
    TaintValue {
        level: left.level.join(right.level),
        tags: left.tags.join(right.tags),
    }
}

pub(super) fn join_with(left: TaintValue, right: TaintValue) -> TaintValue {
    join_payload(left, right)
}

pub(super) fn with_tag(value: TaintValue, tag: Tags) -> TaintValue {
    if !value.is_tainted() {
        return TaintValue::CLEAN;
    }
    TaintValue {
        level: value.level,
        tags: value.tags.union(tag),
    }
}

pub(super) fn path_eq(path: &[String], expected: &[&str]) -> bool {
    path.iter().map(String::as_str).eq(expected.iter().copied())
}

pub(super) fn retag(value: TaintValue, tag: Tags) -> TaintValue {
    if !value.is_tainted() {
        return TaintValue::CLEAN;
    }
    TaintValue {
        level: value.level,
        tags: tag,
    }
}

pub(super) fn maybe_payload(value: TaintValue) -> TaintValue {
    if !value.is_tainted() {
        return TaintValue::CLEAN;
    }
    TaintValue {
        level: Taint::Maybe,
        tags: value.tags,
    }
}
