use std::collections::BTreeSet;

use crate::error::Error;
use crate::sir::{is_terminator, InstKind, Program, Value};

pub fn check_sir(prog: &Program) -> Result<(), Vec<Error>> {
    let mut errors = Vec::new();
    if prog.functions.is_empty() {
        errors.push(Error::new(
            "",
            "SIR program has no functions",
            prog.path.clone(),
            1,
            1,
        ));
    }
    for f in &prog.functions {
        if f.blocks.is_empty() {
            errors.push(Error::new(
                "",
                format!("function {} has no blocks", f.name),
                prog.path.clone(),
                1,
                1,
            ));
            continue;
        }
        let mut names = BTreeSet::new();
        for b in &f.blocks {
            if !names.insert(b.name.clone()) {
                errors.push(Error::new(
                    "",
                    format!("duplicate block {}", b.name),
                    prog.path.clone(),
                    1,
                    1,
                ));
            }
            if b.insts.is_empty() {
                errors.push(Error::new(
                    "",
                    format!("block {} is empty", b.name),
                    prog.path.clone(),
                    1,
                    1,
                ));
                continue;
            }
            let last = b.insts.last().unwrap();
            if !is_terminator(&last.kind) {
                errors.push(Error::new(
                    "",
                    format!("block {} does not end with a terminator", b.name),
                    prog.path.clone(),
                    last.pos.line,
                    last.pos.column,
                ));
            }
            for (i, inst) in b.insts.iter().enumerate() {
                if inst.pos.line == 0 || inst.pos.column == 0 {
                    errors.push(Error::new(
                        "",
                        "SIR instruction has no source position",
                        prog.path.clone(),
                        1,
                        1,
                    ));
                }
                if is_terminator(&inst.kind) && i + 1 != b.insts.len() {
                    errors.push(Error::new(
                        "",
                        "terminator is not the last instruction",
                        prog.path.clone(),
                        inst.pos.line,
                        inst.pos.column,
                    ));
                }
                match &inst.kind {
                    InstKind::Add { .. }
                    | InstKind::Sub { .. }
                    | InstKind::Mul { .. }
                    | InstKind::Neg { .. } => {
                        let next = b.insts.get(i + 1);
                        if !matches!(next.map(|n| &n.kind), Some(InstKind::CheckOverflow { .. })) {
                            errors.push(Error::new(
                                "",
                                "arithmetic is missing check_overflow",
                                prog.path.clone(),
                                inst.pos.line,
                                inst.pos.column,
                            ));
                        }
                    }
                    InstKind::Div { .. } | InstKind::Rem { .. } => {
                        let next = b.insts.get(i + 1);
                        if !matches!(next.map(|n| &n.kind), Some(InstKind::CheckDivzero { .. })) {
                            errors.push(Error::new(
                                "",
                                "division is missing check_divzero",
                                prog.path.clone(),
                                inst.pos.line,
                                inst.pos.column,
                            ));
                        }
                        let after = b.insts.get(i + 2);
                        if !matches!(after.map(|n| &n.kind), Some(InstKind::CheckOverflow { .. }))
                        {
                            errors.push(Error::new(
                                "",
                                "division is missing check_overflow",
                                prog.path.clone(),
                                inst.pos.line,
                                inst.pos.column,
                            ));
                        }
                    }
                    InstKind::Index { .. } => {
                        let next = b.insts.get(i + 1);
                        if !matches!(next.map(|n| &n.kind), Some(InstKind::CheckBounds { .. })) {
                            errors.push(Error::new(
                                "",
                                "index is missing check_bounds",
                                prog.path.clone(),
                                inst.pos.line,
                                inst.pos.column,
                            ));
                        }
                    }
                    InstKind::Slice { .. } => {
                        // Slice bounds are checked in the interpreter from the instruction itself.
                        // The checker still requires the instruction to carry a source position.
                    }
                    InstKind::Store { val, .. } => {
                        let _ = val;
                    }
                    InstKind::Jump { target }
                    | InstKind::Branch {
                        then_b: target, ..
                    } => {
                        if !f.blocks.iter().any(|b| b.name == *target) {
                            errors.push(Error::new(
                                "",
                                format!("unknown block {target}"),
                                prog.path.clone(),
                                inst.pos.line,
                                inst.pos.column,
                            ));
                        }
                    }
                    _ => {}
                }
                if let InstKind::Branch { else_b, .. } = &inst.kind {
                    if !f.blocks.iter().any(|b| b.name == *else_b) {
                        errors.push(Error::new(
                            "",
                            format!("unknown block {else_b}"),
                            prog.path.clone(),
                            inst.pos.line,
                            inst.pos.column,
                        ));
                    }
                }
                check_value_defined(f, inst, &mut errors, &prog.path);
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn check_value_defined(
    f: &crate::sir::Function,
    inst: &crate::sir::Inst,
    errors: &mut Vec<Error>,
    path: &str,
) {
    let mut used = Vec::new();
    collect_values(&inst.kind, &mut used);
    for v in used {
        match v {
            Value::Temp(n) => {
                let defined = f.blocks.iter().any(|b| {
                    b.insts.iter().any(|i| i.dest == Some(*n))
                });
                if !defined {
                    errors.push(Error::new(
                        "",
                        format!("SIR uses undefined temp %{n}"),
                        path.to_string(),
                        inst.pos.line,
                        inst.pos.column,
                    ));
                }
            }
            Value::Slot(n) => {
                if (*n as usize) >= f.slots.len() {
                    errors.push(Error::new(
                        "",
                        format!("SIR uses unknown slot {n}"),
                        path.to_string(),
                        inst.pos.line,
                        inst.pos.column,
                    ));
                }
            }
            _ => {}
        }
    }
}

fn collect_values<'a>(k: &'a InstKind, out: &mut Vec<&'a Value>) {
    match k {
        InstKind::Const { val, .. } | InstKind::CopyVal { val } => out.push(val),
        InstKind::Load { .. } => {}
        InstKind::Store { val, .. } => out.push(val),
        InstKind::Add { a, b, .. }
        | InstKind::Sub { a, b, .. }
        | InstKind::Mul { a, b, .. }
        | InstKind::Div { a, b, .. }
        | InstKind::Rem { a, b, .. }
        | InstKind::Cmp { a, b, .. } => {
            out.push(a);
            out.push(b);
        }
        InstKind::Neg { a, .. } | InstKind::Not { a } => out.push(a),
        InstKind::Index { index, .. } => out.push(index),
        InstKind::Slice { base, start, end } => {
            out.push(base);
            out.push(start);
            out.push(end);
        }
        InstKind::Len { base } => out.push(base),
        InstKind::Call { args, .. } => {
            for a in args {
                out.push(a);
            }
        }
        InstKind::Branch { cond, .. } => out.push(cond),
        InstKind::Return { val: Some(v) } => out.push(v),
        InstKind::CheckRange { val, .. }
        | InstKind::CheckOverflow { val, .. }
        | InstKind::CheckDivzero { val }
        | InstKind::CheckPre { val }
        | InstKind::CheckPost { val }
        | InstKind::CheckInvariant { val }
        | InstKind::CheckAssert { val } => out.push(val),
        InstKind::CheckBounds { index, len } => {
            out.push(index);
            out.push(len);
        }
        InstKind::MakeRecord { fields, .. }
        | InstKind::MakeArray { elems: fields, .. }
        | InstKind::MakeEnum { fields, .. } => {
            for f in fields {
                out.push(f);
            }
        }
        InstKind::MakeOption { some: Some(v), .. } => out.push(v),
        InstKind::MakeResult { payload, .. } => out.push(payload),
        InstKind::Tag { val } | InstKind::Payload { val, .. } => out.push(val),
        InstKind::TryFrom { src, .. } | InstKind::FromConv { src, .. } => out.push(src),
        InstKind::Borrow { .. } | InstKind::Move { .. } | InstKind::Drop { .. } => {}
        InstKind::Field { .. } => {}
        _ => {}
    }
}
