//! Cranelift generator for `linux-x86_64`.
//!
//! Every scalar takes 8 bytes, extended to 64 bits. Enums start with an
//! 8-byte tag. A slice or `str` is a pointer and a length. A function takes
//! the address for its result and the address of its arguments.
//!
//! A `Vec` or `String` is a pointer, a length and a capacity. Memory that
//! held a moved or unset value is zero, and dropping zeros does nothing
//! (`M18`). Enums that own memory therefore store their tag plus one.

use std::collections::BTreeMap;

use cranelift_codegen::ir::condcodes::{FloatCC, IntCC};
use cranelift_codegen::ir::{
    types, AbiParam, Block, InstBuilder, MemFlagsData, Signature, StackSlotData, StackSlotKind,
    TrapCode, Value,
};
use cranelift_codegen::settings::{self, Configurable};
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext};
use cranelift_module::{DataDescription, DataId, FuncId, Linkage, Module};
use cranelift_object::{ObjectBuilder, ObjectModule};

use crate::native::{Backend, Entry, MAX_CODE, MAX_FRAME, MAX_INSTS, MAX_TOTAL, TOO_LARGE};
use crate::sir::*;

pub struct Cranelift;

impl Backend for Cranelift {
    fn name(&self) -> &'static str {
        concat!("cranelift ", env!("CRANELIFT_VERSION"))
    }
    fn target(&self) -> &'static str {
        "linux-x86_64"
    }
    fn object(&self, prog: &Program, entries: &[Entry]) -> Result<Vec<u8>, String> {
        generate(prog, entries, false)
    }
}

/// Records drops. Only tests link its output.
pub(crate) struct Traced;

impl Backend for Traced {
    fn name(&self) -> &'static str {
        Cranelift.name()
    }
    fn target(&self) -> &'static str {
        Cranelift.target()
    }
    fn object(&self, prog: &Program, entries: &[Entry]) -> Result<Vec<u8>, String> {
        generate(prog, entries, true)
    }
}

type R<T> = Result<T, String>;
fn e<E: std::fmt::Debug>(x: E) -> String {
    format!("{x:?}")
}

fn too_large(what: &str) -> String {
    format!("{TOO_LARGE}{what}")
}

const I64: types::Type = types::I64;
const MEM: MemFlagsData = MemFlagsData::trusted();

struct G<'p> {
    prog: &'p Program,
    m: ObjectModule,
    fctx: FunctionBuilderContext,
    funcs: Vec<Option<FuncId>>,
    data: BTreeMap<Vec<u8>, DataId>,
    rt: BTreeMap<&'static str, FuncId>,
    depth: DataId,
    objects: Vec<DataId>,
    channels: Vec<DataId>,
    eq: Vec<(Ty, FuncId)>,
    eq_done: usize,
    drops: Vec<(Ty, FuncId)>,
    code: usize,
    secrets: bool,
}

fn sig(m: &ObjectModule, n: usize, ret: bool) -> Signature {
    let mut s = m.make_signature();
    s.params = vec![AbiParam::new(I64); n];
    if ret {
        s.returns.push(AbiParam::new(I64));
    }
    s
}

fn generate(prog: &Program, entries: &[Entry], trace: bool) -> R<Vec<u8>> {
    let mut fl = settings::builder();
    for (k, v) in [
        ("is_pic", "true"),
        ("opt_level", "speed"),
        ("enable_probestack", "true"),
        ("probestack_strategy", "inline"),
        ("unwind_info", "false"),
        ("enable_nan_canonicalization", "true"),
    ] {
        fl.set(k, v).map_err(e)?;
    }
    let isa = cranelift_codegen::isa::lookup_by_name("x86_64-unknown-linux-gnu")
        .map_err(e)?
        .finish(settings::Flags::new(fl))
        .map_err(e)?;
    let mut ob =
        ObjectBuilder::new(isa, "segl", cranelift_module::default_libcall_names()).map_err(e)?;
    ob.unwind_info(false);
    let mut m = ObjectModule::new(ob);
    let mut rt = BTreeMap::new();
    for (n, a, r) in [
        ("segl_rt_fault", 2, false),
        ("segl_rt_compare", 4, true),
        ("segl_rt_move", 3, false),
        ("segl_rt_stack_ok", 1, true),
        ("segl_rt_reserve", 3, true),
        ("segl_rt_free", 2, false),
        ("segl_rt_zero", 2, false),
        ("segl_rt_wide", 5, true),
    ] {
        let s = sig(&m, a, r);
        rt.insert(n, m.declare_function(n, Linkage::Import, &s).map_err(e)?);
    }
    let tasks = prog.needs_tasks();
    if tasks {
        for (n, a, r) in [
            ("segl_rt_now", 0, true),
            ("segl_rt_tick", 2, true),
            ("segl_rt_depth", 0, true),
            ("segl_rt_lock", 2, false),
            ("segl_rt_unlock", 2, false),
            ("segl_rt_spawn", 2, false),
            ("segl_rt_seal", 0, false),
            ("segl_rt_channel", 3, false),
            ("segl_rt_send", 3, true),
            ("segl_rt_receive", 3, true),
            ("segl_rt_select", 4, true),
        ] {
            let s = sig(&m, a, r);
            rt.insert(n, m.declare_function(n, Linkage::Import, &s).map_err(e)?);
        }
    }
    for (n, a, used) in [
        ("segl_rt_io", 3, prog.needs_io()),
        ("segl_rt_crypt", 3, prog.needs_crypt()),
        ("segl_rt_push_int", 4, prog.needs_text()),
    ] {
        if used {
            let s = sig(&m, a, true);
            rt.insert(n, m.declare_function(n, Linkage::Import, &s).map_err(e)?);
        }
    }
    let secrets = prog.needs_secret();
    if secrets {
        for (n, a, r) in [
            ("segl_rt_wipe", 2, false),
            ("segl_rt_same", 4, true),
            ("segl_rt_keep", 2, false),
        ] {
            let s = sig(&m, a, r);
            rt.insert(n, m.declare_function(n, Linkage::Import, &s).map_err(e)?);
        }
    }
    // Room before shared data for the list that `F5` needs.
    let head = if secrets { 16 } else { 0 };
    if trace {
        let s = sig(&m, 2, false);
        rt.insert(
            "segl_rt_trace",
            m.declare_function("segl_rt_trace", Linkage::Import, &s)
                .map_err(e)?,
        );
    }
    let depth = m
        .declare_data("segl_depth", Linkage::Local, true, false)
        .map_err(e)?;
    let mut d = DataDescription::new();
    d.define_zeroinit(8);
    d.set_align(8);
    m.define_data(depth, &d).map_err(e)?;
    let fs = sig(&m, 2, false);
    let mut g = G {
        prog,
        m,
        fctx: FunctionBuilderContext::new(),
        funcs: vec![None; prog.functions.len()],
        data: BTreeMap::new(),
        rt,
        depth,
        objects: vec![],
        channels: vec![],
        eq: vec![],
        eq_done: 0,
        drops: vec![],
        code: 0,
        secrets,
    };

    // Only functions that can be reached are generated.
    let mut seen = vec![false; prog.functions.len()];
    let mut todo: Vec<usize> = entries.iter().map(|x| x.0).collect();
    todo.extend(prog.shared.tasks.iter().map(|t| t.f));
    let mut shared = 0i64;
    for (i, o) in prog.shared.objects.iter().enumerate() {
        todo.push(o.init);
        let size = g.size(&o.ty) + 8;
        shared = shared.saturating_add(size);
        if shared > MAX_FRAME as i64 {
            return Err(too_large(&format!(
                "{}:{}:protected objects are too large",
                o.pos.line, o.pos.column
            )));
        }
        let id =
            g.m.declare_data(&format!("segl_o{i}"), Linkage::Local, true, false)
                .map_err(e)?;
        let mut d = DataDescription::new();
        d.define_zeroinit(head + size as usize);
        d.set_align(8);
        g.m.define_data(id, &d).map_err(e)?;
        g.objects.push(id);
    }
    let mut held = 0i64;
    for (i, c) in prog.shared.channels.iter().enumerate() {
        let size = g.size(&c.ty).max(8).saturating_mul(c.capacity as i64);
        held = held.saturating_add(size);
        if held > MAX_CHANNEL_BYTES as i64 {
            return Err(too_large(&format!(
                "{}:{}:channels are too large",
                c.pos.line, c.pos.column
            )));
        }
        let id =
            g.m.declare_data(&format!("segl_c{i}"), Linkage::Local, true, false)
                .map_err(e)?;
        let mut d = DataDescription::new();
        d.define_zeroinit(head + 32 + size as usize);
        d.set_align(8);
        g.m.define_data(id, &d).map_err(e)?;
        g.channels.push(id);
    }
    while let Some(i) = todo.pop() {
        if std::mem::replace(&mut seen[i], true) {
            continue;
        }
        for b in reachable(&prog.functions[i]) {
            for inst in &prog.functions[i].blocks[b].insts {
                if let Some(n) = inst.kind.target() {
                    todo.push(n);
                }
            }
        }
    }
    for i in 0..seen.len() {
        if seen[i] {
            g.funcs[i] = Some(
                g.m.declare_function(&format!("segl_f{i}"), Linkage::Local, &fs)
                    .map_err(e)?,
            );
        }
    }
    for (i, f) in prog.functions.iter().enumerate() {
        if let Some(id) = g.funcs[i] {
            g.define(id, &fs, |c, args| c.function(f, args[0], args[1]))
                .map_err(|m| match m.strip_prefix(TOO_LARGE) {
                    Some(w) => format!(
                        "{TOO_LARGE}{}:{}:function {} is too large: {w}",
                        f.pos.line, f.pos.column, f.name
                    ),
                    None => m,
                })?;
        }
    }
    while g.eq_done < g.eq.len() {
        let (t, id) = g.eq[g.eq_done].clone();
        g.eq_done += 1;
        let s = sig(&g.m, 2, true);
        g.define(id, &s, |c, args| {
            let no = c.b.create_block();
            c.eq_into(&t, args[0], args[1], no)?;
            let one = c.k(1);
            c.b.ins().return_(&[one]);
            c.b.switch_to_block(no);
            let zero = c.k(0);
            c.b.ins().return_(&[zero]);
            Ok(())
        })?;
    }
    let s = sig(&g.m, 1, true);
    let id =
        g.m.declare_function("segl_start", Linkage::Export, &s)
            .map_err(e)?;
    g.define(id, &s, |c, args| {
        for (n, en) in entries.iter().enumerate() {
            let (yes, next) = (c.b.create_block(), c.b.create_block());
            // A program with one entry ignores its arguments.
            let hit = if entries.len() == 1 {
                c.k(1)
            } else {
                c.b.ins().icmp_imm_s(IntCC::Equal, args[0], n as i64)
            };
            c.b.ins().brif(hit, yes, &[], next, &[]);
            c.b.switch_to_block(yes);
            let t = &prog.functions[en.0].ret;
            let size = c.g.size(t);
            let out = c.scratch(size);
            let d = c.depth();
            c.store_k(d, 0, 1);
            if secrets {
                for (i, o) in prog.shared.objects.iter().enumerate() {
                    let a = c.global(c.g.objects[i]);
                    let n = c.k(c.g.size(&o.ty) as i128 + 8);
                    c.rt("segl_rt_keep", &[a, n]);
                }
                for (i, ch) in prog.shared.channels.iter().enumerate() {
                    let a = c.global(c.g.channels[i]);
                    let n = c.k((c.g.size(&ch.ty) * ch.capacity as i64) as i128 + 32);
                    c.rt("segl_rt_keep", &[a, n]);
                }
            }
            for (i, o) in prog.shared.objects.iter().enumerate() {
                let a = c.object(i);
                let f = c.g.funcs[o.init].ok_or("missing function")?;
                c.call(f, &[a, a]);
            }
            for (i, ch) in prog.shared.channels.iter().enumerate() {
                let a = c.channel(i);
                let cap = c.k(ch.capacity as i128);
                let sz = c.k(c.g.size(&ch.ty) as i128);
                c.rt("segl_rt_channel", &[a, cap, sz]);
            }
            for t in &prog.shared.tasks {
                let f = c.g.funcs[t.f].ok_or("missing function")?;
                let r = c.g.m.declare_func_in_func(f, c.b.func);
                c.b.func.dfg.ext_funcs[r].colocated = true;
                let a = c.b.ins().func_addr(I64, r);
                let size = c.k(t.stack as i128);
                c.rt("segl_rt_spawn", &[a, size]);
            }
            if tasks {
                let f = c.g.rt["segl_rt_seal"];
                c.call(f, &[]);
            }
            let f = c.g.funcs[en.0].ok_or("missing function")?;
            c.call(f, &[out, out]);
            let code = if matches!(t, Ty::Result(..)) {
                let tag = c.load(out, 0);
                let ok = c.g.tag(t, 0);
                let bad = c.b.ins().icmp_imm_s(IntCC::NotEqual, tag, ok);
                c.wide(bad)
            } else {
                c.k(0)
            };
            c.drop_at(t, out)?;
            // Running tasks may still use the objects.
            let idle = if prog.shared.tasks.is_empty() {
                &prog.shared.objects[..]
            } else {
                &[]
            };
            if prog.shared.tasks.is_empty() {
                for (i, ch) in prog.shared.channels.iter().enumerate().rev() {
                    if prog.needs_drop(&ch.ty) {
                        let a = c.channel(i);
                        let out = c.scratch(c.g.size(&ch.ty));
                        let (head, body, done) =
                            (c.b.create_block(), c.b.create_block(), c.b.create_block());
                        c.b.ins().jump(head, &[]);
                        c.b.switch_to_block(head);
                        let z = c.k(0);
                        let got = c.rt("segl_rt_receive", &[a, out, z]);
                        c.b.ins().brif(got, body, &[], done, &[]);
                        c.b.switch_to_block(body);
                        c.drop_at(&ch.ty, out)?;
                        c.b.ins().jump(head, &[]);
                        c.b.switch_to_block(done);
                    }
                }
            }
            for (i, o) in idle.iter().enumerate().rev() {
                let a = c.object(i);
                c.drop_at(&o.ty, a)?;
            }
            c.b.ins().return_(&[code]);
            c.b.switch_to_block(next);
        }
        let five = c.k(5);
        c.b.ins().return_(&[five]);
        Ok(())
    })?;
    let mut i = 0;
    while i < g.drops.len() {
        let (t, id) = g.drops[i].clone();
        i += 1;
        let s = sig(&g.m, 1, false);
        g.define(id, &s, |c, args| {
            c.drop_body(&t, args[0])?;
            c.b.ins().return_(&[]);
            Ok(())
        })?;
    }
    g.m.finish().emit().map_err(e)
}

fn reachable(f: &Function) -> Vec<usize> {
    let mut seen = vec![false; f.blocks.len()];
    let mut todo = vec![0];
    while let Some(b) = todo.pop() {
        if !std::mem::replace(&mut seen[b], true) {
            if let Some(i) = f.blocks[b].insts.last() {
                todo.extend(i.kind.succ());
            }
        }
    }
    (0..seen.len()).filter(|b| seen[*b]).collect()
}

impl<'p> G<'p> {
    fn tag(&self, t: &Ty, v: usize) -> i64 {
        v as i64 + self.prog.needs_drop(t) as i64
    }
    fn size(&self, t: &Ty) -> i64 {
        match t {
            Ty::Slice(_) | Ty::SliceMut(_) | Ty::Str => 16,
            _ if self.prog.is_wide(t) => 16,
            Ty::Vec(_) | Ty::String => 24,
            Ty::Array(x, n) => self.size(x).saturating_mul(*n as i64),
            _ => {
                if let Some(fs) = self.prog.fields(t) {
                    fs.iter().map(|f| self.size(f)).fold(0, i64::saturating_add)
                } else if let Some(vs) = self.prog.variants(t) {
                    8 + vs
                        .iter()
                        .map(|v| v.1.iter().map(|f| self.size(f)).sum::<i64>())
                        .max()
                        .unwrap_or(0)
                } else {
                    8
                }
            }
        }
    }
    fn offset(&self, fs: &[Ty], i: usize) -> i64 {
        fs[..i].iter().map(|f| self.size(f)).sum()
    }
    fn bytes(&mut self, b: &[u8]) -> R<DataId> {
        if let Some(d) = self.data.get(b) {
            return Ok(*d);
        }
        let id = self
            .m
            .declare_data(
                &format!("segl_d{}", self.data.len()),
                Linkage::Local,
                false,
                false,
            )
            .map_err(e)?;
        let mut d = DataDescription::new();
        let mut v = b.to_vec();
        v.push(0);
        d.define(v.into_boxed_slice());
        self.m.define_data(id, &d).map_err(e)?;
        self.data.insert(b.to_vec(), id);
        Ok(id)
    }
    fn define(
        &mut self,
        id: FuncId,
        s: &Signature,
        body: impl FnOnce(&mut C<'_, 'p, '_>, &[Value]) -> R<()>,
    ) -> R<()> {
        let mut ctx = self.m.make_context();
        ctx.func.signature = s.clone();
        let mut fctx = std::mem::take(&mut self.fctx);
        let cfg = self.m.target_config();
        let mut b = FunctionBuilder::new(&mut ctx.func, &mut fctx);
        let entry = b.create_block();
        b.append_block_params_for_function_params(entry);
        b.switch_to_block(entry);
        let args = b.block_params(entry).to_vec();
        let mut c = C {
            g: self,
            b,
            f: None,
            frame: args[0],
            offs: vec![],
            pos: Pos { line: 1, column: 1 },
        };
        body(&mut c, &args)?;
        c.b.seal_all_blocks();
        c.b.finalize(cfg);
        self.fctx = fctx;
        if ctx.func.dfg.num_insts() > MAX_INSTS {
            return Err(too_large(&format!("more than {MAX_INSTS} instructions")));
        }
        let frame: u64 = ctx
            .func
            .sized_stack_slots
            .values()
            .map(|s| s.size as u64)
            .sum();
        let frame_err = || too_large(&format!("stack frame over {} MiB", MAX_FRAME >> 20));
        if frame > MAX_FRAME {
            return Err(frame_err());
        }
        match self.m.define_function(id, &mut ctx) {
            Ok(()) => {}
            Err(cranelift_module::ModuleError::Compilation(
                cranelift_codegen::CodegenError::ImplLimitExceeded
                | cranelift_codegen::CodegenError::CodeTooLarge,
            )) => return Err(too_large("a limit of Cranelift was reached")),
            Err(x) => return Err(e(x)),
        }
        let done = ctx.compiled_code().ok_or("no compiled code")?;
        if done
            .buffer
            .frame_layout()
            .ok_or("no frame layout")?
            .frame_to_fp_offset as u64
            > MAX_FRAME
        {
            return Err(frame_err());
        }
        let n = done.code_buffer().len();
        if n > MAX_CODE {
            return Err(too_large(&format!(
                "more than {} MiB of machine code",
                MAX_CODE >> 20
            )));
        }
        self.code += n;
        if self.code > MAX_TOTAL {
            return Err(too_large(&format!(
                "the program has more than {} MiB of machine code",
                MAX_TOTAL >> 20
            )));
        }
        Ok(())
    }
}

struct C<'a, 'p, 'b> {
    g: &'a mut G<'p>,
    b: FunctionBuilder<'b>,
    f: Option<&'p Function>,
    frame: Value,
    offs: Vec<i64>,
    pos: Pos,
}

fn cond(c: Cmp, signed: bool) -> IntCC {
    match (c, signed) {
        (Cmp::Eq, _) => IntCC::Equal,
        (Cmp::Ne, _) => IntCC::NotEqual,
        (Cmp::Lt, true) => IntCC::SignedLessThan,
        (Cmp::Le, true) => IntCC::SignedLessThanOrEqual,
        (Cmp::Gt, true) => IntCC::SignedGreaterThan,
        (Cmp::Ge, true) => IntCC::SignedGreaterThanOrEqual,
        (Cmp::Lt, false) => IntCC::UnsignedLessThan,
        (Cmp::Le, false) => IntCC::UnsignedLessThanOrEqual,
        (Cmp::Gt, false) => IntCC::UnsignedGreaterThan,
        (Cmp::Ge, false) => IntCC::UnsignedGreaterThanOrEqual,
    }
}

fn fcond(c: Cmp) -> FloatCC {
    match c {
        Cmp::Eq => FloatCC::Equal,
        Cmp::Ne => FloatCC::NotEqual,
        Cmp::Lt => FloatCC::LessThan,
        Cmp::Le => FloatCC::LessThanOrEqual,
        Cmp::Gt => FloatCC::GreaterThan,
        Cmp::Ge => FloatCC::GreaterThanOrEqual,
    }
}

fn fty(k: FloatK) -> types::Type {
    match k {
        FloatK::F32 => types::F32,
        FloatK::F64 => types::F64,
    }
}

impl<'p> C<'_, 'p, '_> {
    fn halves(&mut self, a: Value) -> (Value, Value) {
        (self.load(a, 0), self.load(a, 8))
    }
    fn put2(&mut self, d: Value, v: (Value, Value)) {
        self.store(v.0, d, 0);
        self.store(v.1, d, 8);
    }
    fn k2(&mut self, v: u128) -> (Value, Value) {
        (self.k(v as u64 as i128), self.k((v >> 64) as u64 as i128))
    }
    fn kind(&self, t: &Ty) -> R<IntK> {
        self.g
            .prog
            .int_kind(t)
            .ok_or_else(|| "expected an integer".into())
    }
    /// Any integer as 128 bits.
    fn val2(&mut self, o: &Op) -> R<(Value, Value)> {
        let k = self.kind(&self.op_ty(o)?)?;
        if k.wide() {
            let a = self.op_addr(o)?;
            return Ok(self.halves(a));
        }
        let v = self.val(o)?;
        let h = if k.signed() {
            self.b.ins().sshr_imm_s(v, 63)
        } else {
            self.k(0)
        };
        Ok((v, h))
    }
    fn store_int(&mut self, d: Value, k: IntK, v: (Value, Value)) {
        if k.wide() {
            self.put2(d, v);
        } else {
            self.store(v.0, d, 0);
        }
    }
    fn cmp2(&mut self, c: Cmp, signed: bool, a: (Value, Value), b: (Value, Value)) -> Value {
        let eq = self.b.ins().icmp(IntCC::Equal, a.1, b.1);
        match c {
            Cmp::Eq | Cmp::Ne => {
                let l = self.b.ins().icmp(IntCC::Equal, a.0, b.0);
                let both = self.b.ins().band(eq, l);
                if c == Cmp::Eq {
                    both
                } else {
                    self.b.ins().icmp_imm_s(IntCC::Equal, both, 0)
                }
            }
            _ => {
                let h = self.b.ins().icmp(cond(c, signed), a.1, b.1);
                let l = self.b.ins().icmp(cond(c, false), a.0, b.0);
                self.b.ins().select(eq, l, h)
            }
        }
    }
    /// True when the integer `v` of type `from` is outside `lo ..= hi` of type `to`.
    fn outside2(&mut self, v: (Value, Value), from: IntK, to: IntK, lo: i128, hi: i128) -> Value {
        // Compare as signed 128-bit numbers. A u128 above i128::MAX is handled apart.
        let clamp = |x: i128| -> (u128, bool) {
            let (n, m) = to.parts(x);
            if !n && m > i128::MAX as u128 {
                (i128::MAX as u128, true)
            } else {
                (to.raw(x), false)
            }
        };
        if from == IntK::U128 && to == IntK::U128 {
            let (l, h) = (self.k2(to.raw(lo)), self.k2(to.raw(hi)));
            let a = self.cmp2(Cmp::Lt, false, v, l);
            let b = self.cmp2(Cmp::Gt, false, v, h);
            return self.b.ins().bor(a, b);
        }
        let big = if from == IntK::U128 {
            Some(self.b.ins().icmp_imm_s(IntCC::SignedLessThan, v.1, 0))
        } else {
            None
        };
        let (l, lbig) = clamp(lo);
        let (h, hbig) = clamp(hi);
        let l = self.k2(l);
        let mut r = if lbig {
            let z = self.k(0);
            self.b.ins().icmp_imm_s(IntCC::Equal, z, 0)
        } else {
            self.cmp2(Cmp::Lt, true, v, l)
        };
        if !hbig {
            let h = self.k2(h);
            let b = self.cmp2(Cmp::Gt, true, v, h);
            r = self.b.ins().bor(r, b);
        }
        if let Some(big) = big {
            r = self.b.ins().bor(r, big);
        }
        r
    }
    fn arith2(&mut self, op: Arith, k: IntK, a: &Op, b: &Op, part: i128) -> R<Value> {
        let (x, y) = (self.val2(a)?, self.val2(b)?);
        let code = self.k(op as i128 | ((k.signed() as i128) << 8) | (part << 16));
        Ok(self.rt("segl_rt_wide", &[code, x.0, x.1, y.0, y.1]))
    }
    /// An index as 64 bits. A 128-bit value that does not fit becomes all ones.
    fn index(&mut self, o: &Op) -> R<Value> {
        let v = self.val(o)?;
        if !self.g.prog.is_wide(&self.op_ty(o)?) {
            return Ok(v);
        }
        let (l, h) = self.val2(o)?;
        let far = self.b.ins().icmp_imm_s(IntCC::NotEqual, h, 0);
        let ones = self.k(-1);
        Ok(self.b.ins().select(far, ones, l))
    }
    fn unpack(&mut self, k: FloatK, v: Value) -> Value {
        let v = if k == FloatK::F32 {
            self.b.ins().ireduce(types::I32, v)
        } else {
            v
        };
        self.b.ins().bitcast(fty(k), MemFlagsData::new(), v)
    }
    fn raw(&mut self, k: FloatK, v: Value) -> Value {
        if k == FloatK::F32 {
            let r = self.b.ins().bitcast(types::I32, MemFlagsData::new(), v);
            self.wide(r)
        } else {
            self.b.ins().bitcast(I64, MemFlagsData::new(), v)
        }
    }
    /// The bits of a result, with the one NaN pattern.
    fn pack(&mut self, k: FloatK, v: Value) -> Value {
        let nan = self.b.ins().fcmp(FloatCC::Unordered, v, v);
        let r = self.raw(k, v);
        let n = self.k(k.nan() as i128);
        self.b.ins().select(nan, n, r)
    }
    fn convert_to_float(&mut self, k: FloatK, v: Value, signed: bool) -> Value {
        if signed {
            self.b.ins().fcvt_from_sint(fty(k), v)
        } else {
            self.b.ins().fcvt_from_uint(fty(k), v)
        }
    }
    fn convert_to_int(&mut self, v: Value, signed: bool) -> Value {
        if signed {
            self.b.ins().fcvt_to_sint_sat(I64, v)
        } else {
            self.b.ins().fcvt_to_uint_sat(I64, v)
        }
    }
    /// Converts when a float is involved. Returns the value and whether it is exact.
    fn float_convert(&mut self, from: &Ty, to: &Ty, v: Value) -> R<(Value, Value)> {
        Ok(match (from, to) {
            (Ty::Float(a), Ty::Float(b)) => {
                let x = self.unpack(*a, v);
                let y = match (a, b) {
                    (FloatK::F32, FloatK::F64) => self.b.ins().fpromote(types::F64, x),
                    (FloatK::F64, FloatK::F32) => self.b.ins().fdemote(types::F32, x),
                    _ => x,
                };
                let back = if a == b {
                    x
                } else if *b == FloatK::F32 {
                    self.b.ins().fpromote(types::F64, y)
                } else {
                    x
                };
                let ok = self.b.ins().fcmp(FloatCC::UnorderedOrEqual, x, back);
                (self.pack(*b, y), ok)
            }
            (_, Ty::Float(b)) => {
                let s = self.g.prog.int_kind(from).ok_or("bad conversion")?.signed();
                let y = self.convert_to_float(*b, v, s);
                let back = self.convert_to_int(y, s);
                let same = self.b.ins().icmp(IntCC::Equal, back, v);
                // Saturation can hide a value that was rounded up past the top.
                let top = if s {
                    9223372036854775808.0
                } else {
                    18446744073709551616.0
                };
                let t = self.k(b.put(top) as i128);
                let t = self.unpack(*b, t);
                let below = self.b.ins().fcmp(FloatCC::LessThan, y, t);
                let ok = self.b.ins().band(same, below);
                (self.raw(*b, y), ok)
            }
            (Ty::Float(a), _) => {
                let s = self.g.prog.int_kind(to).ok_or("bad conversion")?.signed();
                let (lo, hi) = self.g.prog.bounds(to).ok_or("bad conversion")?;
                let x = self.unpack(*a, v);
                let y = self.convert_to_int(x, s);
                let back = self.convert_to_float(*a, y, s);
                let same = self.b.ins().fcmp(FloatCC::Equal, x, back);
                let top = if s {
                    9223372036854775808.0
                } else {
                    18446744073709551616.0
                };
                let t = self.k(a.put(top) as i128);
                let t = self.unpack(*a, t);
                let below = self.b.ins().fcmp(FloatCC::LessThan, x, t);
                let ok = self.b.ins().band(same, below);
                let out = self.outside(y, s, lo, hi);
                let inside = self.b.ins().icmp_imm_s(IntCC::Equal, out, 0);
                (y, self.b.ins().band(ok, inside))
            }
            _ => return Err("bad conversion".into()),
        })
    }
    fn k(&mut self, v: i128) -> Value {
        self.b.ins().iconst(I64, v as i64)
    }
    fn wide(&mut self, v: Value) -> Value {
        self.b.ins().uextend(I64, v)
    }
    fn load(&mut self, a: Value, o: i64) -> Value {
        self.b.ins().load(I64, MEM, a, o as i32)
    }
    fn store(&mut self, v: Value, a: Value, o: i64) {
        self.b.ins().store(MEM, v, a, o as i32);
    }
    fn store_k(&mut self, a: Value, o: i64, v: i128) {
        let v = self.k(v);
        self.store(v, a, o);
    }
    fn at(&mut self, a: Value, o: i64) -> Value {
        if o == 0 {
            a
        } else {
            self.b.ins().iadd_imm_s(a, o)
        }
    }
    fn scratch(&mut self, size: i64) -> Value {
        let s = self.b.create_sized_stack_slot(StackSlotData::new(
            StackSlotKind::ExplicitSlot,
            size.max(8) as u32,
            3,
        ));
        self.b.ins().stack_addr(I64, s, 0)
    }
    fn global(&mut self, d: DataId) -> Value {
        let gv = self.g.m.declare_data_in_func(d, self.b.func);
        self.b.ins().symbol_value(I64, gv)
    }
    fn call(&mut self, f: FuncId, args: &[Value]) -> Option<Value> {
        let r = self.g.m.declare_func_in_func(f, self.b.func);
        // Everything is linked statically, so calls need no table of addresses.
        self.b.func.dfg.ext_funcs[r].colocated = true;
        let i = self.b.ins().call(r, args);
        self.b.inst_results(i).first().copied()
    }
    fn depth(&mut self) -> Value {
        if self.g.rt.contains_key("segl_rt_depth") {
            self.rt("segl_rt_depth", &[])
        } else {
            self.global(self.g.depth)
        }
    }
    fn shared(&mut self, d: DataId) -> Value {
        let a = self.global(d);
        if self.g.secrets {
            self.at(a, 16)
        } else {
            a
        }
    }
    fn channel(&mut self, i: usize) -> Value {
        self.shared(self.g.channels[i])
    }
    fn wipe(&mut self, a: Value, n: i64) {
        if n > 0 {
            let n = self.k(n as i128);
            self.rt("segl_rt_wipe", &[a, n]);
        }
    }
    /// Moves a value that holds a secret without passing it through registers.
    fn carry(&mut self, d: Value, s: Value, n: i64) {
        let k = self.k(n as i128);
        self.rt("segl_rt_move", &[d, s, k]);
        self.wipe(s, n);
    }
    fn sealed(&self, t: &Ty) -> bool {
        self.g.secrets && self.g.prog.owns_secret(t)
    }
    /// The value of a protected object. Its lock lies in the 8 bytes before it.
    fn object(&mut self, i: usize) -> Value {
        let a = self.shared(self.g.objects[i]);
        self.at(a, 8)
    }
    fn lock(&mut self, obj: usize, n: usize, name: &str) {
        if self.g.rt.contains_key(name) {
            let a = self.shared(self.g.objects[obj]);
            let w = self.k(self.g.prog.functions[n].slots[0].ty.has_mut_ref() as i128);
            self.rt(name, &[a, w]);
        }
    }
    /// Writes `Err(Timeout)`.
    fn timed_out(&mut self, t: &Ty, d: Value) {
        self.store_k(d, 0, self.g.tag(t, 1) as i128);
        self.store_k(d, 8, 0);
    }
    /// Stores address and length of a text or of what a reference points to.
    fn span(&mut self, a: Value, at: i64, o: &Op) -> R<()> {
        let x = self.at(a, at);
        if matches!(self.op_ty(o)?, Ty::Ref(..)) {
            let r = self.val(o)?;
            let (p, n) = (self.load(r, 0), self.load(r, 8));
            self.put2(x, (p, n));
            Ok(())
        } else {
            self.put(x, o)
        }
    }
    fn crypto(&mut self, c: Crypt, args: &[Op], out: Value) -> R<Value> {
        let a = self.scratch(56);
        self.zero(a, 56);
        match c {
            Crypt::NewKey => {}
            Crypt::Random => {
                let v = self.val(&args[0])?;
                self.store(v, a, 48);
            }
            Crypt::SaltOf => self.span(a, 32, &args[0])?,
            Crypt::FromPassword => {
                self.span(a, 0, &args[0])?;
                self.span(a, 32, &args[1])?;
            }
            Crypt::Seal(..) | Crypt::Open(..) => {
                self.span(a, 0, &args[0])?;
                self.span(a, 32, &args[1])?;
                self.span(a, 16, &args[2])?;
            }
        }
        let code = self.k(c.code() as i128);
        Ok(self.rt("segl_rt_crypt", &[code, a, out]))
    }
    fn io(&mut self, dst: &Place, op: IoOp, area: &str, args: &[Op]) -> R<()> {
        const NAME: i64 = 16;
        const DATA: i64 = 32;
        const LIMIT: i64 = 48;
        const WAIT: i64 = 56;
        let places: &[i64] = match op {
            IoOp::Write => &[DATA, WAIT],
            IoOp::ReadLine | IoOp::ReadSecret => &[LIMIT, WAIT],
            IoOp::Read | IoOp::ReadBytes => &[NAME, LIMIT, WAIT],
            IoOp::Create | IoOp::Replace | IoOp::CreateBytes | IoOp::ReplaceBytes => {
                &[NAME, DATA, WAIT]
            }
            IoOp::Crypto(_) => &[],
            IoOp::TestInput => &[DATA],
            IoOp::TestOutput => &[],
            IoOp::TestFile => &[NAME, DATA],
        };
        let out = self.scratch(24);
        self.zero(out, 24);
        let status = if let IoOp::Crypto(c) = op {
            self.crypto(c, args, out)?
        } else {
            let a = self.scratch(64);
            self.zero(a, 64);
            self.put(a, &Op::Const(Const::Str(area.into())))?;
            for (o, &at) in args.iter().zip(places) {
                self.span(a, at, o)?;
            }
            let code = self.k(op.code() as i128);
            self.rt("segl_rt_io", &[code, a, out])
        };
        let t = self.ty(dst)?;
        let d = self.addr(dst)?;
        let (yes, no, done) = (
            self.b.create_block(),
            self.b.create_block(),
            self.b.create_block(),
        );
        self.b.ins().brif(status, no, &[], yes, &[]);
        self.b.switch_to_block(yes);
        self.store_k(d, 0, self.g.tag(&t, 0) as i128);
        let inner = self.at(d, 8);
        if let IoOp::Crypto(c) = op {
            if matches!(c.result(), Shape::Secret | Shape::Key(_)) {
                self.carry(inner, out, 24);
            } else {
                self.copy(inner, out, 24);
            }
        } else if op == IoOp::ReadSecret {
            self.carry(inner, out, 24);
        } else {
            self.copy(inner, out, self.g.size(&op.result()));
        }
        self.b.ins().jump(done, &[]);
        self.b.switch_to_block(no);
        self.store_k(d, 0, self.g.tag(&t, 1) as i128);
        let v = self.b.ins().iadd_imm_s(status, -1);
        self.store(v, d, 8);
        self.b.ins().jump(done, &[]);
        self.b.switch_to_block(done);
        Ok(())
    }
    fn sys(&mut self, dst: &Place, s: &Sys, args: &[Op]) -> R<()> {
        let prog = self.g.prog;
        let v = match s {
            Sys::Io(op, area) => return self.io(dst, *op, area, args),
            Sys::Now => self.rt("segl_rt_now", &[]),
            Sys::Tick => {
                let (a, b) = (self.val(&args[0])?, self.val(&args[1])?);
                self.rt("segl_rt_tick", &[a, b])
            }
            Sys::Select(cs) => {
                let (a, b) = (self.val(&args[0])?, self.val(&args[1])?);
                let list = self.scratch(cs.len() as i64 * 8);
                for (i, &c) in cs.iter().enumerate() {
                    let ch = self.channel(c);
                    self.store(ch, list, i as i64 * 8);
                }
                let n = self.k(cs.len() as i128);
                self.rt("segl_rt_select", &[list, n, a, b])
            }
            Sys::Send(c) | Sys::Receive(c) => {
                let el = &prog.shared.channels[*c].ty;
                let t = self.ty(dst)?;
                let ch = self.channel(*c);
                let wait = self.val(&args[args.len() - 1])?;
                let d = self.addr(dst)?;
                let send = matches!(s, Sys::Send(_));
                let (hit, held) = if send {
                    let held = self.scratch(self.g.size(el));
                    self.put(held, &args[0])?;
                    (self.rt("segl_rt_send", &[ch, held, wait]), held)
                } else {
                    let out = self.at(d, 8);
                    (self.rt("segl_rt_receive", &[ch, out, wait]), out)
                };
                let (yes, no, done) = (
                    self.b.create_block(),
                    self.b.create_block(),
                    self.b.create_block(),
                );
                self.b.ins().brif(hit, yes, &[], no, &[]);
                self.b.switch_to_block(yes);
                self.store_k(d, 0, self.g.tag(&t, 0) as i128);
                if send {
                    self.store_k(d, 8, 0);
                    if self.sealed(el) {
                        self.wipe(held, self.g.size(el));
                    }
                }
                self.b.ins().jump(done, &[]);
                self.b.switch_to_block(no);
                if send {
                    self.drop_at(el, held)?;
                }
                self.timed_out(&t, d);
                self.b.ins().jump(done, &[]);
                self.b.switch_to_block(done);
                return Ok(());
            }
        };
        let d = self.addr(dst)?;
        self.store(v, d, 0);
        Ok(())
    }
    fn rt(&mut self, n: &str, args: &[Value]) -> Value {
        let f = self.g.rt[n];
        match self.call(f, args) {
            Some(v) => v,
            None => args[0],
        }
    }
    fn copy(&mut self, d: Value, s: Value, n: i64) {
        if n <= 64 {
            let vs: Vec<Value> = (0..n / 8).map(|i| self.load(s, i * 8)).collect();
            for (i, v) in vs.into_iter().enumerate() {
                self.store(v, d, i as i64 * 8);
            }
        } else {
            let n = self.k(n as i128);
            self.rt("segl_rt_move", &[d, s, n]);
        }
    }
    fn fault(&mut self, f: Fault) -> R<()> {
        let text = self.g.prog.fault_text(f, self.pos) + "\n";
        let d = self.g.bytes(text.as_bytes())?;
        let p = self.global(d);
        let n = self.k(text.len() as i128);
        self.rt("segl_rt_fault", &[p, n]);
        self.b.ins().trap(TrapCode::unwrap_user(1));
        Ok(())
    }
    fn fault_if(&mut self, bad: Value, f: Fault) -> R<()> {
        let (y, n) = (self.b.create_block(), self.b.create_block());
        self.b.set_cold_block(y);
        self.b.ins().brif(bad, y, &[], n, &[]);
        self.b.switch_to_block(y);
        self.fault(f)?;
        self.b.switch_to_block(n);
        Ok(())
    }

    fn func(&self) -> &'p Function {
        self.f.unwrap()
    }
    fn ty(&self, p: &Place) -> R<Ty> {
        self.g
            .prog
            .place_ty(self.func(), p)
            .ok_or_else(|| "bad place".into())
    }
    fn op_ty(&self, o: &Op) -> R<Ty> {
        match o {
            Op::Const(Const::Unit) => Ok(Ty::Unit),
            Op::Const(Const::Bool(_)) => Ok(Ty::Bool),
            Op::Const(Const::Int(_, t)) => Ok(t.clone()),
            Op::Const(Const::Float(_, k)) => Ok(Ty::Float(*k)),
            Op::Const(Const::Str(_)) => Ok(Ty::Str),
            Op::Load(p) | Op::Move(p) => self.ty(p),
        }
    }
    fn signed(&self, o: &Op) -> R<bool> {
        let t = self.op_ty(o)?;
        Ok(self.g.prog.int_kind(&t).is_some_and(|k| k.signed()))
    }
    fn slot(&mut self, s: usize) -> Value {
        let f = self.frame;
        self.at(f, self.offs[s])
    }

    fn addr(&mut self, p: &Place) -> R<Value> {
        let mut a = self.slot(p.slot);
        let mut t = self.func().slots[p.slot].ty.clone();
        for pr in &p.proj {
            match pr {
                Proj::Deref => {
                    let Ty::Ref(_, i) = t else {
                        return Err("bad deref".into());
                    };
                    a = self.load(a, 0);
                    t = *i;
                }
                Proj::Field(i) => {
                    let fs = self.g.prog.fields(&t).ok_or("bad field")?;
                    a = self.at(a, self.g.offset(&fs, *i));
                    t = fs[*i].clone();
                }
                Proj::Variant(v, i) => {
                    let vs = self.g.prog.variants(&t).ok_or("bad variant")?;
                    let fs = &vs[*v].1;
                    a = self.at(a, 8 + self.g.offset(fs, *i));
                    t = fs[*i].clone();
                }
                Proj::Index(k) => {
                    let el = self.g.prog.elem(&t).ok_or("bad index")?;
                    let base = if matches!(t, Ty::Array(..)) {
                        a
                    } else {
                        self.load(a, 0)
                    };
                    let ka = self.slot(*k);
                    let i = self.load(ka, 0);
                    let sz = self.k(self.g.size(&el) as i128);
                    let off = self.b.ins().imul(i, sz);
                    a = self.b.ins().iadd(base, off);
                    t = el;
                }
            }
        }
        Ok(a)
    }
    fn val(&mut self, o: &Op) -> R<Value> {
        Ok(match o {
            Op::Const(Const::Unit) => self.k(0),
            Op::Const(Const::Bool(b)) => self.k(*b as i128),
            Op::Const(Const::Int(v, _)) => self.k(*v),
            Op::Const(Const::Float(v, _)) => self.k(*v as i128),
            Op::Const(Const::Str(_)) => return Err("str used as a scalar".into()),
            Op::Load(p) | Op::Move(p) => {
                let a = self.addr(p)?;
                self.load(a, 0)
            }
        })
    }
    fn put(&mut self, d: Value, o: &Op) -> R<()> {
        match o {
            Op::Const(Const::Str(s)) => {
                let id = self.g.bytes(s.as_bytes())?;
                let p = self.global(id);
                self.store(p, d, 0);
                self.store_k(d, 8, s.len() as i128);
            }
            Op::Const(Const::Int(v, t)) if self.g.prog.is_wide(t) => {
                let k = self.kind(t)?;
                let v = self.k2(k.raw(*v));
                self.put2(d, v);
            }
            Op::Const(_) => {
                let v = self.val(o)?;
                self.store(v, d, 0);
            }
            Op::Load(p) | Op::Move(p) => {
                let t = self.ty(p)?;
                let s = self.addr(p)?;
                let n = self.g.size(&t);
                if self.sealed(&t) {
                    self.carry(d, s, n);
                    return Ok(());
                }
                self.copy(d, s, n);
                if matches!(o, Op::Move(_)) && self.g.prog.needs_drop(&t) {
                    self.zero(s, n);
                }
            }
        }
        Ok(())
    }
    fn op_addr(&mut self, o: &Op) -> R<Value> {
        match o {
            Op::Load(p) | Op::Move(p) => self.addr(p),
            _ => {
                let t = self.op_ty(o)?;
                let s = self.scratch(self.g.size(&t));
                self.put(s, o)?;
                Ok(s)
            }
        }
    }
    fn len(&mut self, p: &Place) -> R<Value> {
        match self.ty(p)? {
            Ty::Array(_, n) => Ok(self.k(n as i128)),
            _ => {
                let a = self.addr(p)?;
                Ok(self.load(a, 8))
            }
        }
    }
    fn base(&mut self, p: &Place) -> R<(Value, Value)> {
        let a = self.addr(p)?;
        match self.ty(p)? {
            Ty::Array(_, n) => Ok((a, self.k(n as i128))),
            _ => Ok((self.load(a, 0), self.load(a, 8))),
        }
    }

    /// Returns a condition that is true when `v` is outside `lo ..= hi`.
    fn outside(&mut self, v: Value, signed: bool, lo: i128, hi: i128) -> Value {
        let (min, max) = if signed {
            (i64::MIN as i128, i64::MAX as i128)
        } else {
            (0, u64::MAX as i128)
        };
        if lo > max || hi < min {
            let z = self.k(0);
            return self.b.ins().icmp_imm_s(IntCC::Equal, z, 0);
        }
        let mut r: Option<Value> = None;
        if lo > min {
            let l = self.k(lo);
            r = Some(self.b.ins().icmp(cond(Cmp::Lt, signed), v, l));
        }
        if hi < max {
            let h = self.k(hi);
            let c = self.b.ins().icmp(cond(Cmp::Gt, signed), v, h);
            r = Some(match r {
                Some(x) => self.b.ins().bor(x, c),
                None => c,
            });
        }
        r.unwrap_or_else(|| {
            let z = self.k(0);
            self.b.ins().icmp_imm_s(IntCC::NotEqual, z, 0)
        })
    }

    fn wrap(&mut self, v: Value, k: IntK) -> Value {
        let t = match k.bits() {
            8 => types::I8,
            16 => types::I16,
            32 => types::I32,
            _ => return v,
        };
        let n = self.b.ins().ireduce(t, v);
        if k.signed() {
            self.b.ins().sextend(I64, n)
        } else {
            self.b.ins().uextend(I64, n)
        }
    }

    /// Same results as `sir::arith`.
    fn arith(&mut self, op: Arith, k: IntK, a: Value, b: Value) -> (Value, Value) {
        let s = k.signed();
        let never = |c: &mut Self| {
            let z = c.k(0);
            c.b.ins().icmp_imm_s(IntCC::NotEqual, z, 0)
        };
        match op {
            Arith::And => (self.b.ins().band(a, b), never(self)),
            Arith::Or => (self.b.ins().bor(a, b), never(self)),
            Arith::Xor => (self.b.ins().bxor(a, b), never(self)),
            Arith::Add | Arith::Sub | Arith::Mul => {
                if k.bits() == 64 {
                    let i = self.b.ins();
                    return match (op, s) {
                        (Arith::Add, true) => i.sadd_overflow(a, b),
                        (Arith::Add, false) => i.uadd_overflow(a, b),
                        (Arith::Sub, true) => i.ssub_overflow(a, b),
                        (Arith::Sub, false) => i.usub_overflow(a, b),
                        (_, true) => i.smul_overflow(a, b),
                        (_, false) => i.umul_overflow(a, b),
                    };
                }
                let x = match op {
                    Arith::Add => self.b.ins().iadd(a, b),
                    Arith::Sub => self.b.ins().isub(a, b),
                    _ => self.b.ins().imul(a, b),
                };
                let w = self.wrap(x, k);
                (w, self.b.ins().icmp(IntCC::NotEqual, x, w))
            }
            Arith::Div | Arith::Rem => {
                let div = op == Arith::Div;
                if !s {
                    let v = if div {
                        self.b.ins().udiv(a, b)
                    } else {
                        self.b.ins().urem(a, b)
                    };
                    return (v, never(self));
                }
                let m1 = self.b.ins().icmp_imm_s(IntCC::Equal, b, -1);
                let min = self.k(k.min());
                let is_min = self.b.ins().icmp(IntCC::Equal, a, min);
                let o = self.b.ins().band(m1, is_min);
                let one = self.k(1);
                let safe = self.b.ins().select(m1, one, b);
                if div {
                    let q = self.b.ins().sdiv(a, safe);
                    let n = self.b.ins().ineg(a);
                    let n = self.wrap(n, k);
                    (self.b.ins().select(m1, n, q), o)
                } else {
                    (self.b.ins().srem(a, safe), o)
                }
            }
            Arith::Shl | Arith::Shr => {
                let far =
                    self.b
                        .ins()
                        .icmp_imm_s(IntCC::UnsignedGreaterThanOrEqual, b, k.bits() as i64);
                let z = self.k(0);
                let n = self.b.ins().select(far, z, b);
                if op == Arith::Shr {
                    let v = if s {
                        self.b.ins().sshr(a, n)
                    } else {
                        self.b.ins().ushr(a, n)
                    };
                    return (v, far);
                }
                let x = self.b.ins().ishl(a, n);
                let w = self.wrap(x, k);
                let back = if s {
                    self.b.ins().sshr(w, n)
                } else {
                    self.b.ins().ushr(w, n)
                };
                let lost = self.b.ins().icmp(IntCC::NotEqual, back, a);
                (w, self.b.ins().bor(far, lost))
            }
        }
    }

    fn compare_bytes(&mut self, a: Value, b: Value) -> Value {
        let (ap, an, bp, bn) = (
            self.load(a, 0),
            self.load(a, 8),
            self.load(b, 0),
            self.load(b, 8),
        );
        self.rt("segl_rt_compare", &[ap, an, bp, bn])
    }

    fn jump_if(&mut self, c: Value, to: Block) {
        let next = self.b.create_block();
        self.b.ins().brif(c, to, &[], next, &[]);
        self.b.switch_to_block(next);
    }

    /// Jumps to `no` when the values differ.
    fn eq_into(&mut self, t: &Ty, a: Value, b: Value, no: Block) -> R<()> {
        if matches!(t, Ty::Str | Ty::String) {
            let c = self.compare_bytes(a, b);
            self.jump_if(c, no);
        } else if self.g.prog.is_wide(t) {
            let (x, y) = (self.halves(a), self.halves(b));
            let c = self.cmp2(Cmp::Ne, false, x, y);
            self.jump_if(c, no);
        } else if let Ty::Float(k) = t {
            let (x, y) = (self.load(a, 0), self.load(b, 0));
            let (x, y) = (self.unpack(*k, x), self.unpack(*k, y));
            let c = self.b.ins().fcmp(FloatCC::NotEqual, x, y);
            self.jump_if(c, no);
        } else if let Some(fs) = self.g.prog.fields(t) {
            self.eq_fields(&fs, 0, a, b, no)?;
        } else if let Some(vs) = self.g.prog.variants(t) {
            let (x, y) = (self.load(a, 0), self.load(b, 0));
            let c = self.b.ins().icmp(IntCC::NotEqual, x, y);
            self.jump_if(c, no);
            let done = self.b.create_block();
            for (i, (_, fs)) in vs.iter().enumerate() {
                if fs.is_empty() {
                    continue;
                }
                let (yes, next) = (self.b.create_block(), self.b.create_block());
                let hit = self.b.ins().icmp_imm_s(IntCC::Equal, x, self.g.tag(t, i));
                self.b.ins().brif(hit, yes, &[], next, &[]);
                self.b.switch_to_block(yes);
                self.eq_fields(fs, 8, a, b, no)?;
                self.b.ins().jump(done, &[]);
                self.b.switch_to_block(next);
            }
            self.b.ins().jump(done, &[]);
            self.b.switch_to_block(done);
        } else {
            let (x, y) = (self.load(a, 0), self.load(b, 0));
            let c = self.b.ins().icmp(IntCC::NotEqual, x, y);
            self.jump_if(c, no);
        }
        Ok(())
    }
    fn eq_fields(&mut self, fs: &[Ty], start: i64, a: Value, b: Value, no: Block) -> R<()> {
        let mut o = start;
        for f in fs {
            let (x, y) = (self.at(a, o), self.at(b, o));
            if matches!(f, Ty::Def(_)) && self.g.prog.int_kind(f).is_none() {
                let r = self.eq_call(f, x, y)?;
                let c = self.b.ins().icmp_imm_s(IntCC::Equal, r, 0);
                self.jump_if(c, no);
            } else {
                self.eq_into(f, x, y, no)?;
            }
            o += self.g.size(f);
        }
        Ok(())
    }
    fn eq_call(&mut self, t: &Ty, a: Value, b: Value) -> R<Value> {
        if let Some(x) = self.g.prog.secret(t).cloned() {
            let (ap, an, bp, bn) = if matches!(x, Ty::String | Ty::Vec(_)) {
                let sz = self.g.prog.elem(&x).map_or(1, |e| self.g.size(&e));
                let (ap, an, bp, bn) = (
                    self.load(a, 0),
                    self.load(a, 8),
                    self.load(b, 0),
                    self.load(b, 8),
                );
                let an = self.b.ins().imul_imm_s(an, sz);
                let bn = self.b.ins().imul_imm_s(bn, sz);
                (ap, an, bp, bn)
            } else {
                let n = self.k(self.g.size(&x) as i128);
                (a, n, b, n)
            };
            return Ok(self.rt("segl_rt_same", &[ap, an, bp, bn]));
        }
        let id = match self.g.eq.iter().find(|x| x.0 == *t) {
            Some(x) => x.1,
            None => {
                let s = sig(&self.g.m, 2, true);
                let id = self
                    .g
                    .m
                    .declare_function(&format!("segl_eq{}", self.g.eq.len()), Linkage::Local, &s)
                    .map_err(e)?;
                self.g.eq.push((t.clone(), id));
                id
            }
        };
        Ok(self.call(id, &[a, b]).unwrap())
    }

    fn zero(&mut self, a: Value, n: i64) {
        if n <= 64 {
            for i in 0..n / 8 {
                self.store_k(a, i * 8, 0);
            }
        } else {
            let n = self.k(n as i128);
            self.rt("segl_rt_zero", &[a, n]);
        }
    }

    /// Frees what the value at `a` owns. The bytes at `a` stay behind.
    fn drop_at(&mut self, t: &Ty, a: Value) -> R<()> {
        if !self.g.prog.needs_drop(t) {
            return Ok(());
        }
        if *t == Ty::String {
            let one = self.k(1);
            self.rt("segl_rt_free", &[a, one]);
            return Ok(());
        }
        let id = match self.g.drops.iter().find(|x| x.0 == *t) {
            Some(x) => x.1,
            None => {
                let s = sig(&self.g.m, 1, false);
                let name = format!("segl_drop{}", self.g.drops.len());
                let id = self
                    .g
                    .m
                    .declare_function(&name, Linkage::Local, &s)
                    .map_err(e)?;
                self.g.drops.push((t.clone(), id));
                id
            }
        };
        self.call(id, &[a]);
        Ok(())
    }
    fn drop_fields(&mut self, fs: &[Ty], start: i64, a: Value) -> R<()> {
        let mut o = start;
        for f in fs {
            let x = self.at(a, o);
            self.drop_at(f, x)?;
            o += self.g.size(f);
        }
        Ok(())
    }
    fn drop_items(&mut self, el: &Ty, base: Value, n: Value) -> R<()> {
        if !self.g.prog.needs_drop(el) {
            return Ok(());
        }
        let (head, body, done) = (
            self.b.create_block(),
            self.b.create_block(),
            self.b.create_block(),
        );
        self.b.append_block_param(head, I64);
        let z = self.k(0);
        self.b.ins().jump(head, &[z.into()]);
        self.b.switch_to_block(head);
        let i = self.b.block_params(head)[0];
        let more = self.b.ins().icmp(IntCC::UnsignedLessThan, i, n);
        self.b.ins().brif(more, body, &[], done, &[]);
        self.b.switch_to_block(body);
        let x = self.item(base, i, self.g.size(el));
        self.drop_at(el, x)?;
        let j = self.b.ins().iadd_imm_s(i, 1);
        self.b.ins().jump(head, &[j.into()]);
        self.b.switch_to_block(done);
        Ok(())
    }
    fn item(&mut self, base: Value, i: Value, size: i64) -> Value {
        let off = self.b.ins().imul_imm_s(i, size);
        self.b.ins().iadd(base, off)
    }
    fn drop_body(&mut self, t: &Ty, a: Value) -> R<()> {
        if let Some(x) = self.g.prog.secret(t).cloned() {
            self.drop_at(&x, a)?;
            self.wipe(a, self.g.size(&x));
            return Ok(());
        }
        match t {
            Ty::Vec(el) => {
                let (p, n) = (self.load(a, 0), self.load(a, 8));
                self.drop_items(el, p, n)?;
                let sz = self.k(self.g.size(el) as i128);
                self.rt("segl_rt_free", &[a, sz]);
            }
            Ty::Array(el, n) => {
                let n = self.k(*n as i128);
                self.drop_items(el, a, n)?;
            }
            _ => {
                if let Some(fs) = self.g.prog.fields(t) {
                    self.drop_fields(&fs, 0, a)?;
                } else if let Some(vs) = self.g.prog.variants(t) {
                    let x = self.load(a, 0);
                    let done = self.b.create_block();
                    for (i, (_, fs)) in vs.iter().enumerate() {
                        if !fs.iter().any(|f| self.g.prog.needs_drop(f)) {
                            continue;
                        }
                        let (yes, next) = (self.b.create_block(), self.b.create_block());
                        let hit = self.b.ins().icmp_imm_s(IntCC::Equal, x, self.g.tag(t, i));
                        self.b.ins().brif(hit, yes, &[], next, &[]);
                        self.b.switch_to_block(yes);
                        self.drop_fields(fs, 8, a)?;
                        self.b.ins().jump(done, &[]);
                        self.b.switch_to_block(next);
                    }
                    self.b.ins().jump(done, &[]);
                    self.b.switch_to_block(done);
                } else {
                    return Err("cannot drop this type".into());
                }
            }
        }
        Ok(())
    }

    fn reserve(&mut self, b: Value, more: Value, size: i64) -> R<()> {
        let sz = self.k(size as i128);
        let ok = self.rt("segl_rt_reserve", &[b, more, sz]);
        let bad = self.b.ins().icmp_imm_s(IntCC::Equal, ok, 0);
        self.fault_if(bad, Fault::Pool)
    }

    /// Writes `Some` and runs `fill` when `hit`, otherwise writes `None`.
    fn some_or_none(
        &mut self,
        dst: &Place,
        d: Value,
        hit: Value,
        fill: impl FnOnce(&mut Self, Value) -> R<()>,
    ) -> R<()> {
        let t = self.ty(dst)?;
        let (yes, no, done) = (
            self.b.create_block(),
            self.b.create_block(),
            self.b.create_block(),
        );
        self.b.ins().brif(hit, yes, &[], no, &[]);
        self.b.switch_to_block(yes);
        self.store_k(d, 0, self.g.tag(&t, 0) as i128);
        let inner = self.at(d, 8);
        fill(self, inner)?;
        self.b.ins().jump(done, &[]);
        self.b.switch_to_block(no);
        self.store_k(d, 0, self.g.tag(&t, 1) as i128);
        self.b.ins().jump(done, &[]);
        self.b.switch_to_block(done);
        Ok(())
    }

    fn builtin(&mut self, dst: &Place, b: Builtin, args: &[Op]) -> R<()> {
        let d = self.addr(dst)?;
        if matches!(b, Builtin::VecNew | Builtin::StrNew) {
            self.zero(d, 24);
            return Ok(());
        }
        if b == Builtin::StrByte {
            let a = self.op_addr(&args[0])?;
            let (p, n) = (self.load(a, 0), self.load(a, 8));
            let i = self.index(&args[1])?;
            let hit = self.b.ins().icmp(IntCC::UnsignedLessThan, i, n);
            return self.some_or_none(dst, d, hit, |c, out| {
                let x = c.b.ins().iadd(p, i);
                let v = c.b.ins().uload8(I64, MEM, x, 0);
                c.store(v, out, 0);
                Ok(())
            });
        }
        let Ty::Ref(_, inner) = self.op_ty(&args[0])? else {
            return Err("bad receiver".into());
        };
        let el = self.g.prog.elem(&inner).unwrap_or(Ty::Unit);
        let sz = if *inner == Ty::String {
            1
        } else {
            self.g.size(&el)
        };
        let v = self.val(&args[0])?;
        match b {
            Builtin::VecPush => {
                let one = self.k(1);
                self.reserve(v, one, sz)?;
                let (p, n) = (self.load(v, 0), self.load(v, 8));
                let x = self.item(p, n, sz);
                self.put(x, &args[1])?;
                let n = self.b.ins().iadd_imm_s(n, 1);
                self.store(n, v, 8);
                self.store_k(d, 0, 0);
            }
            Builtin::VecPop => {
                let n = self.load(v, 8);
                self.some_or_none(dst, d, n, |c, out| {
                    let last = c.b.ins().iadd_imm_s(n, -1);
                    c.store(last, v, 8);
                    let p = c.load(v, 0);
                    let x = c.item(p, last, sz);
                    if c.sealed(&el) {
                        c.carry(out, x, sz);
                    } else {
                        c.copy(out, x, sz);
                    }
                    Ok(())
                })?;
            }
            Builtin::VecGet => {
                let i = self.index(&args[1])?;
                let n = self.load(v, 8);
                // A negative index is huge when read as unsigned.
                let hit = self.b.ins().icmp(IntCC::UnsignedLessThan, i, n);
                self.some_or_none(dst, d, hit, |c, out| {
                    let p = c.load(v, 0);
                    let x = c.item(p, i, sz);
                    c.store(x, out, 0);
                    Ok(())
                })?;
            }
            Builtin::VecClear | Builtin::StrClear => {
                let (p, n) = (self.load(v, 0), self.load(v, 8));
                self.drop_items(&el, p, n)?;
                if self.g.secrets {
                    let all = self.b.ins().imul_imm_s(n, sz);
                    self.rt("segl_rt_wipe", &[p, all]);
                }
                self.store_k(v, 8, 0);
                self.store_k(d, 0, 0);
            }
            Builtin::StrPush => {
                let a = self.op_addr(&args[1])?;
                let (sp, sn) = (self.load(a, 0), self.load(a, 8));
                self.reserve(v, sn, 1)?;
                let (p, n) = (self.load(v, 0), self.load(v, 8));
                let x = self.b.ins().iadd(p, n);
                self.rt("segl_rt_move", &[x, sp, sn]);
                let n = self.b.ins().iadd(n, sn);
                self.store(n, v, 8);
                self.store_k(d, 0, 0);
            }
            Builtin::StrAsStr => self.copy(d, v, 16),
            Builtin::StrPushInt => {
                let (lo, hi) = self.val2(&args[1])?;
                let signed = self.signed(&args[1])?;
                let signed = self.k(signed as i128);
                let ok = self.rt("segl_rt_push_int", &[v, lo, hi, signed]);
                let bad = self.b.ins().icmp_imm_s(IntCC::Equal, ok, 0);
                self.fault_if(bad, Fault::Pool)?;
                self.store_k(d, 0, 0);
            }
            Builtin::VecNew | Builtin::StrNew | Builtin::StrByte => unreachable!(),
        }
        Ok(())
    }

    fn function(&mut self, f: &'p Function, ret: Value, args: Value) -> R<()> {
        self.f = Some(f);
        self.pos = f.pos;
        let mut total = 0;
        for s in &f.slots {
            self.offs.push(total);
            total = total.saturating_add(self.g.size(&s.ty));
        }
        let mut argbuf = 0;
        let order = reachable(f);
        for &b in &order {
            for i in &f.blocks[b].insts {
                if let Some(n) = i.kind.target() {
                    let g = &self.g.prog.functions[n];
                    argbuf =
                        argbuf.max(g.slots[..g.params].iter().map(|s| self.g.size(&s.ty)).sum());
                }
            }
        }
        if total.saturating_add(argbuf) > MAX_FRAME as i64 {
            return Err(too_large(&format!(
                "stack frame over {} MiB",
                MAX_FRAME >> 20
            )));
        }
        if f.blocks.iter().map(|b| b.insts.len()).sum::<usize>() > MAX_INSTS {
            return Err(too_large(&format!("more than {MAX_INSTS} instructions")));
        }
        let need = self.k((total + argbuf) as i128 * 2 + 4096);
        let ok = self.rt("segl_rt_stack_ok", &[need]);
        let bad = self.b.ins().icmp_imm_s(IntCC::Equal, ok, 0);
        self.fault_if(bad, Fault::Pool)?;
        self.frame = self.scratch(total);
        let params = self.offs.get(f.params).copied().unwrap_or(total);
        let fr = self.frame;
        if f.slots[f.params..]
            .iter()
            .any(|s| self.g.prog.needs_drop(&s.ty))
        {
            let rest = self.at(fr, params);
            self.zero(rest, total - params);
        }
        let sealed_args = f.slots[..f.params].iter().any(|s| self.sealed(&s.ty));
        if sealed_args {
            self.carry(fr, args, params);
        } else {
            self.copy(fr, args, params);
        }
        let buf = self.scratch(argbuf);

        let mut blocks: Vec<Option<Block>> = vec![None; f.blocks.len()];
        for &b in &order {
            blocks[b] = Some(self.b.create_block());
        }
        let bl = |i: usize| blocks[i].unwrap();
        self.b.ins().jump(bl(0), &[]);
        for &b in &order {
            self.b.switch_to_block(bl(b));
            for inst in &f.blocks[b].insts {
                self.pos = inst.pos;
                match &inst.kind {
                    InstKind::Jump(t) => {
                        self.b.ins().jump(bl(*t), &[]);
                    }
                    InstKind::Branch { cond, yes, no } => {
                        let c = self.val(cond)?;
                        self.b.ins().brif(c, bl(*yes), &[], bl(*no), &[]);
                    }
                    InstKind::Return(o) => {
                        self.put(ret, o)?;
                        self.b.ins().return_(&[]);
                    }
                    InstKind::Fault(x) => self.fault(*x)?,
                    k => self.inst(k, buf)?,
                }
            }
        }
        Ok(())
    }

    fn inst(&mut self, k: &InstKind, buf: Value) -> R<()> {
        match k {
            InstKind::Assign { dst, src } => {
                let d = self.addr(dst)?;
                if !dst.proj.is_empty() {
                    let t = self.ty(dst)?;
                    self.drop_at(&t, d)?;
                }
                self.put(d, src)?;
            }
            InstKind::Make {
                dst,
                variant,
                fields,
            } => {
                let d = self.addr(dst)?;
                let mut o = 0;
                if let Some(v) = variant {
                    let tag = self.g.tag(&self.ty(dst)?, *v);
                    self.store_k(d, 0, tag as i128);
                    o = 8;
                }
                let seal = self.g.secrets && self.g.prog.secret(&self.ty(dst)?).is_some();
                for x in fields {
                    let a = self.at(d, o);
                    match x.place() {
                        // The temporary that held the content is overwritten too.
                        Some(p) if seal => {
                            let s = self.addr(p)?;
                            let n = self.g.size(&self.ty(p)?);
                            self.carry(a, s, n);
                        }
                        _ => self.put(a, x)?,
                    }
                    o += self.g.size(&self.op_ty(x)?);
                }
            }
            InstKind::Borrow { dst, place, .. } => {
                let d = self.addr(dst)?;
                if self.ty(dst)?.is_slice() {
                    let (p, n) = self.base(place)?;
                    self.store(p, d, 0);
                    self.store(n, d, 8);
                } else {
                    let a = self.addr(place)?;
                    self.store(a, d, 0);
                }
            }
            InstKind::Slice { dst, place, lo, hi } => {
                let el = self.g.prog.elem(&self.ty(place)?).ok_or("bad slice")?;
                let (lo, hi) = (self.index(lo)?, self.index(hi)?);
                let (p, _) = self.base(place)?;
                let sz = self.k(self.g.size(&el) as i128);
                let off = self.b.ins().imul(lo, sz);
                let p = self.b.ins().iadd(p, off);
                let empty = self.b.ins().icmp(IntCC::UnsignedLessThan, hi, lo);
                let span = self.b.ins().isub(hi, lo);
                let span = self.b.ins().iadd_imm_s(span, 1);
                let z = self.k(0);
                let n = self.b.ins().select(empty, z, span);
                let d = self.addr(dst)?;
                self.store(p, d, 0);
                self.store(n, d, 8);
            }
            InstKind::Len { dst, place } => {
                let n = self.len(place)?;
                let d = self.addr(dst)?;
                self.store(n, d, 0);
            }
            InstKind::IsVariant {
                dst,
                place,
                variant,
            } => {
                let a = self.addr(place)?;
                let t = self.load(a, 0);
                let tag = self.g.tag(&self.ty(place)?, *variant);
                let c = self.b.ins().icmp_imm_s(IntCC::Equal, t, tag);
                let c = self.wide(c);
                let d = self.addr(dst)?;
                self.store(c, d, 0);
            }
            InstKind::Arith {
                dst,
                op,
                mode,
                kind,
                a,
                b,
            } => {
                if kind.wide() {
                    let v = (
                        self.arith2(*op, *kind, a, b, 0)?,
                        self.arith2(*op, *kind, a, b, 1)?,
                    );
                    let d = self.addr(dst)?;
                    if *mode == Mode::Checked {
                        let o = self.arith2(*op, *kind, a, b, 2)?;
                        self.store(o, d, 0);
                        let inner = self.at(d, 8);
                        self.put2(inner, v);
                    } else {
                        self.put2(d, v);
                    }
                    return Ok(());
                }
                let (x, y) = (self.val(a)?, self.val(b)?);
                let (v, o) = self.arith(*op, *kind, x, y);
                let d = self.addr(dst)?;
                if *mode == Mode::Checked {
                    let o = self.wide(o);
                    self.store(o, d, 0);
                    self.store(v, d, 8);
                } else {
                    self.store(v, d, 0);
                }
            }
            InstKind::Float {
                dst,
                op,
                kind,
                a,
                b,
            } => {
                let k = *kind;
                let (x, y) = (self.val(a)?, self.val(b)?);
                let v = if *op == FloatOp::Bits {
                    x
                } else {
                    let (x, y) = (self.unpack(k, x), self.unpack(k, y));
                    let r = match op {
                        FloatOp::Add => self.b.ins().fadd(x, y),
                        FloatOp::Sub => self.b.ins().fsub(x, y),
                        FloatOp::Mul => self.b.ins().fmul(x, y),
                        FloatOp::Div => self.b.ins().fdiv(x, y),
                        _ => self.b.ins().fneg(x),
                    };
                    self.pack(k, r)
                };
                let d = self.addr(dst)?;
                self.store(v, d, 0);
            }
            InstKind::Not { dst, a } => {
                let v = self.val(a)?;
                let one = self.k(1);
                let v = self.b.ins().bxor(v, one);
                let d = self.addr(dst)?;
                self.store(v, d, 0);
            }
            InstKind::Cmp { dst, op, a, b } => {
                let t = self.op_ty(a)?;
                let c = if matches!(t, Ty::Str | Ty::String) {
                    let (x, y) = (self.op_addr(a)?, self.op_addr(b)?);
                    let r = self.compare_bytes(x, y);
                    self.b.ins().icmp_imm_s(cond(*op, true), r, 0)
                } else if self.g.prog.is_wide(&t) {
                    let s = self.signed(a)?;
                    let (x, y) = (self.val2(a)?, self.val2(b)?);
                    self.cmp2(*op, s, x, y)
                } else if let Ty::Float(k) = t {
                    let (x, y) = (self.val(a)?, self.val(b)?);
                    let (x, y) = (self.unpack(k, x), self.unpack(k, y));
                    self.b.ins().fcmp(fcond(*op), x, y)
                } else if matches!(t, Ty::Def(_)) && self.g.prog.int_kind(&t).is_none() {
                    let (x, y) = (self.op_addr(a)?, self.op_addr(b)?);
                    let r = self.eq_call(&t, x, y)?;
                    let cc = if *op == Cmp::Eq {
                        IntCC::NotEqual
                    } else {
                        IntCC::Equal
                    };
                    self.b.ins().icmp_imm_s(cc, r, 0)
                } else {
                    let s = self.signed(a)?;
                    let (x, y) = (self.val(a)?, self.val(b)?);
                    self.b.ins().icmp(cond(*op, s), x, y)
                };
                let c = self.wide(c);
                let d = self.addr(dst)?;
                self.store(c, d, 0);
            }
            InstKind::Convert { dst, a, checked } => {
                let v = self.val(a)?;
                let d = self.addr(dst)?;
                let from = self.op_ty(a)?;
                let to = match self.ty(dst)? {
                    Ty::Result(t, _) if *checked => *t,
                    t => t,
                };
                if self.g.prog.is_wide(&from) || self.g.prog.is_wide(&to) {
                    let (fk, tk) = (self.kind(&from)?, self.kind(&to)?);
                    let w = self.val2(a)?;
                    if *checked {
                        let (lo, hi) = self.g.prog.bounds(&to).ok_or("bad try_from")?;
                        let o = self.outside2(w, fk, tk, lo, hi);
                        let o = self.wide(o);
                        self.store(o, d, 0);
                        let inner = self.at(d, 8);
                        self.store_int(inner, tk, w);
                    } else {
                        self.store_int(d, tk, w);
                    }
                } else if matches!(from, Ty::Float(_)) || matches!(to, Ty::Float(_)) {
                    let (r, ok) = self.float_convert(&from, &to, v)?;
                    if *checked {
                        let bad = self.b.ins().icmp_imm_s(IntCC::Equal, ok, 0);
                        let bad = self.wide(bad);
                        self.store(bad, d, 0);
                        self.store(r, d, 8);
                    } else {
                        self.store(r, d, 0);
                    }
                } else if *checked {
                    let Ty::Result(t, _) = self.ty(dst)? else {
                        return Err("bad try_from".into());
                    };
                    let (lo, hi) = self.g.prog.bounds(&t).ok_or("bad try_from")?;
                    let s = self.signed(a)?;
                    let o = self.outside(v, s, lo, hi);
                    let o = self.wide(o);
                    self.store(o, d, 0);
                    self.store(v, d, 8);
                } else {
                    self.store(v, d, 0);
                }
            }
            InstKind::Call { dst, callee, args } => {
                let mut o = 0;
                let n = match callee {
                    Callee::Fn(n) => n,
                    Callee::Locked(obj, n) => {
                        let a = self.object(*obj);
                        self.store(a, buf, 0);
                        o = 8;
                        n
                    }
                    Callee::Builtin(b) => return self.builtin(dst, *b, args),
                    Callee::Sys(s) => return self.sys(dst, s, args),
                };
                for x in args {
                    let a = self.at(buf, o);
                    self.put(a, x)?;
                    o += self.g.size(&self.op_ty(x)?);
                }
                let dp = self.depth();
                let depth = self.load(dp, 0);
                let deep = self.b.ins().icmp_imm_s(
                    IntCC::UnsignedGreaterThanOrEqual,
                    depth,
                    crate::MAX_CALL_DEPTH as i64,
                );
                self.fault_if(deep, Fault::Pool)?;
                let more = self.b.ins().iadd_imm_s(depth, 1);
                self.store(more, dp, 0);
                let d = self.addr(dst)?;
                let f = self.g.funcs[*n].ok_or("missing function")?;
                if let Callee::Locked(obj, n) = callee {
                    self.lock(*obj, *n, "segl_rt_lock");
                }
                self.call(f, &[d, buf]);
                if let Callee::Locked(obj, n) = callee {
                    self.lock(*obj, *n, "segl_rt_unlock");
                }
                self.store(depth, dp, 0);
            }
            InstKind::Drop { slot } | InstKind::End { slot } => {
                let sl = &self.func().slots[*slot];
                let t = &sl.ty;
                if !sl.temp && self.g.rt.contains_key("segl_rt_trace") {
                    let text = format!("{}\n", sl.name);
                    let d = self.g.bytes(text.as_bytes())?;
                    let p = self.global(d);
                    let n = self.k(text.len() as i128);
                    self.rt("segl_rt_trace", &[p, n]);
                }
                if self.g.prog.needs_drop(t) {
                    let a = self.slot(*slot);
                    self.drop_at(t, a)?;
                    let n = self.g.size(t);
                    if self.sealed(t) {
                        self.wipe(a, n);
                    } else {
                        self.zero(a, n);
                    }
                }
            }
            InstKind::CheckRange { val, lo, hi } if self.g.prog.is_wide(&self.op_ty(val)?) => {
                let k = self.kind(&self.op_ty(val)?)?;
                let v = self.val2(val)?;
                let o = self.outside2(v, k, k, *lo, *hi);
                self.fault_if(o, Fault::Range)?;
            }
            InstKind::CheckRange { val, lo, hi } => {
                let s = self.signed(val)?;
                let v = self.val(val)?;
                let o = self.outside(v, s, *lo, *hi);
                self.fault_if(o, Fault::Range)?;
            }
            InstKind::CheckOverflow { op, kind, a, b } if kind.wide() => {
                let o = self.arith2(*op, *kind, a, b, 2)?;
                self.fault_if(o, Fault::Overflow)?;
            }
            InstKind::CheckOverflow { op, kind, a, b } => {
                let (x, y) = (self.val(a)?, self.val(b)?);
                let (_, o) = self.arith(*op, *kind, x, y);
                self.fault_if(o, Fault::Overflow)?;
            }
            InstKind::CheckDivZero { val } => {
                let mut v = self.val(val)?;
                if self.g.prog.is_wide(&self.op_ty(val)?) {
                    let (l, h) = self.val2(val)?;
                    v = self.b.ins().bor(l, h);
                }
                if let Ty::Float(k) = self.op_ty(val)? {
                    // Both zeros count.
                    let m = self.k((k.sign() - 1) as i128);
                    v = self.b.ins().band(v, m);
                }
                let o = self.b.ins().icmp_imm_s(IntCC::Equal, v, 0);
                self.fault_if(o, Fault::DivZero)?;
            }
            InstKind::CheckBounds { idx, place } => {
                let i = self.index(idx)?;
                let n = self.len(place)?;
                // A negative index is huge when read as unsigned.
                let o = self.b.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, i, n);
                self.fault_if(o, Fault::Bounds)?;
            }
            InstKind::Check { fault, val } => {
                let v = self.val(val)?;
                let o = self.b.ins().icmp_imm_s(IntCC::Equal, v, 0);
                self.fault_if(o, *fault)?;
            }
            _ => return Err("misplaced instruction".into()),
        }
        Ok(())
    }
}
