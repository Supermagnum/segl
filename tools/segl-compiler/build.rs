//! Builds the runtime in `tools/segl-rt` so that `seglc` can carry it.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn build(out: &str, cfg: Option<&str>) {
    let dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let mut c = Command::new(env::var_os("RUSTC").unwrap());
    c.args([
        "--crate-name",
        "segl_rt",
        "--crate-type",
        "lib",
        "--edition",
        "2021",
        "--target",
        "x86_64-unknown-linux-gnu",
        "--emit",
        "obj",
        "-C",
        "panic=abort",
        "-C",
        "opt-level=2",
        "-C",
        "codegen-units=1",
        "-C",
        "relocation-model=pic",
        "-C",
        "debuginfo=0",
        "-C",
        "force-unwind-tables=no",
        "--remap-path-prefix=../segl-rt=segl-rt",
        "../segl-rt/src/lib.rs",
        "-o",
    ]);
    c.arg(dir.join(out));
    if let Some(cfg) = cfg {
        c.args(["--cfg", cfg]);
    }
    let o = c.output().expect("cannot start rustc for segl-rt");
    assert!(
        o.status.success(),
        "segl-rt: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}

fn main() {
    println!("cargo:rerun-if-changed=../segl-rt/src");
    build("segl_rt.o", None);
    build("segl_rt_count.o", Some("count"));
}
