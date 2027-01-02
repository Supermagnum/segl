//! Builds the runtime in `tools/segl-rt` so that `seglc` can carry it.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn build(out: &str, cfg: &[&str]) {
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
    c.args(["--cfg", "runtime"]);
    for cfg in cfg {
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
    println!("cargo:rerun-if-changed=Cargo.lock");
    let lock = std::fs::read_to_string("Cargo.lock").unwrap();
    let v = lock
        .split("name = \"cranelift-codegen\"\nversion = \"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .expect("cranelift-codegen in Cargo.lock");
    println!("cargo:rustc-env=CRANELIFT_VERSION={v}");
    build("segl_rt.o", &[]);
    build("segl_rt_count.o", &["count"]);
    build("segl_rt_tasks.o", &["tasks"]);
    build("segl_rt_tasks_count.o", &["tasks", "count"]);
    build("segl_rt_text.o", &["text"]);
    build("segl_rt_text_count.o", &["text", "count"]);
    build("segl_rt_tasks_text.o", &["tasks", "text"]);
    build("segl_rt_tasks_text_count.o", &["tasks", "text", "count"]);
    build("segl_rt_broker.o", &["io"]);
    build("segl_rt_broker_count.o", &["io", "count"]);
    build("segl_rt_io.o", &["tasks", "io"]);
    build("segl_rt_io_count.o", &["tasks", "io", "count"]);
    // The same three versions for programs with secrets (`M38`).
    build("segl_rt_secret.o", &["secret", "text"]);
    build("segl_rt_secret_count.o", &["secret", "text", "count"]);
    build("segl_rt_secret_broker.o", &["secret", "io"]);
    build("segl_rt_secret_broker_count.o", &["secret", "io", "count"]);
    build("segl_rt_secret_io.o", &["secret", "tasks", "io"]);
    build(
        "segl_rt_secret_io_count.o",
        &["secret", "tasks", "io", "count"],
    );
    // For `Crypto` and bytes in `Storage` (`J79`).
    if env::var_os("CARGO_FEATURE_TEST_SIGNING").is_some() {
        build("segl_rt_crypt.o", &["secret", "io", "crypt"]);
        build("segl_rt_crypt_count.o", &["secret", "io", "crypt", "count"]);
        build("segl_rt_crypt_tasks.o", &["secret", "tasks", "io", "crypt"]);
        build(
            "segl_rt_crypt_tasks_count.o",
            &["secret", "tasks", "io", "crypt", "count"],
        );
    }
}
