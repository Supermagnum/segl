//! The simulated key holder is test-only. A release build refuses it.

fn main() {
    let simulated = std::env::var_os("CARGO_FEATURE_SIMULATED").is_some();
    if simulated && std::env::var("PROFILE").as_deref() != Ok("debug") {
        panic!("the simulated key holder is test-only and cannot be built in release mode");
    }
}
