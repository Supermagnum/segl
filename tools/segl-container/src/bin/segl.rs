fn main() {
    let args = segl_container::cli::main_args();
    std::process::exit(segl_container::cli::run(
        segl_container::BuildKind::Release,
        &args,
    ));
}
