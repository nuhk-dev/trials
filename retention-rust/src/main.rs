fn main() {
    if let Err(e) = app::start() {
        eprintln!("retention: failed to start: {e}");
        std::process::exit(1);
    }
}
