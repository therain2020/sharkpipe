fn main() {
    if let Err(e) = sharkpipe_mcp::run_stdio() {
        eprintln!("error: {}", e);
        std::process::exit(1);
    }
}
