fn main() {
    match volatilefirst::cli::entrypoint() {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("VolatileFirst error: {err}");
            std::process::exit(1);
        }
    }
}
