#[tokio::main]
async fn main() -> std::process::ExitCode {
    match zictl::run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("zictl: {err:#}");
            std::process::ExitCode::FAILURE
        }
    }
}
