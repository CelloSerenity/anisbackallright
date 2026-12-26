use std::env;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let address = env::var("ANISETTE_BIND").unwrap_or_else(|_| "127.0.0.1:6969".into());
    let mut args = env::args_os().skip(1);
    match (args.next(), args.next()) {
        (None, None) => {}
        (Some(flag), None) if flag == "--fallback" => {}
        (Some(flag), None) if flag == "--help" || flag == "-h" => {
            println!(
                "Usage: {} [--fallback]\n  --fallback  Use the built-in iloader profile (already the default)",
                env!("CARGO_PKG_NAME")
            );
            return Ok(());
        }
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Expected --fallback or --help",
            ));
        }
    };
    let directory = env::var_os("ANISETTE_DATA_DIR").unwrap_or_else(|| ".anisette".into());
    let app = anisette::router(directory.into())?;
    let listener = tokio::net::TcpListener::bind(&address).await?;
    println!("Listening on http://{}", listener.local_addr()?);
    axum::serve(listener, app).await
}
