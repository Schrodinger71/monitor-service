mod app;
mod check;
mod config;
mod db;
mod error;
mod http;
mod mail;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("ошибка: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let config = config::load()?;
    config::ensure_data_dir(&config.data_dir)?;
    if !config.bind.ip().is_loopback() {
        eprintln!("внимание: панель без пароля слушает не только localhost");
    }
    let bind = config.bind;
    let mail = if config.smtp.ready() {
        "SMTP включён, получатели настраиваются в панели"
    } else {
        "SMTP выключен"
    };
    let conn = db::open(&config.database_path()).map_err(|err| err.to_string())?;
    let app = app::App::new(config, conn);
    let scheduler = app.clone();
    tokio::spawn(scheduler.schedule());
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|err| format!("не удалось занять {bind}: {err}"))?;
    eprintln!("панель http://{bind}");
    eprintln!("{mail}");
    axum::serve(listener, http::router(app))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|err| err.to_string())
}
