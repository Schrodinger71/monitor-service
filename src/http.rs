use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::app::{App, MonitorInput, Settings};
use crate::db::{MonitorView, Recipient, Stats};
use crate::error::Error;

#[derive(Deserialize)]
struct MonitorBody {
    name: String,
    kind: String,
    target: String,
    #[serde(default)]
    keyword: Option<String>,
    #[serde(default)]
    insecure_tls: bool,
    #[serde(default = "default_interval")]
    interval_secs: i64,
}

impl MonitorBody {
    fn input(&self) -> MonitorInput<'_> {
        MonitorInput {
            name: &self.name,
            kind: &self.kind,
            target: &self.target,
            keyword: self.keyword.as_deref(),
            insecure_tls: self.insecure_tls,
            interval_secs: self.interval_secs,
        }
    }
}

fn default_interval() -> i64 {
    60
}

#[derive(Deserialize)]
struct EnabledBody {
    enabled: bool,
}

#[derive(Deserialize)]
struct RecipientBody {
    email: String,
}

pub fn router(app: App) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/monitors", get(list_monitors).post(create_monitor))
        .route(
            "/api/monitors/{id}",
            axum::routing::put(update_monitor)
                .patch(set_enabled)
                .delete(delete_monitor),
        )
        .route("/api/monitors/{id}/check", post(check_now))
        .route("/api/monitors/{id}/stats", get(stats))
        .route("/api/events", get(events))
        .route("/api/settings", get(settings))
        .route("/api/recipients", post(add_recipient))
        .route("/api/recipients/{id}", delete(delete_recipient))
        .route("/api/notify/test", post(test_mail))
        .with_state(app)
}

async fn index() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        include_str!("../assets/index.html"),
    )
}

async fn list_monitors(State(app): State<App>) -> Result<Json<Value>, Error> {
    Ok(Json(json!({
        "fail_threshold": app.fail_threshold(),
        "monitors": app.list()?,
    })))
}

async fn create_monitor(
    State(app): State<App>,
    Json(body): Json<MonitorBody>,
) -> Result<(StatusCode, Json<MonitorView>), Error> {
    let view = app.create(body.input()).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

async fn update_monitor(
    State(app): State<App>,
    Path(id): Path<i64>,
    Json(body): Json<MonitorBody>,
) -> Result<Json<MonitorView>, Error> {
    Ok(Json(app.update(id, body.input()).await?))
}

async fn delete_monitor(State(app): State<App>, Path(id): Path<i64>) -> Result<StatusCode, Error> {
    app.delete(id)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_enabled(
    State(app): State<App>,
    Path(id): Path<i64>,
    Json(body): Json<EnabledBody>,
) -> Result<Json<MonitorView>, Error> {
    Ok(Json(app.set_enabled(id, body.enabled)?))
}

async fn check_now(
    State(app): State<App>,
    Path(id): Path<i64>,
) -> Result<Json<MonitorView>, Error> {
    Ok(Json(app.check_now(id).await?))
}

async fn stats(State(app): State<App>, Path(id): Path<i64>) -> Result<Json<Stats>, Error> {
    Ok(Json(app.stats(id)?))
}

async fn events(State(app): State<App>) -> Result<Json<Value>, Error> {
    Ok(Json(json!({ "events": app.events()? })))
}

async fn settings(State(app): State<App>) -> Result<Json<Settings>, Error> {
    Ok(Json(app.settings()?))
}

async fn add_recipient(
    State(app): State<App>,
    Json(body): Json<RecipientBody>,
) -> Result<(StatusCode, Json<Recipient>), Error> {
    Ok((StatusCode::CREATED, Json(app.add_recipient(&body.email)?)))
}

async fn delete_recipient(
    State(app): State<App>,
    Path(id): Path<i64>,
) -> Result<StatusCode, Error> {
    app.delete_recipient(id)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn test_mail(State(app): State<App>) -> Result<Json<Value>, Error> {
    let sent = tokio::task::spawn_blocking(move || app.send_test())
        .await
        .map_err(|err| Error::Internal(err.to_string()))??;
    Ok(Json(json!({ "sent": sent })))
}
