use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

use crate::check::{transition, CheckResult, Kind, Notify, Spec};
use crate::error::Error;

const BASE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS monitors (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    interval_secs INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS states (
    monitor_id INTEGER PRIMARY KEY REFERENCES monitors(id) ON DELETE CASCADE,
    is_down INTEGER NOT NULL,
    alert_open INTEGER NOT NULL,
    consecutive_failures INTEGER NOT NULL,
    latency_ms INTEGER,
    message TEXT,
    checked_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS checks (
    id INTEGER PRIMARY KEY,
    monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    ok INTEGER NOT NULL,
    latency_ms INTEGER NOT NULL,
    message TEXT NOT NULL,
    checked_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS checks_by_monitor ON checks (monitor_id, id DESC);
";

const MIGRATIONS: &[&str] = &["
ALTER TABLE monitors ADD COLUMN keyword TEXT;

CREATE INDEX IF NOT EXISTS checks_by_time ON checks (monitor_id, checked_at);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    is_down INTEGER NOT NULL,
    message TEXT NOT NULL,
    at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS events_by_monitor ON events (monitor_id, id DESC);

CREATE TABLE IF NOT EXISTS recipients (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    created_at INTEGER NOT NULL
);
", "
ALTER TABLE monitors ADD COLUMN insecure_tls INTEGER NOT NULL DEFAULT 0;
"];

const DAY: i64 = 86_400;
const BEATS: i64 = 50;
const KEEP_CHECKS: i64 = 7 * DAY;
const KEEP_EVENTS: i64 = 90 * DAY;
const CHART_POINTS: usize = 300;
const EVENTS_LIMIT: i64 = 50;

const MONITOR_SELECT: &str = "
SELECT
    m.id AS id,
    m.name AS name,
    m.kind AS kind,
    m.target AS target,
    m.keyword AS keyword,
    m.insecure_tls AS insecure_tls,
    m.interval_secs AS interval_secs,
    m.enabled AS enabled,
    s.is_down AS is_down,
    s.alert_open AS alert_open,
    s.consecutive_failures AS consecutive_failures,
    s.latency_ms AS latency_ms,
    s.message AS message,
    s.checked_at AS checked_at
FROM monitors m
LEFT JOIN states s ON s.monitor_id = m.id";

const EVENT_SELECT: &str = "
SELECT e.monitor_id, m.name, e.is_down, e.message, e.at
FROM events e
JOIN monitors m ON m.id = e.monitor_id";

#[derive(Clone, Debug)]
pub struct Job {
    pub id: i64,
    pub name: String,
    pub kind: Kind,
    pub target: String,
    pub keyword: Option<String>,
    pub insecure_tls: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Beat {
    pub ok: bool,
    pub latency_ms: i64,
    pub message: String,
    pub checked_at: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct MonitorView {
    pub id: i64,
    pub name: String,
    pub kind: String,
    pub target: String,
    pub keyword: Option<String>,
    pub insecure_tls: bool,
    pub interval_secs: i64,
    pub enabled: bool,
    pub status: &'static str,
    pub latency_ms: Option<i64>,
    pub message: Option<String>,
    pub checked_at: Option<i64>,
    pub consecutive_failures: i64,
    pub uptime_24h: Option<f64>,
    pub avg_latency_24h: Option<f64>,
    pub beats: Vec<Beat>,
}

#[derive(Debug, Serialize)]
pub struct Point {
    pub t: i64,
    pub latency_ms: Option<i64>,
    pub ok: bool,
}

#[derive(Debug, Serialize)]
pub struct Event {
    pub monitor_id: i64,
    pub monitor_name: String,
    pub status: &'static str,
    pub message: String,
    pub at: i64,
}

#[derive(Debug, Serialize)]
pub struct Stats {
    pub uptime_24h: Option<f64>,
    pub uptime_7d: Option<f64>,
    pub avg_latency_24h: Option<f64>,
    pub points: Vec<Point>,
    pub events: Vec<Event>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Recipient {
    pub id: i64,
    pub email: String,
}

struct Sample {
    ok: bool,
    latency_ms: i64,
    at: i64,
}

struct Window {
    uptime: Option<f64>,
    avg_latency: Option<f64>,
}

pub fn open(path: &Path) -> Result<Connection, Error> {
    if let Some(parent) = path.parent() {
        if parent.components().next().is_some() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let conn = Connection::open(path)?;
    init(&conn, true)?;
    Ok(conn)
}

fn init(conn: &Connection, wal: bool) -> Result<(), Error> {
    conn.pragma_update(None, "foreign_keys", true)?;
    conn.pragma_update(None, "busy_timeout", 5000)?;
    if wal {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
    }
    conn.execute_batch(BASE_SCHEMA)?;
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let applied = usize::try_from(version).unwrap_or(0);
    for (index, sql) in MIGRATIONS.iter().enumerate().skip(applied) {
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", index as i64 + 1)?;
        tx.commit()?;
    }
    Ok(())
}

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

pub fn insert(conn: &Connection, spec: &Spec) -> Result<i64, Error> {
    conn.execute(
        "INSERT INTO monitors (name, kind, target, keyword, insecure_tls, interval_secs, enabled, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7)",
        params![
            spec.name,
            spec.kind.as_str(),
            spec.target,
            spec.keyword,
            spec.insecure_tls as i64,
            spec.interval_secs,
            now()
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn update(conn: &Connection, id: i64, spec: &Spec) -> Result<bool, Error> {
    let changed = conn.execute(
        "UPDATE monitors
         SET name = ?1, kind = ?2, target = ?3, keyword = ?4, insecure_tls = ?5, interval_secs = ?6
         WHERE id = ?7",
        params![
            spec.name,
            spec.kind.as_str(),
            spec.target,
            spec.keyword,
            spec.insecure_tls as i64,
            spec.interval_secs,
            id
        ],
    )?;
    Ok(changed > 0)
}

pub fn delete(conn: &Connection, id: i64) -> Result<bool, Error> {
    let changed = conn.execute("DELETE FROM monitors WHERE id = ?1", [id])?;
    Ok(changed > 0)
}

pub fn set_enabled(conn: &Connection, id: i64, enabled: bool) -> Result<bool, Error> {
    let changed = conn.execute(
        "UPDATE monitors SET enabled = ?1 WHERE id = ?2",
        params![enabled as i64, id],
    )?;
    Ok(changed > 0)
}

pub fn list(conn: &Connection, now: i64) -> Result<Vec<MonitorView>, Error> {
    let mut stmt = conn.prepare(&format!(
        "{MONITOR_SELECT} ORDER BY m.name COLLATE NOCASE, m.id"
    ))?;
    let mut views = stmt
        .query_map([], row_to_view)?
        .collect::<Result<Vec<_>, _>>()?;
    for view in &mut views {
        fill(conn, view, now)?;
    }
    Ok(views)
}

pub fn get(conn: &Connection, id: i64, now: i64) -> Result<Option<MonitorView>, Error> {
    let mut stmt = conn.prepare(&format!("{MONITOR_SELECT} WHERE m.id = ?1"))?;
    let Some(mut view) = stmt.query_row([id], row_to_view).optional()? else {
        return Ok(None);
    };
    fill(conn, &mut view, now)?;
    Ok(Some(view))
}

pub fn job(conn: &Connection, id: i64) -> Result<Option<Job>, Error> {
    let row = conn
        .query_row(
            "SELECT id, name, kind, target, keyword, insecure_tls FROM monitors WHERE id = ?1",
            [id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, i64>(5)? != 0,
                ))
            },
        )
        .optional()?;
    let Some((id, name, kind, target, keyword, insecure_tls)) = row else {
        return Ok(None);
    };
    let kind =
        Kind::parse(&kind).ok_or_else(|| Error::Internal(format!("неизвестный тип {kind}")))?;
    Ok(Some(Job {
        id,
        name,
        kind,
        target,
        keyword,
        insecure_tls,
    }))
}

pub fn due_ids(conn: &Connection, now: i64) -> Result<Vec<i64>, Error> {
    let mut stmt = conn.prepare(
        "SELECT m.id
         FROM monitors m
         LEFT JOIN states s ON s.monitor_id = m.id
         WHERE m.enabled = 1
           AND (s.checked_at IS NULL OR s.checked_at <= ?1 - m.interval_secs)
         ORDER BY s.checked_at IS NOT NULL, s.checked_at",
    )?;
    let ids = stmt
        .query_map([now], |row| row.get(0))?
        .collect::<Result<Vec<i64>, _>>()?;
    Ok(ids)
}

pub fn record(
    conn: &Connection,
    id: i64,
    result: &CheckResult,
    threshold: i64,
) -> Result<Notify, Error> {
    let tx = conn.unchecked_transaction()?;
    if !exists(&tx, id)? {
        return Err(Error::NotFound);
    }
    let previous = tx
        .query_row(
            "SELECT is_down, alert_open, consecutive_failures FROM states WHERE monitor_id = ?1",
            [id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)? != 0,
                    row.get::<_, i64>(1)? != 0,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?;
    let was_down = previous.map(|(is_down, _, _)| is_down);
    let (alert_open, consecutive) = previous
        .map(|(_, alert_open, consecutive)| (alert_open, consecutive))
        .unwrap_or((false, 0));
    let outcome = transition(alert_open, consecutive, threshold, result.ok);
    let checked_at = now();
    tx.execute(
        "INSERT INTO checks (monitor_id, ok, latency_ms, message, checked_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            id,
            result.ok as i64,
            result.latency_ms,
            result.message,
            checked_at
        ],
    )?;
    tx.execute(
        "INSERT INTO states (
            monitor_id, is_down, alert_open, consecutive_failures, latency_ms, message, checked_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(monitor_id) DO UPDATE SET
            is_down = excluded.is_down,
            alert_open = excluded.alert_open,
            consecutive_failures = excluded.consecutive_failures,
            latency_ms = excluded.latency_ms,
            message = excluded.message,
            checked_at = excluded.checked_at",
        params![
            id,
            outcome.is_down as i64,
            outcome.alert_open as i64,
            outcome.consecutive_failures,
            result.latency_ms,
            result.message,
            checked_at
        ],
    )?;
    if was_down != Some(outcome.is_down) {
        tx.execute(
            "INSERT INTO events (monitor_id, is_down, message, at) VALUES (?1, ?2, ?3, ?4)",
            params![id, outcome.is_down as i64, result.message, checked_at],
        )?;
    }
    tx.commit()?;
    Ok(outcome.notify)
}

pub fn prune(conn: &Connection, now: i64) -> Result<(), Error> {
    conn.execute(
        "DELETE FROM checks WHERE checked_at < ?1",
        [now - KEEP_CHECKS],
    )?;
    conn.execute("DELETE FROM events WHERE at < ?1", [now - KEEP_EVENTS])?;
    Ok(())
}

pub fn stats(conn: &Connection, id: i64, now: i64) -> Result<Stats, Error> {
    if !exists(conn, id)? {
        return Err(Error::NotFound);
    }
    let day = window(conn, id, now - DAY)?;
    let week = window(conn, id, now - 7 * DAY)?;
    let mut stmt = conn.prepare(
        "SELECT ok, latency_ms, checked_at
         FROM checks
         WHERE monitor_id = ?1 AND checked_at >= ?2
         ORDER BY id",
    )?;
    let samples = stmt
        .query_map(params![id, now - DAY], |row| {
            Ok(Sample {
                ok: row.get::<_, i64>(0)? != 0,
                latency_ms: row.get(1)?,
                at: row.get(2)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut stmt = conn.prepare(&format!(
        "{EVENT_SELECT} WHERE e.monitor_id = ?1 ORDER BY e.id DESC LIMIT ?2"
    ))?;
    let events = stmt
        .query_map(params![id, EVENTS_LIMIT], row_to_event)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Stats {
        uptime_24h: day.uptime,
        uptime_7d: week.uptime,
        avg_latency_24h: day.avg_latency,
        points: downsample(&samples, CHART_POINTS),
        events,
    })
}

pub fn recent_events(conn: &Connection) -> Result<Vec<Event>, Error> {
    let mut stmt = conn.prepare(&format!("{EVENT_SELECT} ORDER BY e.id DESC LIMIT ?1"))?;
    let events = stmt
        .query_map([EVENTS_LIMIT], row_to_event)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(events)
}

pub fn recipients(conn: &Connection) -> Result<Vec<Recipient>, Error> {
    let mut stmt =
        conn.prepare("SELECT id, email FROM recipients ORDER BY email COLLATE NOCASE")?;
    let rows = stmt
        .query_map([], |row| {
            Ok(Recipient {
                id: row.get(0)?,
                email: row.get(1)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn recipient_emails(conn: &Connection) -> Result<Vec<String>, Error> {
    Ok(recipients(conn)?.into_iter().map(|r| r.email).collect())
}

pub fn add_recipient(conn: &Connection, email: &str) -> Result<Recipient, Error> {
    match conn.execute(
        "INSERT INTO recipients (email, created_at) VALUES (?1, ?2)",
        params![email, now()],
    ) {
        Ok(_) => Ok(Recipient {
            id: conn.last_insert_rowid(),
            email: email.to_string(),
        }),
        Err(rusqlite::Error::SqliteFailure(err, _))
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            Err(Error::Bad("этот адрес уже есть".into()))
        }
        Err(err) => Err(err.into()),
    }
}

pub fn delete_recipient(conn: &Connection, id: i64) -> Result<bool, Error> {
    let changed = conn.execute("DELETE FROM recipients WHERE id = ?1", [id])?;
    Ok(changed > 0)
}

fn exists(conn: &Connection, id: i64) -> Result<bool, Error> {
    let found = conn
        .query_row("SELECT 1 FROM monitors WHERE id = ?1", [id], |_| Ok(()))
        .optional()?;
    Ok(found.is_some())
}

fn fill(conn: &Connection, view: &mut MonitorView, now: i64) -> Result<(), Error> {
    let mut stmt = conn.prepare_cached(
        "SELECT ok, latency_ms, message, checked_at
         FROM checks
         WHERE monitor_id = ?1
         ORDER BY id DESC
         LIMIT ?2",
    )?;
    let mut beats = stmt
        .query_map(params![view.id, BEATS], |row| {
            Ok(Beat {
                ok: row.get::<_, i64>(0)? != 0,
                latency_ms: row.get(1)?,
                message: row.get(2)?,
                checked_at: row.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    beats.reverse();
    view.beats = beats;
    let day = window(conn, view.id, now - DAY)?;
    view.uptime_24h = day.uptime;
    view.avg_latency_24h = day.avg_latency;
    Ok(())
}

fn window(conn: &Connection, id: i64, since: i64) -> Result<Window, Error> {
    let (total, up, avg_latency) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(ok), 0), AVG(CASE WHEN ok = 1 THEN latency_ms END)
         FROM checks
         WHERE monitor_id = ?1 AND checked_at >= ?2",
        params![id, since],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<f64>>(2)?,
            ))
        },
    )?;
    let uptime = (total > 0).then(|| up as f64 * 100.0 / total as f64);
    Ok(Window {
        uptime,
        avg_latency,
    })
}

fn downsample(samples: &[Sample], max: usize) -> Vec<Point> {
    if samples.is_empty() {
        return Vec::new();
    }
    let chunk = samples.len().div_ceil(max.max(1));
    samples
        .chunks(chunk)
        .map(|group| {
            let latencies: Vec<i64> = group
                .iter()
                .filter(|sample| sample.ok)
                .map(|sample| sample.latency_ms)
                .collect();
            let latency_ms = (!latencies.is_empty())
                .then(|| latencies.iter().sum::<i64>() / latencies.len() as i64);
            Point {
                t: group.last().map(|sample| sample.at).unwrap_or_default(),
                latency_ms,
                ok: group.iter().all(|sample| sample.ok),
            }
        })
        .collect()
}

fn row_to_view(row: &rusqlite::Row<'_>) -> rusqlite::Result<MonitorView> {
    let is_down: Option<i64> = row.get("is_down")?;
    let alert_open: Option<i64> = row.get("alert_open")?;
    let status = match (is_down, alert_open) {
        (None, _) => "unknown",
        (Some(0), _) => "up",
        (Some(_), Some(open)) if open != 0 => "down",
        _ => "pending",
    };
    Ok(MonitorView {
        id: row.get("id")?,
        name: row.get("name")?,
        kind: row.get("kind")?,
        target: row.get("target")?,
        keyword: row.get("keyword")?,
        insecure_tls: row.get::<_, i64>("insecure_tls")? != 0,
        interval_secs: row.get("interval_secs")?,
        enabled: row.get::<_, i64>("enabled")? != 0,
        status,
        latency_ms: row.get("latency_ms")?,
        message: row.get("message")?,
        checked_at: row.get("checked_at")?,
        consecutive_failures: row
            .get::<_, Option<i64>>("consecutive_failures")?
            .unwrap_or(0),
        uptime_24h: None,
        avg_latency_24h: None,
        beats: Vec::new(),
    })
}

fn row_to_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<Event> {
    Ok(Event {
        monitor_id: row.get(0)?,
        monitor_name: row.get(1)?,
        status: if row.get::<_, i64>(2)? != 0 {
            "down"
        } else {
            "up"
        },
        message: row.get(3)?,
        at: row.get(4)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::parse_spec;

    fn memory() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        init(&conn, false).unwrap();
        conn
    }

    fn result(ok: bool, latency_ms: i64) -> CheckResult {
        CheckResult {
            ok,
            latency_ms,
            message: if ok { "HTTP 200" } else { "таймаут" }.into(),
        }
    }

    #[test]
    fn records_status_events_and_deletes_with_history() {
        let conn = memory();
        let spec = parse_spec("сайт", "http", "https://example.com", None, false, 60).unwrap();
        let id = insert(&conn, &spec).unwrap();

        assert_eq!(
            record(&conn, id, &result(true, 20), 2).unwrap(),
            Notify::None
        );
        assert_eq!(
            record(&conn, id, &result(false, 0), 2).unwrap(),
            Notify::None
        );
        let view = get(&conn, id, now()).unwrap().unwrap();
        assert_eq!(view.status, "pending");
        assert_eq!(view.consecutive_failures, 1);

        assert_eq!(
            record(&conn, id, &result(false, 0), 2).unwrap(),
            Notify::Down
        );
        let view = get(&conn, id, now()).unwrap().unwrap();
        assert_eq!(view.status, "down");
        assert_eq!(view.beats.len(), 3);
        assert!(view.beats[0].ok);
        assert!((view.uptime_24h.unwrap() - 100.0 / 3.0).abs() < 0.01);
        assert_eq!(view.avg_latency_24h, Some(20.0));

        assert_eq!(record(&conn, id, &result(true, 30), 2).unwrap(), Notify::Up);
        let summary = stats(&conn, id, now()).unwrap();
        let statuses: Vec<_> = summary.events.iter().map(|event| event.status).collect();
        assert_eq!(statuses, ["up", "down", "up"]);
        assert_eq!(summary.points.len(), 4);
        assert_eq!(recent_events(&conn).unwrap().len(), 3);

        assert!(delete(&conn, id).unwrap());
        assert!(stats(&conn, id, now()).is_err());
        assert!(recent_events(&conn).unwrap().is_empty());
    }

    #[test]
    fn updates_monitor_keyword() {
        let conn = memory();
        let spec = parse_spec("сайт", "http", "https://example.com", None, false, 60).unwrap();
        let id = insert(&conn, &spec).unwrap();
        let spec = parse_spec(
            "здоровье",
            "keyword",
            "https://example.com/health",
            Some("ok"),
            false,
            120,
        )
        .unwrap();
        assert!(update(&conn, id, &spec).unwrap());
        let job = job(&conn, id).unwrap().unwrap();
        assert_eq!(job.kind, Kind::Keyword);
        assert_eq!(job.keyword.as_deref(), Some("ok"));
        assert!(!update(&conn, id + 1, &spec).unwrap());
    }

    #[test]
    fn recipients_are_unique_ignoring_case() {
        let conn = memory();
        let first = add_recipient(&conn, "admin@example.com").unwrap();
        add_recipient(&conn, "ops@example.com").unwrap();
        assert!(matches!(
            add_recipient(&conn, "ADMIN@example.com"),
            Err(Error::Bad(_))
        ));
        assert_eq!(
            recipient_emails(&conn).unwrap(),
            ["admin@example.com", "ops@example.com"]
        );
        assert!(delete_recipient(&conn, first.id).unwrap());
        assert_eq!(recipient_emails(&conn).unwrap(), ["ops@example.com"]);
    }

    #[test]
    fn migrates_database_from_first_version() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(BASE_SCHEMA).unwrap();
        conn.execute(
            "INSERT INTO monitors (name, kind, target, interval_secs, enabled, created_at)
             VALUES ('старый', 'tcp', '10.0.0.1:22', 60, 1, 0)",
            [],
        )
        .unwrap();
        init(&conn, false).unwrap();
        init(&conn, false).unwrap();
        let views = list(&conn, now()).unwrap();
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].keyword, None);
        assert_eq!(views[0].status, "unknown");
    }

    #[test]
    fn downsample_keeps_failures_visible() {
        let samples: Vec<Sample> = (0..1000)
            .map(|index| Sample {
                ok: index != 500,
                latency_ms: 10,
                at: index,
            })
            .collect();
        let points = downsample(&samples, 300);
        assert!(points.len() <= 300);
        assert_eq!(points.iter().filter(|point| !point.ok).count(), 1);
        assert_eq!(points.last().unwrap().t, 999);
    }
}
