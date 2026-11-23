use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::Connection;
use serde::Serialize;
use tokio::sync::Semaphore;

use crate::check::{self, CheckResult, Notify};
use crate::config::Config;
use crate::db::{self, Event, Job, MonitorView, Recipient, Stats};
use crate::error::Error;
use crate::mail;

const PRUNE_EVERY_SECS: i64 = 3600;

#[derive(Clone)]
pub struct App {
    db: Arc<Mutex<Connection>>,
    config: Arc<Config>,
    agent: Arc<ureq::Agent>,
    insecure_agent: Arc<ureq::Agent>,
    inflight: Arc<Mutex<HashSet<i64>>>,
    permits: Arc<Semaphore>,
}

#[derive(Serialize)]
pub struct Settings {
    pub smtp_enabled: bool,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_security: &'static str,
    pub smtp_from: String,
    pub fail_threshold: i64,
    pub recipients: Vec<Recipient>,
}

pub struct MonitorInput<'a> {
    pub name: &'a str,
    pub kind: &'a str,
    pub target: &'a str,
    pub keyword: Option<&'a str>,
    pub insecure_tls: bool,
    pub interval_secs: i64,
}

impl App {
    pub fn new(config: Config, conn: Connection) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(config.timeout)
            .redirects(5)
            .build();
        let insecure_tls = native_tls::TlsConnector::builder()
            .danger_accept_invalid_certs(true)
            .danger_accept_invalid_hostnames(true)
            .build()
            .expect("insecure tls connector");
        let insecure_agent = ureq::AgentBuilder::new()
            .timeout(config.timeout)
            .redirects(5)
            .tls_connector(Arc::new(insecure_tls))
            .build();
        Self {
            db: Arc::new(Mutex::new(conn)),
            config: Arc::new(config),
            agent: Arc::new(agent),
            insecure_agent: Arc::new(insecure_agent),
            inflight: Arc::new(Mutex::new(HashSet::new())),
            permits: Arc::new(Semaphore::new(4)),
        }
    }

    pub fn fail_threshold(&self) -> i64 {
        self.config.fail_threshold
    }

    pub fn list(&self) -> Result<Vec<MonitorView>, Error> {
        db::list(&self.lock(), db::now())
    }

    pub fn stats(&self, id: i64) -> Result<Stats, Error> {
        db::stats(&self.lock(), id, db::now())
    }

    pub fn events(&self) -> Result<Vec<Event>, Error> {
        db::recent_events(&self.lock())
    }

    pub fn delete(&self, id: i64) -> Result<(), Error> {
        if db::delete(&self.lock(), id)? {
            Ok(())
        } else {
            Err(Error::NotFound)
        }
    }

    pub fn set_enabled(&self, id: i64, enabled: bool) -> Result<MonitorView, Error> {
        if !db::set_enabled(&self.lock(), id, enabled)? {
            return Err(Error::NotFound);
        }
        self.require(id)
    }

    pub async fn create(&self, input: MonitorInput<'_>) -> Result<MonitorView, Error> {
        let spec = parse(&input)?;
        let id = db::insert(&self.lock(), &spec)?;
        self.run_one(id).await?;
        self.require(id)
    }

    pub async fn update(&self, id: i64, input: MonitorInput<'_>) -> Result<MonitorView, Error> {
        let spec = parse(&input)?;
        if !db::update(&self.lock(), id, &spec)? {
            return Err(Error::NotFound);
        }
        self.run_one(id).await?;
        self.require(id)
    }

    pub async fn check_now(&self, id: i64) -> Result<MonitorView, Error> {
        if self.run_one(id).await?.is_none() {
            return Err(Error::NotFound);
        }
        self.require(id)
    }

    pub fn settings(&self) -> Result<Settings, Error> {
        let smtp = &self.config.smtp;
        Ok(Settings {
            smtp_enabled: smtp.ready(),
            smtp_host: smtp.host.clone(),
            smtp_port: smtp.port,
            smtp_security: smtp.security.as_str(),
            smtp_from: smtp.from.clone(),
            fail_threshold: self.config.fail_threshold,
            recipients: db::recipients(&self.lock())?,
        })
    }

    pub fn add_recipient(&self, email: &str) -> Result<Recipient, Error> {
        let email = mail::normalize_address(email).map_err(Error::Bad)?;
        db::add_recipient(&self.lock(), &email)
    }

    pub fn delete_recipient(&self, id: i64) -> Result<(), Error> {
        if db::delete_recipient(&self.lock(), id)? {
            Ok(())
        } else {
            Err(Error::NotFound)
        }
    }

    pub fn send_test(&self) -> Result<usize, Error> {
        let recipients = db::recipient_emails(&self.lock())?;
        mail::send_test(&self.config, &recipients).map_err(Error::Bad)
    }

    pub async fn schedule(self) {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut pruned_at = 0;
        loop {
            ticker.tick().await;
            let now = db::now();
            if now - pruned_at >= PRUNE_EVERY_SECS {
                if let Err(err) = db::prune(&self.lock(), now) {
                    eprintln!("очистка истории: {err}");
                }
                pruned_at = now;
            }
            let ids = match db::due_ids(&self.lock(), now) {
                Ok(ids) => ids,
                Err(err) => {
                    eprintln!("расписание: {err}");
                    continue;
                }
            };
            let busy = self.inflight.lock().expect("inflight").clone();
            for id in ids {
                if busy.contains(&id) {
                    continue;
                }
                let app = self.clone();
                tokio::spawn(async move {
                    if let Err(err) = app.run_one(id).await {
                        eprintln!("проверка {id}: {err}");
                    }
                });
            }
        }
    }

    async fn run_one(&self, id: i64) -> Result<Option<()>, Error> {
        let job = match db::job(&self.lock(), id)? {
            Some(job) => job,
            None => return Ok(None),
        };
        let _hold = match Hold::try_new(&self.inflight, id) {
            Some(hold) => hold,
            None => return Ok(Some(())),
        };
        let _permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::Internal("семафор закрыт".into()))?;

        let agent = if job.insecure_tls {
            Arc::clone(&self.insecure_agent)
        } else {
            Arc::clone(&self.agent)
        };
        let kind = job.kind;
        let target = job.target.clone();
        let keyword = job.keyword.clone();
        let timeout = self.config.timeout;
        let result = tokio::task::spawn_blocking(move || {
            check::run(&agent, kind, &target, keyword.as_deref(), timeout)
        })
        .await
        .map_err(|err| Error::Internal(err.to_string()))?;

        let mark = if result.ok { "ok" } else { "fail" };
        let tls = if job.insecure_tls { " insecure-tls" } else { "" };
        eprintln!(
            "{mark} #{} {} {}{} {}мс {}",
            job.id,
            job.kind.as_str(),
            job.target,
            tls,
            result.latency_ms,
            result.message
        );

        let notify = match db::record(&self.lock(), id, &result, self.config.fail_threshold) {
            Ok(notify) => notify,
            Err(Error::NotFound) => return Ok(None),
            Err(err) => return Err(err),
        };
        if notify != Notify::None {
            self.spawn_mail(job, result, notify);
        }
        Ok(Some(()))
    }

    fn spawn_mail(&self, job: Job, result: CheckResult, notify: Notify) {
        if !self.config.smtp.ready() {
            return;
        }
        let recipients = match db::recipient_emails(&self.lock()) {
            Ok(recipients) if !recipients.is_empty() => recipients,
            Ok(_) => return,
            Err(err) => {
                eprintln!("почта: {err}");
                return;
            }
        };
        let config = Arc::clone(&self.config);
        tokio::spawn(async move {
            let send = tokio::task::spawn_blocking(move || {
                mail::send_transition(&config, &recipients, &job, &result, &notify)
            })
            .await;
            match send {
                Ok(Err(err)) => eprintln!("почта: {err}"),
                Err(err) => eprintln!("почта: {err}"),
                Ok(Ok(())) => {}
            }
        });
    }

    fn require(&self, id: i64) -> Result<MonitorView, Error> {
        db::get(&self.lock(), id, db::now())?.ok_or(Error::NotFound)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().expect("sqlite")
    }
}

fn parse(input: &MonitorInput<'_>) -> Result<check::Spec, Error> {
    check::parse_spec(
        input.name,
        input.kind,
        input.target,
        input.keyword,
        input.insecure_tls,
        input.interval_secs,
    )
    .map_err(Error::Bad)
}

struct Hold {
    set: Arc<Mutex<HashSet<i64>>>,
    id: i64,
}

impl Hold {
    fn try_new(set: &Arc<Mutex<HashSet<i64>>>, id: i64) -> Option<Self> {
        let mut guard = set.lock().expect("inflight");
        if guard.insert(id) {
            Some(Self {
                set: Arc::clone(set),
                id,
            })
        } else {
            None
        }
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.set.lock().expect("inflight").remove(&self.id);
    }
}
