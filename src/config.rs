use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

#[derive(Clone)]
pub struct Config {
    pub bind: SocketAddr,
    pub data_dir: PathBuf,
    pub timeout: Duration,
    pub fail_threshold: i64,
    pub smtp: SmtpConfig,
}

#[derive(Clone)]
pub struct SmtpConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub security: Security,
    pub username: String,
    pub password: String,
    pub from: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Security {
    StartTls,
    Tls,
    None,
}

impl Security {
    pub fn as_str(self) -> &'static str {
        match self {
            Security::StartTls => "starttls",
            Security::Tls => "tls",
            Security::None => "none",
        }
    }
}

impl SmtpConfig {
    pub fn ready(&self) -> bool {
        self.enabled && !self.host.is_empty() && !self.from.is_empty()
    }
}

impl Config {
    pub fn database_path(&self) -> PathBuf {
        self.data_dir.join("monitor.db")
    }
}

#[derive(Deserialize)]
struct FileConfig {
    #[serde(default)]
    server: ServerFile,
    #[serde(default)]
    check: CheckFile,
    #[serde(default)]
    smtp: SmtpFile,
}

#[derive(Deserialize)]
#[serde(default)]
struct ServerFile {
    bind: String,
    data_dir: String,
}

impl Default for ServerFile {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8080".into(),
            data_dir: "data".into(),
        }
    }
}

#[derive(Deserialize)]
#[serde(default)]
struct CheckFile {
    fail_threshold: i64,
    timeout_secs: u64,
}

impl Default for CheckFile {
    fn default() -> Self {
        Self {
            fail_threshold: 2,
            timeout_secs: 10,
        }
    }
}

#[derive(Deserialize)]
#[serde(default)]
struct SmtpFile {
    enabled: bool,
    host: String,
    port: u16,
    security: String,
    username: String,
    password: String,
    from: String,
}

impl Default for SmtpFile {
    fn default() -> Self {
        Self {
            enabled: false,
            host: String::new(),
            port: 587,
            security: String::new(),
            username: String::new(),
            password: String::new(),
            from: String::new(),
        }
    }
}

pub fn load() -> Result<Config, String> {
    let path = std::env::var("MONITOR_CONFIG").unwrap_or_else(|_| "config.toml".to_string());
    let path = PathBuf::from(path);
    if !path.exists() {
        fs::write(&path, include_str!("../config.example.toml"))
            .map_err(|err| format!("не удалось записать {}: {err}", path.display()))?;
        eprintln!("записал {}", path.display());
    }
    let text = fs::read_to_string(&path)
        .map_err(|err| format!("не удалось прочитать {}: {err}", path.display()))?;
    let file: FileConfig =
        toml::from_str(&text).map_err(|err| format!("ошибка в {}: {err}", path.display()))?;
    from_file(file)
}

fn from_file(file: FileConfig) -> Result<Config, String> {
    let bind: SocketAddr = file
        .server
        .bind
        .parse()
        .map_err(|_| format!("server.bind: некорректный адрес {}", file.server.bind))?;
    if !(1..=60).contains(&file.check.timeout_secs) {
        return Err("check.timeout_secs должен быть от 1 до 60".into());
    }
    if !(1..=20).contains(&file.check.fail_threshold) {
        return Err("check.fail_threshold должен быть от 1 до 20".into());
    }
    if file.smtp.port == 0 {
        return Err("smtp.port должен быть больше 0".into());
    }
    let security = match file.smtp.security.trim() {
        "" if file.smtp.port == 465 => Security::Tls,
        "" | "starttls" => Security::StartTls,
        "tls" => Security::Tls,
        "none" => Security::None,
        other => {
            return Err(format!(
                "smtp.security: {other}; допустимо starttls, tls или none"
            ))
        }
    };
    let smtp = SmtpConfig {
        enabled: file.smtp.enabled,
        host: file.smtp.host.trim().to_string(),
        port: file.smtp.port,
        security,
        username: file.smtp.username,
        password: file.smtp.password,
        from: file.smtp.from.trim().to_string(),
    };
    if smtp.enabled && !smtp.ready() {
        return Err("smtp.enabled = true, но пустые host или from".into());
    }
    Ok(Config {
        bind,
        data_dir: PathBuf::from(file.server.data_dir),
        timeout: Duration::from_secs(file.check.timeout_secs),
        fail_threshold: file.check.fail_threshold,
        smtp,
    })
}

pub fn ensure_data_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|err| format!("каталог {}: {err}", path.display()))
}
