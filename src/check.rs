use std::collections::BTreeSet;
use std::io::Read;
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BODY_LIMIT: u64 = 1024 * 1024;
const USER_AGENT: &str = concat!("monitor-service/", env!("CARGO_PKG_VERSION"));

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Http,
    Keyword,
    Tcp,
    Ping,
    Dns,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Http => "http",
            Kind::Keyword => "keyword",
            Kind::Tcp => "tcp",
            Kind::Ping => "ping",
            Kind::Dns => "dns",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::Http => "Сайт",
            Kind::Keyword => "Сайт с ключевым словом",
            Kind::Tcp => "TCP-порт",
            Kind::Ping => "Ping",
            Kind::Dns => "DNS",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "http" => Some(Kind::Http),
            "keyword" => Some(Kind::Keyword),
            "tcp" => Some(Kind::Tcp),
            "ping" => Some(Kind::Ping),
            "dns" => Some(Kind::Dns),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notify {
    None,
    Down,
    Up,
}

#[derive(Clone, Debug)]
pub struct Outcome {
    pub is_down: bool,
    pub alert_open: bool,
    pub consecutive_failures: i64,
    pub notify: Notify,
}

pub fn transition(alert_open: bool, consecutive: i64, threshold: i64, ok: bool) -> Outcome {
    let threshold = threshold.max(1);
    if ok {
        return Outcome {
            is_down: false,
            alert_open: false,
            consecutive_failures: 0,
            notify: if alert_open { Notify::Up } else { Notify::None },
        };
    }
    let consecutive_failures = consecutive.saturating_add(1);
    let notify = if !alert_open && consecutive_failures >= threshold {
        Notify::Down
    } else {
        Notify::None
    };
    Outcome {
        is_down: true,
        alert_open: alert_open || consecutive_failures >= threshold,
        consecutive_failures,
        notify,
    }
}

#[derive(Clone, Debug)]
pub struct Spec {
    pub name: String,
    pub kind: Kind,
    pub target: String,
    pub keyword: Option<String>,
    pub insecure_tls: bool,
    pub interval_secs: i64,
}

pub fn parse_spec(
    name: &str,
    kind: &str,
    target: &str,
    keyword: Option<&str>,
    insecure_tls: bool,
    interval_secs: i64,
) -> Result<Spec, String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 80 || name.chars().any(|c| c.is_control()) {
        return Err("название: от 1 до 80 символов, без переводов строки".into());
    }
    let kind = Kind::parse(kind).ok_or("неизвестный тип проверки")?;
    let target = target.trim();
    if target.is_empty() || target.len() > 2000 {
        return Err("адрес пустой или слишком длинный".into());
    }
    match kind {
        Kind::Http | Kind::Keyword if !valid_http(target) => {
            return Err("нужен адрес http:// или https://".into());
        }
        Kind::Tcp if split_host_port(target).is_none() => {
            return Err("нужен адрес вида host:443".into());
        }
        Kind::Ping | Kind::Dns if !valid_host(target) => {
            return Err("нужен IP-адрес или имя без пробелов".into());
        }
        _ => {}
    }
    let keyword = match kind {
        Kind::Keyword => {
            let word = keyword.map(str::trim).unwrap_or("");
            if word.is_empty() || word.chars().count() > 200 {
                return Err("ключевое слово: от 1 до 200 символов".into());
            }
            Some(word.to_string())
        }
        _ => None,
    };
    let insecure_tls = match kind {
        Kind::Http | Kind::Keyword => insecure_tls,
        _ => false,
    };
    if !(15..=86_400).contains(&interval_secs) {
        return Err("интервал: от 15 секунд до суток".into());
    }
    Ok(Spec {
        name: name.to_string(),
        kind,
        target: target.to_string(),
        keyword,
        insecure_tls,
        interval_secs,
    })
}

#[derive(Clone, Debug)]
pub struct CheckResult {
    pub ok: bool,
    pub latency_ms: i64,
    pub message: String,
}

pub fn run(
    agent: &ureq::Agent,
    kind: Kind,
    target: &str,
    keyword: Option<&str>,
    timeout: Duration,
) -> CheckResult {
    let started = Instant::now();
    let result = match kind {
        Kind::Http => check_http(agent, target, None, timeout),
        Kind::Keyword => check_http(agent, target, keyword, timeout),
        Kind::Tcp => check_tcp(target, timeout),
        Kind::Ping => check_ping(target, timeout),
        Kind::Dns => check_dns(target),
    };
    let latency_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    match result {
        Ok(message) => CheckResult {
            ok: true,
            latency_ms,
            message,
        },
        Err(message) => CheckResult {
            ok: false,
            latency_ms,
            message,
        },
    }
}

fn check_http(
    agent: &ureq::Agent,
    target: &str,
    keyword: Option<&str>,
    timeout: Duration,
) -> Result<String, String> {
    let response = match agent
        .get(target)
        .set("User-Agent", USER_AGENT)
        .timeout(timeout)
        .call()
    {
        Ok(response) => response,
        Err(ureq::Error::Status(code, _)) => return Err(format!("HTTP {code}")),
        Err(err) => return Err(humanize_ureq(&err)),
    };
    let code = response.status();
    if !(200..400).contains(&code) {
        return Err(format!("HTTP {code}"));
    }
    let Some(word) = keyword else {
        return Ok(format!("HTTP {code}"));
    };
    let mut body = Vec::new();
    response
        .into_reader()
        .take(BODY_LIMIT)
        .read_to_end(&mut body)
        .map_err(|err| humanize_io(&err))?;
    if String::from_utf8_lossy(&body).contains(word) {
        Ok(format!("HTTP {code}, слово найдено"))
    } else {
        Err(format!("HTTP {code}, слово не найдено"))
    }
}

fn check_tcp(target: &str, timeout: Duration) -> Result<String, String> {
    let (host, port) = split_host_port(target).ok_or("некорректный адрес")?;
    let addr = socket_label(host, port);
    let mut addrs = addr
        .to_socket_addrs()
        .map_err(|_| "не удалось разрешить имя".to_string())?;
    let Some(sockaddr) = addrs.next() else {
        return Err("не удалось разрешить имя".into());
    };
    match TcpStream::connect_timeout(&sockaddr, timeout) {
        Ok(stream) => {
            drop(stream);
            Ok("порт открыт".into())
        }
        Err(err) => Err(humanize_io(&err)),
    }
}

fn check_ping(target: &str, timeout: Duration) -> Result<String, String> {
    if !valid_host(target) {
        return Err("некорректный адрес".into());
    }
    let secs = timeout.as_secs().clamp(1, 60).to_string();
    let mut command = Command::new("ping");
    command
        .arg("-n")
        .arg("-c")
        .arg("1")
        .arg("-W")
        .arg(&secs)
        .arg("-w")
        .arg(&secs);
    if target.contains(':') {
        command.arg("-6");
    }
    command.arg(target);
    command.stdin(Stdio::null());
    command.stdout(Stdio::null());
    command.stderr(Stdio::piped());
    match command.output() {
        Ok(output) if output.status.success() => Ok("ответ есть".into()),
        Ok(output) if output.status.code() == Some(1) => Err("нет ответа".into()),
        Ok(output) => {
            let err = String::from_utf8_lossy(&output.stderr);
            let line = err
                .lines()
                .map(str::trim)
                .rfind(|line| !line.is_empty())
                .unwrap_or("");
            if line.is_empty() {
                Err("нет ответа".into())
            } else {
                Err(truncate(line, 180))
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err("нет команды ping".into()),
        Err(err) => Err(humanize_io(&err)),
    }
}

fn check_dns(target: &str) -> Result<String, String> {
    let addrs = (target, 0)
        .to_socket_addrs()
        .map_err(|_| "имя не разрешается".to_string())?;
    let ips: BTreeSet<IpAddr> = addrs.map(|addr| addr.ip()).collect();
    if ips.is_empty() {
        return Err("имя не разрешается".into());
    }
    let mut message = ips
        .iter()
        .take(3)
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    if ips.len() > 3 {
        message.push_str(&format!(" и ещё {}", ips.len() - 3));
    }
    Ok(message)
}

fn humanize_ureq(err: &ureq::Error) -> String {
    let raw = err.to_string();
    let lower = raw.to_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") {
        "таймаут".into()
    } else if lower.contains("refused") {
        "соединение отклонено".into()
    } else if lower.contains("dns") || lower.contains("lookup") || lower.contains("resolve") {
        "не удалось разрешить имя".into()
    } else if lower.contains("certificate") || lower.contains("tls") {
        "ошибка TLS-сертификата".into()
    } else {
        truncate(&raw, 180)
    }
}

fn humanize_io(err: &std::io::Error) -> String {
    match err.kind() {
        std::io::ErrorKind::TimedOut => "таймаут".into(),
        std::io::ErrorKind::ConnectionRefused => "соединение отклонено".into(),
        std::io::ErrorKind::ConnectionReset => "соединение сброшено".into(),
        _ => {
            let raw = err.to_string();
            let lower = raw.to_lowercase();
            if lower.contains("timed out") || lower.contains("timeout") {
                "таймаут".into()
            } else {
                truncate(&raw, 180)
            }
        }
    }
}

fn valid_http(url: &str) -> bool {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"));
    match rest {
        Some(rest) => !rest.is_empty() && !url.chars().any(char::is_whitespace),
        None => false,
    }
}

pub fn split_host_port(target: &str) -> Option<(&str, u16)> {
    if let Some(rest) = target.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        let port: u16 = port.parse().ok()?;
        if port == 0 || !valid_host(host) {
            return None;
        }
        return Some((host, port));
    }
    let (host, port) = target.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    if port == 0 || !valid_host(host) {
        return None;
    }
    Some((host, port))
}

fn socket_label(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && !host.ends_with('-')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':')
}

fn truncate(value: &str, max: usize) -> String {
    let mut out = String::new();
    for (index, ch) in value.chars().enumerate() {
        if index >= max {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn serve_once(status: &'static str, body: &'static str) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut buf = [0_u8; 1024];
            let _ = socket.read(&mut buf);
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes());
        });
        port
    }

    fn agent() -> ureq::Agent {
        ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(3))
            .build()
    }

    #[test]
    fn mail_goes_out_only_after_threshold() {
        let first = transition(false, 0, 2, false);
        assert!(first.is_down);
        assert!(!first.alert_open);
        assert_eq!(first.notify, Notify::None);

        let second = transition(first.alert_open, first.consecutive_failures, 2, false);
        assert!(second.alert_open);
        assert_eq!(second.notify, Notify::Down);

        let third = transition(second.alert_open, second.consecutive_failures, 2, false);
        assert_eq!(third.notify, Notify::None);

        let up = transition(third.alert_open, third.consecutive_failures, 2, true);
        assert!(!up.is_down);
        assert_eq!(up.notify, Notify::Up);
    }

    #[test]
    fn single_blip_does_not_send_recovery_mail() {
        let first = transition(false, 0, 2, false);
        let up = transition(first.alert_open, first.consecutive_failures, 2, true);
        assert_eq!(up.notify, Notify::None);
        assert_eq!(up.consecutive_failures, 0);
    }

    #[test]
    fn rejects_bad_targets() {
        assert!(parse_spec("сайт", "http", "example.com", None, false, 60).is_err());
        assert!(parse_spec("сайт", "http", "https://example.com", None, false, 60).is_ok());
        assert!(parse_spec("порт", "tcp", "10.0.0.1", None, false, 60).is_err());
        assert!(parse_spec("порт", "tcp", "10.0.0.1:443", None, false, 60).is_ok());
        assert!(parse_spec("узел", "ping", "-c", None, false, 60).is_err());
        assert!(parse_spec("узел", "ping", "10.0.0.1", None, false, 10).is_err());
        assert!(parse_spec("узел", "ping", "10.0.0.1", None, false, 60).is_ok());
        assert!(parse_spec("имя", "dns", "intranet.local", None, false, 60).is_ok());
        assert!(parse_spec("имя", "dns", "bad name", None, false, 60).is_err());
        assert!(parse_spec("слово", "keyword", "https://example.com", None, false, 60).is_err());
        assert!(parse_spec("слово", "keyword", "https://example.com", Some("  "), false, 60).is_err());
        let spec = parse_spec("слово", "keyword", "https://example.com", Some(" OK "), false, 60).unwrap();
        assert_eq!(spec.keyword.as_deref(), Some("OK"));
        let spec = parse_spec("сайт", "http", "https://example.com", Some("OK"), false, 60).unwrap();
        assert_eq!(spec.keyword, None);
    }

    #[test]
    fn tcp_open_and_closed() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let open = run(
            &agent(),
            Kind::Tcp,
            &format!("127.0.0.1:{port}"),
            None,
            Duration::from_secs(2),
        );
        assert!(open.ok, "{}", open.message);
        drop(listener);

        let closed_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);
        let closed = run(
            &agent(),
            Kind::Tcp,
            &format!("127.0.0.1:{closed_port}"),
            None,
            Duration::from_secs(2),
        );
        assert!(!closed.ok, "{}", closed.message);
    }

    #[test]
    fn http_against_local_listener() {
        let port = serve_once("204 No Content", "");
        let http = run(
            &agent(),
            Kind::Http,
            &format!("http://127.0.0.1:{port}/"),
            None,
            Duration::from_secs(3),
        );
        assert!(http.ok, "{}", http.message);
        assert_eq!(http.message, "HTTP 204");
    }

    #[test]
    fn http_error_status_is_down() {
        let port = serve_once("503 Service Unavailable", "busy");
        let http = run(
            &agent(),
            Kind::Http,
            &format!("http://127.0.0.1:{port}/"),
            None,
            Duration::from_secs(3),
        );
        assert!(!http.ok);
        assert_eq!(http.message, "HTTP 503");
    }

    #[test]
    fn keyword_found_and_missing() {
        let port = serve_once("200 OK", "status: healthy");
        let found = run(
            &agent(),
            Kind::Keyword,
            &format!("http://127.0.0.1:{port}/"),
            Some("healthy"),
            Duration::from_secs(3),
        );
        assert!(found.ok, "{}", found.message);

        let port = serve_once("200 OK", "status: degraded");
        let missing = run(
            &agent(),
            Kind::Keyword,
            &format!("http://127.0.0.1:{port}/"),
            Some("healthy"),
            Duration::from_secs(3),
        );
        assert!(!missing.ok);
        assert_eq!(missing.message, "HTTP 200, слово не найдено");
    }

    #[test]
    fn dns_resolves_localhost() {
        let result = run(
            &agent(),
            Kind::Dns,
            "localhost",
            None,
            Duration::from_secs(3),
        );
        assert!(result.ok, "{}", result.message);
    }
}
