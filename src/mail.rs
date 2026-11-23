use std::time::Duration;

use lettre::message::{Mailbox, MultiPart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Address, Message, SmtpTransport, Transport};

use crate::check::{CheckResult, Notify};
use crate::config::{Config, Security};
use crate::db::Job;

const DOWN_COLOR: &str = "#e5484d";
const UP_COLOR: &str = "#2f9e63";
const TEST_COLOR: &str = "#3b7ddd";

pub fn normalize_address(value: &str) -> Result<String, String> {
    let value = value.trim();
    let address: Address = value
        .parse()
        .map_err(|_| format!("некорректный адрес: {value}"))?;
    Ok(address.to_string())
}

pub fn send_transition(
    config: &Config,
    recipients: &[String],
    job: &Job,
    result: &CheckResult,
    notify: &Notify,
) -> Result<(), String> {
    if !config.smtp.ready() || recipients.is_empty() {
        return Ok(());
    }
    let (status, color) = match notify {
        Notify::Down => ("недоступен", DOWN_COLOR),
        Notify::Up => ("снова доступен", UP_COLOR),
        Notify::None => return Ok(()),
    };
    let when = chrono::Local::now().format("%d.%m.%Y %H:%M:%S").to_string();
    let subject = format!("[monitor] {} {status}", job.name);
    let rows = [
        ("Тип", job.kind.label().to_string()),
        ("Адрес", job.target.clone()),
        ("Причина", result.message.clone()),
        ("Время", when),
    ];
    let title = format!("{} {status}", job.name);
    send_all(config, recipients, &subject, &title, color, &rows)
}

pub fn send_test(config: &Config, recipients: &[String]) -> Result<usize, String> {
    if !config.smtp.ready() {
        return Err(
            "SMTP выключен: заполни секцию [smtp] в config.toml и перезапусти сервис".into(),
        );
    }
    if recipients.is_empty() {
        return Err("добавь хотя бы одного получателя".into());
    }
    let when = chrono::Local::now().format("%d.%m.%Y %H:%M:%S").to_string();
    let rows = [("Получатели", recipients.join(", ")), ("Время", when)];
    send_all(
        config,
        recipients,
        "[monitor] проверка почты",
        "Почта настроена",
        TEST_COLOR,
        &rows,
    )?;
    Ok(recipients.len())
}

fn send_all(
    config: &Config,
    recipients: &[String],
    subject: &str,
    title: &str,
    color: &str,
    rows: &[(&str, String)],
) -> Result<(), String> {
    let smtp = &config.smtp;
    let from: Mailbox = smtp
        .from
        .parse()
        .map_err(|err| format!("smtp.from: {err}"))?;
    let plain = plain_body(title, rows);
    let html = html_body(title, color, rows);

    let mut builder = match smtp.security {
        Security::Tls => SmtpTransport::relay(&smtp.host).map_err(|err| err.to_string())?,
        Security::StartTls => {
            SmtpTransport::starttls_relay(&smtp.host).map_err(|err| err.to_string())?
        }
        Security::None => SmtpTransport::builder_dangerous(&smtp.host),
    };
    builder = builder
        .port(smtp.port)
        .timeout(Some(Duration::from_secs(15)));
    if !smtp.username.is_empty() {
        builder = builder.credentials(Credentials::new(
            smtp.username.clone(),
            smtp.password.clone(),
        ));
    }
    let transport = builder.build();

    let mut failed = Vec::new();
    for to in recipients {
        let sent = to
            .parse::<Mailbox>()
            .map_err(|err| err.to_string())
            .and_then(|mailbox| {
                Message::builder()
                    .from(from.clone())
                    .to(mailbox)
                    .subject(subject)
                    .multipart(MultiPart::alternative_plain_html(
                        plain.clone(),
                        html.clone(),
                    ))
                    .map_err(|err| err.to_string())
            })
            .and_then(|email| {
                transport
                    .send(&email)
                    .map(|_| ())
                    .map_err(|err| err.to_string())
            });
        if let Err(err) = sent {
            failed.push(format!("{to}: {err}"));
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("не доставлено: {}", failed.join("; ")))
    }
}

fn plain_body(title: &str, rows: &[(&str, String)]) -> String {
    let mut body = format!("{title}\n\n");
    for (label, value) in rows {
        body.push_str(&format!("{label}: {value}\n"));
    }
    body
}

fn html_body(title: &str, color: &str, rows: &[(&str, String)]) -> String {
    let rows: String = rows
        .iter()
        .map(|(label, value)| {
            format!(
                "<tr><td style=\"padding:10px 20px;color:#6b7280;width:120px;vertical-align:top\">{}</td>\
                 <td style=\"padding:10px 20px;color:#111827;word-break:break-all\">{}</td></tr>",
                escape(label),
                escape(value)
            )
        })
        .collect();
    format!(
        "<div style=\"font-family:'Segoe UI',Arial,sans-serif;background:#f3f4f6;padding:24px\">\
         <div style=\"max-width:540px;margin:0 auto;background:#ffffff;border:1px solid #e5e7eb;border-radius:12px;overflow:hidden\">\
         <div style=\"background:{color};color:#ffffff;padding:18px 20px;font-size:18px;font-weight:600\">{}</div>\
         <table style=\"width:100%;border-collapse:collapse;font-size:14px\">{rows}</table>\
         <div style=\"padding:12px 20px;color:#9ca3af;font-size:12px;border-top:1px solid #f3f4f6\">monitor-service</div>\
         </div></div>",
        escape(title)
    )
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_rejects_addresses() {
        assert_eq!(
            normalize_address("  admin@example.com ").unwrap(),
            "admin@example.com"
        );
        assert!(normalize_address("admin").is_err());
        assert!(normalize_address("a b@example.com").is_err());
    }

    #[test]
    fn html_escapes_monitor_values() {
        let html = html_body(
            "<b>сайт</b>",
            UP_COLOR,
            &[("Адрес", "https://x/?a=1&b=2".into())],
        );
        assert!(html.contains("&lt;b&gt;сайт&lt;/b&gt;"));
        assert!(html.contains("a=1&amp;b=2"));
    }
}
