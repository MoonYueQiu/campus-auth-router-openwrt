//! 飞Young 旧版 WISPr 适配。
//!
//! 参考公开的 WISPr 流程和 Fyoung 密码算法；不复制闭源固件代码。
//! 只做 HTTP 表单认证，不涉及 PPPoE、共享中继或防检测。

use std::time::{SystemTime, UNIX_EPOCH};

use md5::{Digest, Md5};

use crate::auth::{urlencode, AuthOutcome};
use crate::config::Config;
use crate::http;
use crate::web::{self, Client};
use crate::{egress, log_info};

const WISPR_UA: &str = "CDMA+WLAN(macos)";

/// 31 天的 Fyoung 日期 key，来源见 docs/来源与许可.md。
const DAY_KEYS: [&str; 31] = [
    "5084972163",
    "9801567243",
    "7286059143",
    "1850394726",
    "1462578093",
    "5042936178",
    "0145937682",
    "0964238571",
    "3497651802",
    "9125780643",
    "8634972150",
    "5924673801",
    "8274053169",
    "5841792063",
    "2469385701",
    "8205349671",
    "7429516038",
    "3769458021",
    "5862370914",
    "8529364170",
    "7936082154",
    "5786241930",
    "0728643951",
    "9418360257",
    "5093287146",
    "5647830192",
    "3986145207",
    "0942587136",
    "4357069128",
    "0956723814",
    "1502796384",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtraFieldsError;

/// 校验 WISPr 额外字段。仅允许 AidcAuthAttrN / createAuthorFlag，禁止账号密码。
pub fn parse_extra(value: &str) -> Result<Vec<(String, String)>, ExtraFieldsError> {
    if value.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for pair in value.split('&') {
        let (key, value) = pair.split_once('=').ok_or(ExtraFieldsError)?;
        let key = key.trim();
        let value = value.trim();
        let allowed = key == "createAuthorFlag"
            || key.strip_prefix("AidcAuthAttr").is_some_and(|suffix| {
                !suffix.is_empty()
                    && suffix.len() <= 2
                    && suffix.bytes().all(|b| b.is_ascii_digit())
            });
        if !allowed
            || key.len() > 32
            || value.len() > 4096
            || value.chars().any(|c| c.is_control())
            || out.iter().any(|(existing, _)| existing == key)
        {
            return Err(ExtraFieldsError);
        }
        out.push((key.to_string(), value.to_string()));
    }
    Ok(out)
}

/// 根据日期（1-31）生成旧版 Fyoung 每日密码。
pub fn daily_password(password: &str, day: u32) -> Option<String> {
    let key = DAY_KEYS.get(day.checked_sub(1)? as usize)?;
    let key_bytes: Vec<u8> = key.bytes().map(|b| b - b'0').collect();

    let mut state = [0u8; 256];
    for (index, value) in state.iter_mut().enumerate() {
        *value = index as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + state[i] as usize + key_bytes[i % key_bytes.len()] as usize) & 255;
        state.swap(i, j);
    }

    let mut out = Vec::with_capacity(password.len());
    let (mut i, mut j) = (0usize, 0usize);
    for byte in password.as_bytes() {
        i = (i + 1) & 255;
        j = (j + state[i] as usize) & 255;
        state.swap(i, j);
        let key_byte = state[(state[i] as usize + state[j] as usize) & 255];
        out.push(byte ^ key_byte);
    }

    let digest = Md5::digest(&out);
    let hex = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Some(hex[8..24].to_string())
}

fn local_tm() -> Option<libc::tm> {
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            None
        } else {
            Some(tm)
        }
    }
}

fn local_day() -> u32 {
    local_tm()
        .map(|tm| tm.tm_mday.clamp(1, 31) as u32)
        .unwrap_or(1)
}

fn local_timestamp() -> String {
    let Some(tm) = local_tm() else {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        return format!("{now}");
    };
    format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

fn xml_value(body: &str, tag: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let open = format!("<{}", tag.to_ascii_lowercase());
    let start = lower.find(&open)?;
    let open_end = start + body[start..].find('>')? + 1;
    let close = format!("</{}>", tag.to_ascii_lowercase());
    let end = lower[open_end..].find(&close)? + open_end;
    let value = web::html_unescape(body[open_end..end].trim());
    (!value.is_empty()).then_some(value)
}

fn looks_wispr(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("wispaccessgatewayparam")
        || lower.contains("wispr_auth.jsp")
        || lower.contains("authenticationreply")
}

fn query_params(url: &str) -> Vec<(String, String)> {
    let Some(query) = url
        .split_once('?')
        .map(|(_, query)| query.split('#').next().unwrap_or(""))
    else {
        return Vec::new();
    };
    query
        .split('&')
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            Some((key.to_string(), percent_decode(value)?))
        })
        .collect()
}

fn query_value(params: &[(String, String)], key: &str) -> Option<String> {
    params
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| value.clone())
        .filter(|value| !value.is_empty())
}

fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                let hex = std::str::from_utf8(bytes.get(index + 1..index + 3)?).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                index += 3;
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn initial_url(cfg: &Config, location: &str) -> String {
    if cfg.auth_url.trim().is_empty() {
        return location.to_string();
    }
    let base = cfg.auth_url.trim_end_matches('/');
    if base.contains('?') {
        return base.to_string();
    }
    let query = location
        .split_once('?')
        .map(|(_, query)| query.split('#').next().unwrap_or(""));
    match query {
        Some(query) if !query.is_empty() => format!("{base}/?{query}"),
        _ => format!("{base}/"),
    }
}

/// 只读探测：读取 WISPr 跳转和 LoginURL，不提交账号密码。
pub fn probe(cfg: &Config) -> Result<serde_json::Value, String> {
    let binding = egress::resolve(cfg).map_err(|error| error.to_string())?;
    let mut client = Client::new(binding, WISPR_UA);
    let first = client.request(&cfg.check_url, None)?;
    let redirect = first.header("Location").unwrap_or("").to_string();
    let location = web::resolve_url(&cfg.check_url, &redirect).unwrap_or_default();
    let initial = initial_url(cfg, &location);
    let response = client.request(&initial, None)?;
    let login_url = xml_value(&response.body, "LoginURL")
        .ok_or_else(|| "未从 WISPr 页面提取到 LoginURL".to_string())?;
    Ok(serde_json::json!({
        "ok": true,
        "protocol": "feiyoung_wispr",
        "available": true,
        "state": "public_source",
        "login_url_origin": web::origin(&login_url),
        "context": {
            "user_ip": query_value(&query_params(&location), "userip"),
            "nas_ip": query_value(&query_params(&location), "nasip"),
            "mac": query_value(&query_params(&location), "usermac")
        },
        "warnings": ["WISPr 旧版流程，密码可能为 static 或 daily；不提交凭据"]
    }))
}

pub fn authenticate(cfg: &Config) -> AuthOutcome {
    let binding = match egress::resolve(cfg) {
        Ok(binding) => binding,
        Err(error) => {
            return AuthOutcome::NetworkError {
                msg: error.to_string(),
            }
        }
    };
    authenticate_with_binding(cfg, binding)
}

fn authenticate_with_binding(cfg: &Config, binding: http::Binding) -> AuthOutcome {
    let mut client = Client::new(binding, WISPR_UA);

    let first = match client.request(&cfg.check_url, None) {
        Ok(response) => response,
        Err(error) => return AuthOutcome::NetworkError { msg: error },
    };
    let redirect = first.header("Location").unwrap_or("").to_string();
    if first.status == 204 {
        return AuthOutcome::AlreadyOnline;
    }
    let first_is_wispr = first.status == 200 && looks_wispr(&first.body);
    if redirect.is_empty() && cfg.auth_url.trim().is_empty() {
        if !first_is_wispr
            && matches!(
                crate::netcheck::classify(&cfg.check_url, &first, false),
                crate::netcheck::NetStatus::Connected
            )
        {
            return AuthOutcome::AlreadyOnline;
        }
        if !first_is_wispr {
            return AuthOutcome::NetworkError {
                msg: "WISPr 探测未返回跳转；请把 check_url 设为未认证时会被拦截的地址".into(),
            };
        }
    }
    let location = web::resolve_url(&cfg.check_url, &redirect).unwrap_or_default();
    let response = if redirect.is_empty() && cfg.auth_url.trim().is_empty() {
        first.clone()
    } else {
        let initial = initial_url(cfg, &location);
        match client.request(&initial, None) {
            Ok(response) => response,
            Err(error) => return AuthOutcome::NetworkError { msg: error },
        }
    };
    let Some(login_url) = xml_value(&response.body, "LoginURL") else {
        return AuthOutcome::Failed {
            msg: "WISPr 页面没有 LoginURL；不会猜测认证端点或重复投送凭据".into(),
        };
    };

    let params = query_params(&location);
    let user_ip = query_value(&params, "userip").unwrap_or_default();
    let nas_ip = query_value(&params, "nasip").unwrap_or_default();
    let mac = query_value(&params, "usermac").unwrap_or_default();
    log_info!(
        "飞Young WISPr: login_url_origin={} user_ip={} nas_ip={} mac={}",
        web::origin(&login_url).unwrap_or_default(),
        user_ip,
        nas_ip,
        mac
    );

    let password = if cfg.feiyoung_wispr_password_mode == "daily" {
        match daily_password(&cfg.password, local_day()) {
            Some(password) => password,
            None => {
                return AuthOutcome::Failed {
                    msg: "无法生成飞Young每日密码".into(),
                }
            }
        }
    } else {
        cfg.password.clone()
    };
    let user_name = format!("{}{}", cfg.feiyoung_wispr_prefix, cfg.student_id);
    let extra = match parse_extra(&cfg.feiyoung_wispr_extra) {
        Ok(extra) => extra,
        Err(_) => {
            return AuthOutcome::Failed {
                msg: "WISPr 额外字段不合法".into(),
            }
        }
    };

    let mut fields: Vec<(String, String)> = vec![
        ("button".into(), "Login".into()),
        ("UserName".into(), user_name),
        ("Password".into(), password),
        ("AidcAuthAttr1".into(), local_timestamp()),
        ("FNAME".into(), "0".into()),
        ("OriginatingServer".into(), "http://www.sina.com.cn/".into()),
        ("createAuthorFlag".into(), "0".into()),
    ];
    for (key, value) in extra {
        fields.retain(|(existing, _)| existing != &key);
        fields.push((key, value));
    }
    let body = fields
        .iter()
        .map(|(key, value)| format!("{key}={}", urlencode(value)))
        .collect::<Vec<_>>()
        .join("&");
    let response = match client.request(&login_url, Some(&body)) {
        Ok(response) => response,
        Err(error) => return AuthOutcome::NetworkError { msg: error },
    };
    if !(200..300).contains(&response.status) {
        return AuthOutcome::NetworkError {
            msg: format!("WISPr 登录返回 HTTP {}", response.status),
        };
    }
    let reply = xml_value(&response.body, "ReplyMessage").unwrap_or_default();
    let response_code = xml_value(&response.body, "ResponseCode").unwrap_or_default();
    let accepted = if response_code.is_empty() {
        reply
            .split([':', '：'])
            .next()
            .is_some_and(|code| code.trim() == "50")
            || reply.trim() == "认证成功"
    } else {
        response_code == "50"
    };
    if accepted {
        match client.request(&cfg.check_url, None) {
            Ok(check)
                if !looks_wispr(&check.body)
                    && matches!(
                        crate::netcheck::classify(&cfg.check_url, &check, false),
                        crate::netcheck::NetStatus::Connected
                    ) =>
            {
                AuthOutcome::Success
            }
            Ok(_) => AuthOutcome::NetworkError {
                msg: "WISPr 已接受登录，但外网连通性未确认".into(),
            },
            Err(error) => AuthOutcome::NetworkError { msg: error },
        }
    } else if reply.contains("密码") || response_code == "255" {
        AuthOutcome::Failed {
            msg: format!("WISPr 认证失败：{}", safe_message(&reply)),
        }
    } else {
        AuthOutcome::Failed {
            msg: format!("WISPr 返回未知结果：{}", safe_message(&reply)),
        }
    }
}

fn safe_message(message: &str) -> String {
    message.chars().take(160).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daily_password_matches_public_vectors() {
        assert_eq!(
            daily_password("test123", 1).as_deref(),
            Some("845c08f61bee2cd2")
        );
        assert_eq!(
            daily_password("test123", 15).as_deref(),
            Some("40ca0fd1787675df")
        );
        assert_eq!(
            daily_password("test123", 31).as_deref(),
            Some("8b5432b34cbe107c")
        );
        assert_eq!(
            daily_password("p@ss中文", 15).as_deref(),
            Some("685dde84620a72cf")
        );
    }

    #[test]
    fn extra_fields_are_whitelisted() {
        assert!(parse_extra("AidcAuthAttr3=abc&createAuthorFlag=0").is_ok());
        assert!(parse_extra("Password=secret").is_err());
        assert!(parse_extra("AidcAuthAttr3=abc&AidcAuthAttr3=def").is_err());
    }

    #[test]
    fn wispr_flow_posts_login_and_checks_connectivity() {
        let base = serve_wispr();
        let cfg = Config {
            protocol: "feiyoung_wispr".into(),
            check_url: format!("{base}/check"),
            auth_url: base.clone(),
            student_id: "student".into(),
            password: "static-pass".into(),
            feiyoung_wispr_password_mode: "static".into(),
            feiyoung_wispr_prefix: "!^Mdsc0".into(),
            feiyoung_wispr_extra: "AidcAuthAttr3=abc".into(),
            ..Config::default()
        };
        let binding = http::Binding {
            device: "lo".into(),
            ip: "127.0.0.2".parse().unwrap(),
        };
        assert_eq!(
            authenticate_with_binding(&cfg, binding),
            AuthOutcome::Success
        );
    }

    fn serve_wispr() -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for index in 0..4 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut raw = [0u8; 8192];
                let count = stream.read(&mut raw).unwrap_or(0);
                let request = String::from_utf8_lossy(&raw[..count]);
                let first = request.lines().next().unwrap_or("");
                let (status, body) = if first.starts_with("GET /check") {
                    if index == 0 {
                        ("302 Found", String::new())
                    } else {
                        ("204 No Content", String::new())
                    }
                } else if first.contains("/wispr_auth.jsp") {
                    let ok = request.contains("UserName=%21%5EMdsc0student")
                        && request.contains("Password=static-pass")
                        && request.contains("AidcAuthAttr3=abc");
                    (
                        "200 OK",
                        if ok {
                            "<WISPAccessGatewayParam><AuthenticationReply><ReplyMessage>50:ok</ReplyMessage></AuthenticationReply></WISPAccessGatewayParam>".to_string()
                        } else {
                            "<WISPAccessGatewayParam><AuthenticationReply><ReplyMessage>bad</ReplyMessage></AuthenticationReply></WISPAccessGatewayParam>".to_string()
                        },
                    )
                } else {
                    ("200 OK", format!("<WISPAccessGatewayParam><Redirect><LoginURL>http://{addr}/wispr_auth.jsp?sessionid=abc</LoginURL></Redirect></WISPAccessGatewayParam>"))
                };
                let location = if status == "302 Found" {
                    format!("Location: http://{addr}/?userip=1.2.3.4&nasip=10.0.0.1&usermac=aa\r\n")
                } else {
                    String::new()
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\n{location}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn xml_and_query_helpers() {
        assert_eq!(
            xml_value("<WISPAccessGatewayParam><Redirect><LoginURL>http://x/a?b&amp;c</LoginURL></Redirect></WISPAccessGatewayParam>", "LoginURL").as_deref(),
            Some("http://x/a?b&c")
        );
        assert_eq!(
            query_value(
                &query_params("http://x/?userip=1.2.3.4&usermac=aa"),
                "userip"
            )
            .as_deref(),
            Some("1.2.3.4")
        );
    }
}
