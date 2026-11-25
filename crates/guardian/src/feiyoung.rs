//! 湖北 school_hbct Web 适配。来源见 docs/来源与许可.md。
//! 仅单出口/单会话；不执行 DHCP 重置、macvlan 或路由聚合。
use crate::{
    auth::{urlencode, AuthOutcome},
    config::Config,
    egress, http,
    netcheck::NetStatus,
    web::{self, Client},
};
use serde_json::{json, Value};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const UA_PC: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36";
const UA_MOBILE: &str = "Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 Chrome/120.0.0.0 Mobile Safari/537.36";

struct Portal {
    base: String,
    token: String,
    user_ip: String,
    nas_ip: String,
    mac: String,
}

struct Active {
    base: String,
    user_ip: String,
    nas_ip: String,
    mac: String,
    next: Instant,
    last_keepalive: Option<u64>,
}

pub struct Adapter {
    client: Client,
    active: Option<Active>,
}

impl Adapter {
    pub fn new(cfg: &Config) -> Result<Self, String> {
        Ok(Self {
            client: Client::new(egress::resolve(cfg)?, ua(cfg)),
            active: None,
        })
    }

    pub fn authenticate(&mut self, cfg: &Config) -> AuthOutcome {
        self.active = None;
        // 任何重认证都重新发现上下文；不复用前一次 paramStr。
        self.client = Client::new(self.client.binding.clone(), ua(cfg));
        let portal = match self.discover(cfg) {
            Ok(Some(portal)) => portal,
            Ok(None) => return AuthOutcome::AlreadyOnline,
            Err(msg) => return AuthOutcome::NetworkError { msg },
        };
        let body = [
            ("UserType", "1"),
            ("paramStr", portal.token.as_str()),
            ("pwdType", cfg.feiyoung_pwd_type.as_str()),
            ("aidcauthtype", "0"),
            ("vfcodeflg", "false"),
            ("UserName", cfg.student_id.as_str()),
            ("PassWord", cfg.password.as_str()),
        ]
        .iter()
        .map(|(k, v)| format!("{k}={}", urlencode(v)))
        .collect::<Vec<_>>()
        .join("&");
        let response = match self
            .client
            .request(&format!("{}/page_auth.jsp", portal.base), Some(&body))
        {
            Ok(response) => response,
            Err(msg) => return AuthOutcome::NetworkError { msg },
        };
        let location = response
            .header("Location")
            .and_then(|loc| web::resolve_url(&format!("{}/page_auth.jsp", portal.base), loc));
        let Some(location) = location.filter(|_| (300..400).contains(&response.status)) else {
            return AuthOutcome::Failed {
                msg: "飞Young登录响应未知；不会回退旧协议或重复投送凭据".into(),
            };
        };
        if web::origin(&location).as_deref() != Some(portal.base.as_str()) {
            return AuthOutcome::Failed {
                msg: "飞Young登录跳转到不同服务器，停止会话".into(),
            };
        }
        let path = http::parse_url(&location)
            .map(|(_, _, _, p)| p)
            .unwrap_or_default();
        if path.contains("login_fail.jsp") {
            return AuthOutcome::Failed {
                msg: "飞Young门户拒绝登录，请核对账号、静态密码或终端形态".into(),
            };
        }
        if !path.split('?').next().unwrap_or("").ends_with("/logon.jsp")
            || !path.contains("/school_hbct/")
        {
            return AuthOutcome::Failed {
                msg: "飞Young登录跳转没有匹配新门户成功页".into(),
            };
        }
        let response = match self.client.request(&location, None) {
            Ok(response) => response,
            Err(msg) => return AuthOutcome::NetworkError { msg },
        };
        if response.status != 200 || login_form(&response.body) {
            return AuthOutcome::Failed {
                msg: "飞Young登录成功页未建立有效会话".into(),
            };
        }
        if !matches!(self.check(cfg), NetStatus::Connected) {
            return AuthOutcome::NetworkError {
                msg: "门户已接受登录，但校园出口外网连通性尚未确认".into(),
            };
        }
        self.active = Some(Active {
            base: portal.base,
            user_ip: portal.user_ip,
            nas_ip: portal.nas_ip,
            mac: portal.mac,
            last_keepalive: None,
            next: Instant::now() + cfg.feiyoung_keepalive_interval,
        });
        AuthOutcome::Success
    }

    fn discover(&mut self, cfg: &Config) -> Result<Option<Portal>, String> {
        let mut probes = vec![
            cfg.check_url.clone(),
            "http://223.5.5.5/".into(),
            "http://119.29.29.29/".into(),
        ];
        // 手填 URL 仅为探测兜底，自动重定向优先以获得当前 IP/MAC/token。
        if !cfg.auth_url.is_empty() {
            probes.push(cfg.auth_url.clone());
        }
        let mut connected = false;
        let mut intercepted = false;
        for probe in probes {
            let first = match self.client.request(&probe, None) {
                Ok(r) => r,
                Err(_) => continue,
            };
            // 配置的探针已确认在线时，不让其他探针自身的跳转误判为校园拦截。
            if probe == cfg.check_url
                && (first.status == 204 || first.status == 200 && !looks_portal(&first.body))
            {
                return Ok(None);
            }
            if first.status == 204 {
                connected = true;
                continue;
            }
            if (300..400).contains(&first.status) || looks_portal(&first.body) {
                intercepted = true;
            }
            if first.status == 200 && !looks_portal(&first.body) {
                connected = true;
            }
            let mut url = probe.clone();
            let mut response = first;
            let mut user_ip = String::new();
            let mut nas_ip = String::new();
            let mut mac = String::new();
            for _ in 0..6 {
                for (key, field) in [
                    ("userip", &mut user_ip),
                    ("nasip", &mut nas_ip),
                    ("usermac", &mut mac),
                ] {
                    if let Some(value) = query_value(&url, key) {
                        *field = value;
                    }
                }
                if new_portal(&url, &response.body) {
                    if let Some(token) =
                        query_value(&url, "paramStr").or_else(|| token_in_html(&response.body))
                    {
                        if token.len() > 8192 || token.chars().any(|c| c.is_control()) {
                            return Err("飞Young paramStr 格式或长度不合法".into());
                        }
                        return Ok(Some(Portal {
                            base: web::origin(&url).ok_or("门户地址无效")?,
                            token,
                            user_ip,
                            nas_ip,
                            mac,
                        }));
                    }
                }
                if response.body.contains("WISPAccessGatewayParam") {
                    return Err("检测到飞Young旧版 WISPr/XML，本版仅实现湖北新门户".into());
                }
                let next = if (300..400).contains(&response.status) {
                    response
                        .header("Location")
                        .and_then(|loc| web::resolve_url(&url, loc))
                } else {
                    html_portal_link(&response.body).and_then(|link| web::resolve_url(&url, &link))
                };
                let Some(next) = next.filter(|next| next != &url && next.starts_with("http://"))
                else {
                    break;
                };
                // 移动端 token 已在 302 Location，避免再访问可能返回 WAF 412 的 index。
                if new_portal(&next, "") {
                    if let Some(token) = query_value(&next, "paramStr") {
                        if token.len() > 8192 || token.chars().any(|c| c.is_control()) {
                            return Err("飞Young paramStr 格式或长度不合法".into());
                        }
                        return Ok(Some(Portal {
                            base: web::origin(&next).ok_or("门户地址无效")?,
                            token,
                            user_ip,
                            nas_ip,
                            mac,
                        }));
                    }
                }
                url = next;
                response = match self.client.request(&url, None) {
                    Ok(r) => r,
                    Err(_) => break,
                };
            }
        }
        if connected && !intercepted {
            Ok(None)
        } else {
            Err("未发现 school_hbct 门户或无法获取 paramStr，请确认校园出口与当前门户版本".into())
        }
    }

    pub fn check(&mut self, cfg: &Config) -> NetStatus {
        match self.client.request(&cfg.check_url, None) {
            Ok(response) => classify(&response),
            Err(reason) => NetStatus::Disconnected { reason },
        }
    }

    pub fn tick(&mut self, cfg: &Config) -> Result<bool, String> {
        if !cfg.feiyoung_keepalive || self.active.as_ref().is_none_or(|s| Instant::now() < s.next) {
            return Ok(false);
        }
        self.tick_with_binding(cfg, egress::resolve(cfg)?)
    }

    fn tick_with_binding(&mut self, cfg: &Config, binding: http::Binding) -> Result<bool, String> {
        if binding != self.client.binding {
            self.active = None;
            return Err("校园出口 IP/设备已变化，须重新发现门户".into());
        }
        let base = self.active.as_ref().unwrap().base.clone();
        let url = format!(
            "{base}/style/school_hbct/{}/logon.jsp",
            cfg.feiyoung_client_type
        );
        let response = self.client.request(&url, None)?;
        if response.status != 200
            || login_form(&response.body)
            || !matches!(self.check(cfg), NetStatus::Connected)
        {
            self.active = None;
            return Err("飞Young保活会话已失效或校园出口断线".into());
        }
        let active = self.active.as_mut().unwrap();
        active.last_keepalive = Some(timestamp());
        active.next = Instant::now() + cfg.feiyoung_keepalive_interval;
        Ok(true)
    }

    pub fn binding(&self) -> &http::Binding {
        &self.client.binding
    }
    pub fn is_active(&self) -> bool {
        self.active.is_some()
    }

    pub fn status(&self, cfg: &Config) -> Value {
        json!({
            "implementation": "public_source", "campus_verified": false,
            "device": self.client.binding.device, "source_ip": self.client.binding.ip.to_string(),
            "active": self.active.is_some(), "client_type": cfg.feiyoung_client_type,
            "keepalive_enabled": cfg.feiyoung_keepalive,
            "last_keepalive_ts": self.active.as_ref().and_then(|s| s.last_keepalive),
            "next_keepalive_secs": self.active.as_ref().filter(|_| cfg.feiyoung_keepalive)
                .map(|s| s.next.saturating_duration_since(Instant::now()).as_secs()),
            "portal_base": self.active.as_ref().map(|s| &s.base),
            "user_ip": self.active.as_ref().map(|s| &s.user_ip),
            "nas_ip": self.active.as_ref().map(|s| &s.nas_ip),
            "mac": self.active.as_ref().map(|s| &s.mac),
        })
    }
}

pub fn probe(cfg: &Config) -> Result<Value, String> {
    let mut adapter = Adapter::new(cfg)?;
    let portal = adapter.discover(cfg)?;
    Ok(json!({
        "ok": true, "probe_url": web::public_url(&cfg.check_url),
        "portal_url": portal.as_ref().map(|p| &p.base), "redirect": "",
        "binding": { "device": adapter.client.binding.device, "source_ip": adapter.client.binding.ip.to_string() },
        "protocols": [{ "id": "feiyoung_hbct", "label": "飞Young 湖北新门户", "available": portal.is_some(),
            "state": "public_source", "reason": if portal.is_some() { "识别 school_hbct 和动态 paramStr；待当前校园实测" }
            else { "未发现门户，当前出口可能已在线；请在未认证时探测" } }],
        "templates": [{ "id": "feiyoung_hubei", "label": "湖北 school_hbct", "available": portal.is_some(),
            "reason": "公开项目参考；不代表全国飞Young均兼容" }],
        "config_patch": if portal.is_some() { json!({"protocol":"feiyoung_hbct", "auth_url":""}) } else { json!({}) },
        "warnings": ["探测仅读取页面，不提交凭据；动态 token/Cookie 不显示或写入配置"],
        "context": portal.as_ref().map(|p| json!({"user_ip":p.user_ip,"nas_ip":p.nas_ip,"mac":p.mac,"param_str_detected":true}))
    }))
}

pub fn new_portal(url: &str, body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    url.to_ascii_lowercase().contains("/school_hbct/")
        || lower.contains("school_hbct")
            && (lower.contains("paramstr") || lower.contains("page_auth.jsp"))
}

fn ua(cfg: &Config) -> &'static str {
    if cfg.feiyoung_client_type == "mobile" {
        UA_MOBILE
    } else {
        UA_PC
    }
}
fn timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn login_form(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("page_auth.jsp") && (lower.contains("password") || lower.contains("paramstr"))
}
fn looks_portal(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    [
        "school_hbct",
        "page_auth.jsp",
        "wispr",
        "wispaccessgatewayparam",
        "eportal",
        "srun_portal",
        "userip=",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}
fn classify(response: &http::Response) -> NetStatus {
    if response.status == 511
        || (300..400).contains(&response.status)
        || response.status == 200 && looks_portal(&response.body)
    {
        return NetStatus::CaptivePortal {
            redirect: response
                .header("Location")
                .map(web::public_url)
                .unwrap_or_default(),
        };
    }
    if matches!(response.status, 200 | 204) {
        NetStatus::Connected
    } else {
        NetStatus::Disconnected {
            reason: format!("校园出口检测返回 HTTP {}", response.status),
        }
    }
}

fn percent_decode(value: &str) -> Option<String> {
    let mut out = Vec::new();
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}
fn query_value(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?')?.1.split('#').next()?;
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        name.eq_ignore_ascii_case(key)
            .then(|| percent_decode(value))
            .flatten()
            .filter(|v| !v.is_empty())
    })
}
fn token_in_html(body: &str) -> Option<String> {
    // 表单隐藏项优先；引号/属性顺序可不同，不执行网页 JavaScript。
    for element in body
        .split('<')
        .skip(1)
        .filter_map(|part| part.split_once('>').map(|(tag, _)| tag))
    {
        if attribute(element, "name").is_some_and(|n| n.eq_ignore_ascii_case("paramStr")) {
            if let Some(value) = attribute(element, "value").filter(|v| !v.is_empty()) {
                return Some(web::html_unescape(&value));
            }
        }
    }
    let lower = body.to_ascii_lowercase();
    let start = lower.find("paramstr=")? + "paramstr=".len();
    let end = body[start..]
        .find(['&', '"', '\'', '<', '>', ' ', '\r', '\n'])
        .map(|n| start + n)
        .unwrap_or(body.len());
    percent_decode(&web::html_unescape(&body[start..end])).filter(|v| !v.is_empty())
}
fn html_portal_link(body: &str) -> Option<String> {
    for tag in body
        .split('<')
        .skip(1)
        .filter_map(|part| part.split_once('>').map(|(tag, _)| tag))
    {
        for key in ["src", "href"] {
            if let Some(value) = attribute(tag, key) {
                if value.contains("school_hbct") || value.contains("paramStr=") {
                    return Some(value);
                }
            }
        }
    }
    None
}
fn attribute(tag: &str, key: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut offset = 0;
    while let Some(found) = lower[offset..].find(key) {
        let start = offset + found;
        offset = start + key.len();
        if start > 0 && !tag.as_bytes()[start - 1].is_ascii_whitespace() {
            continue;
        }
        let tail = tag[offset..].trim_start().strip_prefix('=')?.trim_start();
        if tail.starts_with(['"', '\'']) {
            let quote = tail.chars().next()?;
            return Some(tail[1..].split(quote).next()?.into());
        }
        return Some(
            tail.split_ascii_whitespace()
                .next()?
                .trim_end_matches('/')
                .into(),
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dynamic_tokens_are_decoded_once_and_hidden_fields_supported() {
        assert_eq!(
            query_value("http://campus/?paramStr=a%2Bb%26c%3D", "paramStr"),
            Some("a+b&c=".into())
        );
        assert_eq!(
            token_in_html("<input value='a+b&amp;c' type='hidden' name = 'paramStr'>"),
            Some("a+b&c".into())
        );
        assert_eq!(
            token_in_html("<frame src='/style/school_hbct/pc/index.jsp?paramStr=a%2Bb'>"),
            Some("a+b".into())
        );
        assert!(new_portal(
            "http://campus/style/school_hbct/pc/index.jsp",
            ""
        ));
        assert!(!new_portal("http://campus/?userip=1.2.3.4", "普通网页"));
    }
    #[test]
    fn error_http_and_login_forms_are_not_online() {
        for status in [401, 404, 500] {
            assert!(matches!(
                classify(&http::Response {
                    status,
                    headers: vec![],
                    body: String::new()
                }),
                NetStatus::Disconnected { .. }
            ));
        }
        assert!(matches!(
            classify(&http::Response {
                status: 200,
                headers: vec![],
                body: "school_hbct page_auth.jsp".into()
            }),
            NetStatus::CaptivePortal { .. }
        ));
    }

    fn mock(
        mode: &'static str,
        requests: usize,
    ) -> (Config, Adapter, std::thread::JoinHandle<Vec<String>>) {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::time::Duration;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server_base = base.clone();
        let server = std::thread::spawn(move || {
            let mut captured = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(10);
            for step in 0..requests {
                let (mut stream, peer) = loop {
                    match listener.accept() {
                        Ok(value) => break value,
                        Err(error)
                            if error.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            std::thread::sleep(Duration::from_millis(5))
                        }
                        other => panic!("mock accept: {other:?}"),
                    }
                };
                assert_eq!(
                    peer.ip().to_string(),
                    "127.0.0.2",
                    "must use bound source IPv4"
                );
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut wire = Vec::new();
                let mut buffer = [0; 1024];
                let end = loop {
                    let n = stream.read(&mut buffer).unwrap();
                    assert!(n > 0);
                    wire.extend_from_slice(&buffer[..n]);
                    if let Some(end) = wire.windows(4).position(|w| w == b"\r\n\r\n") {
                        break end + 4;
                    }
                };
                let head = String::from_utf8_lossy(&wire[..end]);
                let length = head
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("Content-Length: ")
                            .and_then(|n| n.parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                while wire.len() < end + length {
                    let n = stream.read(&mut buffer).unwrap();
                    assert!(n > 0);
                    wire.extend_from_slice(&buffer[..n]);
                }
                let request = String::from_utf8(wire).unwrap();
                assert_eq!(request.matches("User-Agent:").count(), 1);
                let mobile = mode == "mobile";
                assert_eq!(request.contains("Android 14"), mobile);
                let (status, headers, body) = match step {
                    0 => {
                        assert!(request.starts_with("GET /check "));
                        ("302 Found", format!("Location: {server_base}/style/school_hbct/pc/index.jsp?userip=100.64.9.10&nasip=10.0.0.1&usermac=00-11-22-33-44-55\r\n"), "".to_string())
                    }
                    1 if mobile => {
                        assert!(request.starts_with("GET /style/school_hbct/pc/index.jsp?"));
                        ("302 Found", format!("Set-Cookie: JSESSIONID=MOCK_SESSION_SECRET; Path=/; HttpOnly\r\nLocation: {server_base}/style/school_hbct/mobile/index.jsp?paramStr=t%2Bx%26y%3D\r\n"), "".to_string())
                    }
                    1 => {
                        assert!(request.starts_with("GET /style/school_hbct/pc/index.jsp?"));
                        (
                            "200 OK",
                            "Set-Cookie: JSESSIONID=MOCK_SESSION_SECRET; Path=/; HttpOnly\r\n"
                                .into(),
                            "<frame src='/style/school_hbct/pc/index.jsp?paramStr=t%2Bx%26y%3D'>"
                                .into(),
                        )
                    }
                    2 => {
                        assert!(request.starts_with("POST /page_auth.jsp "));
                        assert!(request.contains("Cookie: JSESSIONID=MOCK_SESSION_SECRET"));
                        assert!(request.ends_with("UserType=1&paramStr=t%2Bx%26y%3D&pwdType=1&aidcauthtype=0&vfcodeflg=false&UserName=18900000000&PassWord=P%40ss%26%2B%22"));
                        let target = match mode {
                            "reject" => format!("{server_base}/login_fail.jsp"),
                            "cross_origin" => "http://127.0.0.1:9/logon.jsp".into(),
                            _ => format!(
                                "{server_base}/style/school_hbct/{}/logon.jsp",
                                if mobile { "mobile" } else { "pc" }
                            ),
                        };
                        (
                            "302 Found",
                            format!(
                                "Set-Cookie: AUTH=SECOND_SECRET; Path=/\r\nLocation: {target}\r\n"
                            ),
                            "".into(),
                        )
                    }
                    3 => {
                        assert!(request.contains("/logon.jsp "));
                        assert!(request.contains("AUTH=SECOND_SECRET"));
                        ("200 OK", "".into(), "<html>已登录</html>".into())
                    }
                    4 if mode == "not_online" => ("500 Error", "".into(), "".into()),
                    4 | 6 => {
                        assert!(request.starts_with("GET /check "));
                        ("204 No Content", "".into(), "".into())
                    }
                    5 if mode == "expired" => (
                        "302 Found",
                        format!("Location: {server_base}/style/school_hbct/pc/index.jsp\r\n"),
                        "".into(),
                    ),
                    5 => {
                        assert!(request.contains("/logon.jsp "));
                        assert!(request.contains("JSESSIONID=MOCK_SESSION_SECRET"));
                        assert!(request.contains("AUTH=SECOND_SECRET"));
                        ("200 OK", "".into(), "<html>在线会话</html>".into())
                    }
                    _ => panic!("unexpected request"),
                };
                captured.push(request);
                write!(stream, "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
            captured
        });
        let cfg = Config {
            protocol: "feiyoung_hbct".into(),
            check_url: format!("{base}/check"),
            student_id: "18900000000".into(),
            password: "P@ss&+\"".into(),
            check_interval: std::time::Duration::from_secs(86400),
            feiyoung_client_type: if mode == "mobile" { "mobile" } else { "pc" }.into(),
            ..Config::default()
        };
        let adapter = Adapter {
            client: Client::new(
                http::Binding {
                    device: "lo".into(),
                    ip: "127.0.0.2".parse().unwrap(),
                },
                ua(&cfg),
            ),
            active: None,
        };
        (cfg, adapter, server)
    }

    #[test]
    fn pc_login_cookie_encoding_bound_source_and_independent_keepalive() {
        let (cfg, mut adapter, server) = mock("pc", 7);
        assert_eq!(adapter.authenticate(&cfg), AuthOutcome::Success);
        let public = adapter.status(&cfg).to_string();
        for secret in [
            "MOCK_SESSION_SECRET",
            "SECOND_SECRET",
            "paramStr",
            "P@ss",
            "t+x&y=",
        ] {
            assert!(
                !public.contains(secret),
                "session status must not expose credentials"
            );
        }
        adapter.active.as_mut().unwrap().next = Instant::now();
        let binding = adapter.client.binding.clone();
        assert!(adapter.tick_with_binding(&cfg, binding).unwrap());
        assert!(adapter.status(&cfg)["last_keepalive_ts"].is_u64());
        assert_eq!(server.join().unwrap().len(), 7);
    }

    #[test]
    fn mobile_reads_302_token_without_requesting_blocked_mobile_index() {
        let (cfg, mut adapter, server) = mock("mobile", 5);
        assert_eq!(adapter.authenticate(&cfg), AuthOutcome::Success);
        let requests = server.join().unwrap();
        assert!(!requests
            .iter()
            .any(|request| request.starts_with("GET /style/school_hbct/mobile/index")));
    }

    #[test]
    fn reject_and_foreign_redirect_never_resubmit_credentials() {
        for mode in ["reject", "cross_origin"] {
            let (cfg, mut adapter, server) = mock(mode, 3);
            assert!(!adapter.authenticate(&cfg).is_ok());
            assert!(!adapter.status(&cfg)["active"].as_bool().unwrap());
            assert_eq!(
                server
                    .join()
                    .unwrap()
                    .iter()
                    .filter(|r| r.starts_with("POST "))
                    .count(),
                1
            );
        }
    }

    #[test]
    fn portal_success_without_internet_is_not_auth_success() {
        let (cfg, mut adapter, server) = mock("not_online", 5);
        assert!(matches!(
            adapter.authenticate(&cfg),
            AuthOutcome::NetworkError { .. }
        ));
        server.join().unwrap();
    }

    #[test]
    fn expired_cookie_session_stops_keepalive() {
        let (cfg, mut adapter, server) = mock("expired", 6);
        assert!(adapter.authenticate(&cfg).is_ok());
        adapter.active.as_mut().unwrap().next = Instant::now();
        let binding = adapter.client.binding.clone();
        assert!(adapter.tick_with_binding(&cfg, binding).is_err());
        assert!(!adapter.status(&cfg)["active"].as_bool().unwrap());
        server.join().unwrap();
    }
}
