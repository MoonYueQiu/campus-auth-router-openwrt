//! 锐捷 ePortal 基础适配（经典 `InterFace.do`）。
//!
//! 本模块只实现公开项目反复确认的经典表单链路：
//! 触发重定向 -> 取 queryString -> pageInfo（可选 RSA）-> 登录。

use std::time::Duration;

use num_bigint::BigUint;
use serde_json::Value;

use crate::auth::{urlencode, AuthOutcome};
use crate::config::Config;
use crate::http::{self, HttpOptions, Response};
use crate::{log_info, log_warn};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const READ_TIMEOUT: Duration = Duration::from_secs(15);

struct Portal {
    origin: String,
    api_base: String,
    index_url: String,
    query_string: String,
    mac: String,
}

struct Session {
    cookies: Vec<(String, String)>,
    options: HttpOptions,
}

impl Session {
    fn new(options: HttpOptions) -> Self {
        Self {
            cookies: Vec::new(),
            options,
        }
    }

    fn get(&mut self, url: &str) -> Result<Response, http::Error> {
        self.request(url, None, None)
    }

    fn post(&mut self, url: &str, body: &str, referer: &str) -> Result<Response, http::Error> {
        self.request(url, Some(body), Some(referer))
    }

    fn request(
        &mut self,
        url: &str,
        body: Option<&str>,
        referer: Option<&str>,
    ) -> Result<Response, http::Error> {
        let cookie = self.cookie_header();
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if let Some(cookie) = cookie.as_deref() {
            headers.push(("Cookie", cookie));
        }
        if let Some(referer) = referer {
            headers.push(("Referer", referer));
        }
        let response = if let Some(body) = body {
            http::post_form_with(url, body, &headers, READ_TIMEOUT, &self.options)
        } else {
            http::get_with(url, CONNECT_TIMEOUT, &self.options)
        };
        if let Ok(response) = &response {
            self.store_cookies(&response.headers);
        }
        response
    }

    fn cookie_header(&self) -> Option<String> {
        if self.cookies.is_empty() {
            return None;
        }
        Some(
            self.cookies
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }

    fn store_cookies(&mut self, headers: &[(String, String)]) {
        for (name, value) in headers {
            if !name.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let Some(first) = value.split(';').next() else {
                continue;
            };
            let Some((key, value)) = first.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let value = value.trim();
            if key.is_empty() || key.len() > 64 || value.len() > 4096 {
                continue;
            }
            self.cookies.retain(|(existing, _)| existing != key);
            if !value.is_empty() && self.cookies.len() < 16 {
                self.cookies.push((key.to_string(), value.to_string()));
            }
        }
    }
}

/// 登录一次。按 `ruijie_variant` 分派 classic / quickauth。
pub fn authenticate(cfg: &Config) -> AuthOutcome {
    let variant = cfg.ruijie_variant.as_str();
    let quickauth = variant == "quickauth"
        || (variant == "auto" && cfg.auth_url.to_ascii_lowercase().contains("quickauth.do"));
    if quickauth {
        quickauth_authenticate(cfg)
    } else {
        classic_authenticate(cfg)
    }
}

/// 经典 `InterFace.do`。`ruijie_password_mode` 支持：
/// auto/plain/rsa/rsa_mac/rsa_js/rsa_js_mac。
fn classic_authenticate(cfg: &Config) -> AuthOutcome {
    let mut session = Session::new(cfg.http_options());
    let portal = match discover_portal(cfg, &mut session) {
        Ok(Some(portal)) => portal,
        Ok(None) => return AuthOutcome::AlreadyOnline,
        Err(msg) => return AuthOutcome::NetworkError { msg },
    };

    log_info!(
        "锐捷 ePortal: origin={}，密码模式={}，编码={}，服务={}",
        portal.origin,
        cfg.ruijie_password_mode,
        cfg.ruijie_encoding,
        if cfg.ruijie_service.is_empty() {
            "（未指定）"
        } else {
            &cfg.ruijie_service
        }
    );

    // 访问 index.jsp，尽量建立 Cookie 会话；失败不阻断后续 pageInfo/login。
    match session.get(&portal.index_url) {
        Ok(response) => {
            let body = response.body.to_ascii_lowercase();
            if body.contains("login_sso")
                || body.contains("lyuapserver")
                || body.contains("oauth2.0")
            {
                return AuthOutcome::Failed {
                    msg: "锐捷门户走统一身份/SSO，本版仅支持经典 InterFace.do".into(),
                };
            }
            if response.header("location").is_some_and(|location| {
                let lower = location.to_ascii_lowercase();
                lower.contains("login_sso") || lower.contains("lyuapserver")
            }) {
                return AuthOutcome::Failed {
                    msg: "锐捷门户跳转到统一身份/SSO，本版仅支持经典 InterFace.do".into(),
                };
            }
        }
        Err(error) => log_warn!("锐捷 index.jsp 访问失败（继续尝试登录）：{error}"),
    }

    let (password, password_encrypt) = match prepare_password(cfg, &portal, &mut session) {
        Ok(value) => value,
        Err(msg) => return AuthOutcome::Failed { msg },
    };
    let body = build_login_body(cfg, &portal, &password, password_encrypt);
    let login_url = format!("{}/InterFace.do?method=login", portal.api_base);

    let response = match session.post(&login_url, &body, &portal.index_url) {
        Ok(response) => response,
        Err(error) => {
            return AuthOutcome::NetworkError {
                msg: error.to_string(),
            }
        }
    };
    log_info!("锐捷登录 HTTP {}", response.status);
    if !(200..300).contains(&response.status) {
        return AuthOutcome::NetworkError {
            msg: format!("锐捷登录返回 HTTP {}", response.status),
        };
    }
    interpret(&response.body)
}

struct QuickAuthPortal {
    origin: String,
    endpoint: String,
    params: Vec<(String, String)>,
}

/// QuickAuth：GET `/quickauth.do`，明文 `userid/passwd/wlanuserip/wlanacname`。
/// 只把 SGU/河南科技学院一类公开样本纳入可选变种。
fn quickauth_authenticate(cfg: &Config) -> AuthOutcome {
    let portal = match discover_quickauth(cfg) {
        Ok(Some(portal)) => portal,
        Ok(None) => return AuthOutcome::AlreadyOnline,
        Err(msg) => return AuthOutcome::NetworkError { msg },
    };

    let userid = format!("{}{}", cfg.student_id, cfg.ruijie_quickauth_suffix);
    let mut params = vec![
        ("userid".to_string(), userid),
        ("passwd".to_string(), cfg.password.clone()),
    ];
    params.extend(portal.params.iter().cloned());

    log_info!(
        "锐捷 QuickAuth: origin={}，服务参数={}",
        portal.origin,
        params
            .iter()
            .filter(|(key, _)| !matches!(key.as_str(), "passwd" | "userid"))
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("&")
    );

    let query = params
        .iter()
        .map(|(key, value)| format!("{key}={}", urlencode(value)))
        .collect::<Vec<_>>()
        .join("&");
    let url = format!("{}?{query}", portal.endpoint);
    let response = match http::get_with(&url, READ_TIMEOUT, &cfg.http_options()) {
        Ok(response) => response,
        Err(error) => {
            return AuthOutcome::NetworkError {
                msg: format!("QuickAuth 请求失败：{error}"),
            }
        }
    };
    if !(200..300).contains(&response.status) {
        return AuthOutcome::NetworkError {
            msg: format!("QuickAuth 返回 HTTP {}", response.status),
        };
    }
    interpret_quickauth(&response.body)
}

fn discover_quickauth(cfg: &Config) -> Result<Option<QuickAuthPortal>, String> {
    let (scheme, host, port, path) =
        http::parse_url(&cfg.auth_url).ok_or_else(|| "QuickAuth 认证地址无法解析".to_string())?;
    let origin = origin_from_parts(scheme, &host, port);
    let endpoint_path = if path.to_ascii_lowercase().contains("quickauth.do") {
        path.split('?')
            .next()
            .unwrap_or("/quickauth.do")
            .to_string()
    } else {
        "/quickauth.do".to_string()
    };
    let endpoint = format!("{origin}{endpoint_path}");

    // 用户直接给了完整 quickauth URL 时，从 query 取网络参数。
    if let Some(params) = quickauth_params_from_url(&cfg.auth_url) {
        return Ok(Some(QuickAuthPortal {
            origin,
            endpoint,
            params,
        }));
    }

    let response = http::get_with(&cfg.check_url, CONNECT_TIMEOUT, &cfg.http_options())
        .map_err(|error| format!("QuickAuth 触发门户失败：{error}"))?;
    if response.status == 204 {
        return Ok(None);
    }
    let portal_url = response
        .header("location")
        .filter(|location| location.contains("wlanuserip") || location.contains("wlanacname"))
        .map(|location| {
            crate::web::resolve_url(&cfg.check_url, location)
                .unwrap_or_else(|| location.to_string())
        })
        .or_else(|| {
            find_quickauth_url(&response.body)
                .map(|url| crate::web::resolve_url(&cfg.check_url, &url).unwrap_or(url))
        })
        .ok_or_else(|| {
            "QuickAuth 未从门户拦截页提取到 wlanuserip/wlanacname；请检查认证地址或抓包".to_string()
        })?;
    let params = quickauth_params_from_url(&portal_url)
        .ok_or_else(|| "QuickAuth 门户 URL 缺少 wlanuserip 或 wlanacname".to_string())?;
    Ok(Some(QuickAuthPortal {
        origin,
        endpoint,
        params,
    }))
}

fn quickauth_params_from_url(url: &str) -> Option<Vec<(String, String)>> {
    let query = url.split_once('?')?.1.split('#').next()?;
    let mut params = Vec::new();
    let ip = query_value(query, "wlanuserip")?;
    let ac = query_value(query, "wlanacname")?;
    if ip.is_empty() || ac.is_empty() {
        return None;
    }
    params.push(("wlanuserip".into(), ip));
    params.push(("wlanacname".into(), ac));
    for key in ["vlan", "mac", "wlanacIp"] {
        if let Some(value) = query_value(query, key).filter(|value| !value.is_empty()) {
            params.push((key.to_string(), value));
        }
    }
    Some(params)
}

fn find_quickauth_url(body: &str) -> Option<String> {
    for scheme in ["http://", "https://"] {
        let mut from = 0;
        while let Some(position) = body[from..].find(scheme) {
            let start = from + position;
            let tail = &body[start..];
            let end = tail
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
                .unwrap_or(tail.len());
            let candidate = &tail[..end];
            if (candidate.contains("wlanuserip") && candidate.contains("wlanacname"))
                || candidate.contains("quickauth.do")
            {
                return Some(candidate.to_string());
            }
            from = start + scheme.len();
        }
    }
    None
}

fn interpret_quickauth(body: &str) -> AuthOutcome {
    let value = parse_json(body);
    let message = value
        .as_ref()
        .and_then(|value| value.get("message").or_else(|| value.get("msg")))
        .and_then(Value::as_str)
        .unwrap_or(body)
        .to_string();
    let lower = message.to_ascii_lowercase();

    if message.contains("认证成功")
        || value.as_ref().is_some_and(|value| {
            value
                .get("result")
                .and_then(Value::as_str)
                .is_some_and(|result| {
                    matches!(result.to_ascii_lowercase().as_str(), "success" | "ok" | "1")
                })
        })
    {
        return AuthOutcome::Success;
    }
    if message.contains("已认证通过") || lower.contains("already online") {
        return AuthOutcome::AlreadyOnline;
    }
    if message.contains("代理") || lower.contains("proxy") {
        return AuthOutcome::Failed {
            msg: "锐捷 QuickAuth：检测到代理/共享，已停止自动重试".into(),
        };
    }
    if message.contains("不正确")
        || message.contains("密码错误")
        || lower.contains("password error")
    {
        return AuthOutcome::Failed {
            msg: format!("锐捷 QuickAuth 认证失败：{}", safe_message(&message)),
        };
    }
    if message.contains("认证失败") {
        return AuthOutcome::Failed {
            msg: format!("锐捷 QuickAuth 认证失败：{}", safe_message(&message)),
        };
    }
    AuthOutcome::Failed {
        msg: format!("锐捷 QuickAuth 返回未知结果：{}", safe_message(&message)),
    }
}

/// Read candidates from the saved Classic portal without submitting a login.
pub fn read_services(cfg: &Config) -> Value {
    use serde_json::json;
    if cfg.protocol != "ruijie_eportal"
        || cfg.ruijie_variant == "quickauth"
        || (cfg.ruijie_variant == "auto"
            && cfg.auth_url.to_ascii_lowercase().contains("quickauth.do"))
    {
        return json!({"state":"not_classic"});
    }
    let mut session = Session::new(cfg.http_options());
    let is_index = |url: &str| {
        http::parse_url(url).is_some_and(|(_, _, _, path)| {
            path.split(['?', '#'])
                .next()
                .is_some_and(|p| p.to_ascii_lowercase().ends_with("/index.jsp"))
        })
    };
    let url = if is_index(&cfg.auth_url) {
        cfg.auth_url.clone()
    } else {
        match discover_index_url(cfg, &mut session) {
            Ok(Some(url)) if is_index(&url) => url,
            Ok(None) => return json!({"state":"online"}),
            _ => return json!({"state":"portal_unavailable"}),
        }
    };
    match session.get(&url) {
        Ok(response) if response.status == 200 => static_services(&response.body),
        _ => json!({"state":"portal_unavailable"}),
    }
}

fn static_services(html: &str) -> Value {
    use scraper::{ElementRef, Html};
    use serde_json::json;
    if html.len() > 256 * 1024 || html.contains('\u{fffd}') {
        return json!({"state":"unsupported"});
    }
    let contains_ascii = |needle: &[u8]| {
        html.as_bytes()
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
    };
    let empty = || json!({"state": if contains_ascii(b"getservices") { "dynamic_hint" } else { "no_static_list" }});
    // 门户常用脚本加载服务。没有 select 起始标签时无需构建 HTML 树。
    if !contains_ascii(b"<select") {
        return empty();
    }
    let page = Html::parse_document(html);
    let excluded = |el: &ElementRef<'_>| {
        el.ancestors().filter_map(ElementRef::wrap).any(|a| {
            a.value().name() == "template"
                || (matches!(a.value().name(), "fieldset" | "optgroup")
                    && a.attr("disabled").is_some())
        })
    };
    let mut fields = page.tree.nodes().filter_map(ElementRef::wrap).filter(|s| {
        s.value().name() == "select"
            && s.attr("name").or_else(|| s.attr("id")) == Some("service")
            && s.attr("disabled").is_none()
            && s.attr("multiple").is_none()
            && s.attr("form").is_none()
            && !excluded(s)
            && s.ancestors()
                .filter_map(ElementRef::wrap)
                .find(|a| a.value().name() == "form")
                .is_some_and(|f| {
                    f.descendent_elements().any(|el| {
                        el.value().name() == "input"
                            && el
                                .attr("type")
                                .is_some_and(|t| t.eq_ignore_ascii_case("password"))
                    }) || f.attr("action").is_some_and(|a| {
                        a.split('?')
                            .next()
                            .unwrap_or("")
                            .rsplit('/')
                            .next()
                            .unwrap_or("")
                            .eq_ignore_ascii_case("InterFace.do")
                    })
                })
    });
    let Some(field) = fields.next() else {
        return empty();
    };
    if fields.next().is_some() {
        return json!({"state":"unsupported"});
    }
    let mut services = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for opt in field
        .descendent_elements()
        .filter(|el| el.value().name() == "option")
    {
        if opt.attr("disabled").is_some() || excluded(&opt) {
            continue;
        }
        let value = opt.attr("value");
        let label = opt.attr("label").filter(|s| !s.is_empty());
        let mut text = String::new();
        if value.is_none() || label.is_none() {
            // 逐字符合并 ASCII 空白，跨文本节点保留相邻字符。
            let mut space = false;
            for ch in opt.text().flat_map(str::chars) {
                if ch.is_ascii_whitespace() {
                    space = !text.is_empty();
                } else {
                    if space {
                        text.push(' ');
                        space = false;
                    }
                    text.push(ch);
                    if text.len() > 256 {
                        return json!({"state":"unsupported"});
                    }
                }
            }
        }
        let value = value.unwrap_or(&text);
        let label = label.unwrap_or(&text);
        if value.trim() != value
            || value.len() > 128
            || value.chars().any(char::is_control)
            || label.len() > 256
            || label.chars().any(char::is_control)
        {
            return json!({"state":"unsupported"});
        }
        if seen.insert(value.to_owned()) {
            if services.len() == 64 {
                return json!({"state":"unsupported"});
            }
            services.push(
                json!({"value": value, "label": if label.is_empty() { value } else { label }, "selected": opt.attr("selected").is_some()}),
            );
        }
    }
    if services.is_empty() {
        return empty();
    }
    json!({"state":"ok","services":services})
}

/// 触发拦截并提取 index.jsp 的 queryString。
fn discover_portal(cfg: &Config, session: &mut Session) -> Result<Option<Portal>, String> {
    // 用户直接给了 index.jsp?queryString 时，不再触发探测。
    if let Some(portal) = portal_from_url(&cfg.auth_url) {
        return Ok(Some(portal));
    }

    discover_index_url(cfg, session)?
        .map(|url| portal_from_url(&url).ok_or_else(|| "门户 index.jsp 地址无法解析".to_string()))
        .transpose()
}

fn discover_index_url(cfg: &Config, session: &mut Session) -> Result<Option<String>, String> {
    let response = session
        .get(&cfg.check_url)
        .map_err(|error| format!("触发门户失败：{error}"))?;
    if response.status == 204 {
        return Ok(None);
    }

    let mut index_url = response
        .header("location")
        .filter(|location| location.contains("index.jsp"))
        .map(|location| {
            crate::web::resolve_url(&cfg.check_url, location)
                .unwrap_or_else(|| location.to_string())
        });

    if index_url.is_none() {
        index_url = find_index_url(&response.body)
            .map(|url| crate::web::resolve_url(&cfg.check_url, &url).unwrap_or(url));
    }
    let index_url = index_url.ok_or_else(|| {
        "未从门户拦截页提取到 index.jsp?queryString；请确认已连接校园网，或在认证地址中填写完整 index.jsp URL".to_string()
    })?;
    Ok(Some(index_url))
}

fn portal_from_url(url: &str) -> Option<Portal> {
    let (scheme, host, port, path) = http::parse_url(url)?;
    let query = path.split_once('?')?.1.split('#').next()?.to_string();
    if query.is_empty() {
        return None;
    }
    let origin = origin_from_parts(scheme, &host, port);
    let api_base = api_base(&origin, &path);
    Some(Portal {
        origin,
        api_base,
        index_url: url.to_string(),
        mac: query_value(&query, "mac").unwrap_or_default(),
        query_string: query,
    })
}

fn api_base(origin: &str, path: &str) -> String {
    let lower = path.to_ascii_lowercase();
    if let Some(position) = lower.find("/eportal") {
        let end = position + "/eportal".len();
        return format!("{origin}{}", &path[..end]);
    }
    format!("{origin}/eportal")
}

fn origin_from_parts(scheme: http::Scheme, host: &str, port: u16) -> String {
    let scheme = if scheme == http::Scheme::Https {
        "https"
    } else {
        "http"
    };
    let default = (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
    if default {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

fn find_index_url(body: &str) -> Option<String> {
    let position = body.find("index.jsp")?;
    let start = body[..position].rfind(['\'', '"'])? + 1;
    let end = position + body[position..].find(['\'', '"'])?;
    Some(crate::web::html_unescape(&body[start..end]))
}

fn query_value(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        if name.eq_ignore_ascii_case(key) {
            percent_decode(value)
        } else {
            None
        }
    })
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

fn prepare_password(
    cfg: &Config,
    portal: &Portal,
    session: &mut Session,
) -> Result<(String, bool), String> {
    let mode = cfg.ruijie_password_mode.as_str();
    if mode == "plain" {
        return Ok((cfg.password.clone(), false));
    }
    let (exponent, modulus) =
        page_info(portal, session).map_err(|error| format!("锐捷取公钥失败：{error}"))?;
    let secret = match mode {
        "auto" | "rsa_mac" | "rsa_js_mac" => format!("{}>{}", cfg.password, portal.mac),
        "rsa" | "rsa_js" => cfg.password.clone(),
        _ => return Err("未知的锐捷密码模式".into()),
    };
    let encrypt = if matches!(mode, "rsa_js" | "rsa_js_mac") {
        rsa_encrypt_js
    } else {
        rsa_encrypt
    };
    encrypt(&secret, &exponent, &modulus).map(|ciphertext| (ciphertext, true))
}

fn page_info(portal: &Portal, session: &mut Session) -> Result<(String, String), String> {
    let url = format!("{}/InterFace.do?method=pageInfo", portal.api_base);
    let body = format!("queryString={}", urlencode(&portal.query_string));
    let response = session
        .post(&url, &body, &portal.index_url)
        .map_err(|error| error.to_string())?;
    if !(200..300).contains(&response.status) {
        return Err(format!("pageInfo HTTP {}", response.status));
    }
    let value = parse_json(&response.body).ok_or_else(|| "pageInfo 响应不是 JSON".to_string())?;
    let exponent = value
        .get("publicKeyExponent")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "pageInfo 未返回 publicKeyExponent".to_string())?;
    let modulus = value
        .get("publicKeyModulus")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "pageInfo 未返回 publicKeyModulus".to_string())?;
    Ok((exponent.to_string(), modulus.to_string()))
}

fn build_login_body(cfg: &Config, portal: &Portal, password: &str, encrypt: bool) -> String {
    let double = cfg.ruijie_encoding == "double";
    let encode = |value: &str| {
        if double {
            urlencode(&urlencode(value))
        } else {
            urlencode(value)
        }
    };
    [
        ("userId", cfg.account_value_for("ruijie_eportal")),
        ("password", password.to_string()),
        ("service", cfg.ruijie_service.clone()),
        ("queryString", portal.query_string.clone()),
        ("operatorPwd", String::new()),
        ("operatorUserId", String::new()),
        ("validcode", String::new()),
        (
            "passwordEncrypt",
            if encrypt { "true" } else { "false" }.into(),
        ),
    ]
    .iter()
    .map(|(key, value)| format!("{key}={}", encode(value)))
    .collect::<Vec<_>>()
    .join("&")
}

fn rsa_public_key(exponent_hex: &str, modulus_hex: &str) -> Result<(BigUint, BigUint), String> {
    let exponent = BigUint::parse_bytes(exponent_hex.trim().as_bytes(), 16)
        .ok_or_else(|| "RSA 公钥指数格式错误".to_string())?;
    let modulus = BigUint::parse_bytes(modulus_hex.trim().as_bytes(), 16)
        .ok_or_else(|| "RSA 公钥模数格式错误".to_string())?;
    if exponent <= BigUint::from(1u8) || !exponent.bit(0) || !modulus.bit(0) || exponent >= modulus
    {
        return Err("RSA 公钥指数或模数无效".into());
    }
    Ok((exponent, modulus))
}

fn rsa_encrypt(secret: &str, exponent_hex: &str, modulus_hex: &str) -> Result<String, String> {
    let (exponent, modulus) = rsa_public_key(exponent_hex, modulus_hex)?;
    let message = BigUint::from_bytes_be(secret.as_bytes());
    if message >= modulus {
        return Err("密码长度超出 RSA 模数".into());
    }
    let encrypted = message.modpow(&exponent, &modulus);
    let hex = format!("{encrypted:x}");
    let width = modulus_hex.trim().len() + modulus_hex.trim().len() % 2;
    Ok(format!("{:0>width$}", hex, width = width))
}

/// 复刻旧版 `security.js` / `RSAUtils.encryptedString`：
/// 密码按 UTF-16 code unit 反转，按 16 位小端 digit 分块，裸 RSA，
/// 多块用空格连接。只接受 code point <=255，长度 <150。
fn rsa_encrypt_js(secret: &str, exponent_hex: &str, modulus_hex: &str) -> Result<String, String> {
    let (exponent, modulus) = rsa_public_key(exponent_hex, modulus_hex)?;
    let high_index = modulus.bits().saturating_sub(1) / 16;
    let chunk_size = (2 * high_index) as usize;
    if chunk_size < 2 {
        return Err("RSA 模数过小，无法按 security.js 分块".into());
    }

    let mut units: Vec<u16> = secret.encode_utf16().collect();
    if units.iter().any(|unit| *unit > 0xff) {
        return Err("security.js RSA 只支持码点不超过 255 的密码字符".into());
    }
    if units.len() >= 150 {
        return Err("密码长度达到 security.js RSA 的 150 单元上限".into());
    }
    units.reverse();
    if units.is_empty() {
        units.push(0);
    }
    while units.len() % chunk_size != 0 {
        units.push(0);
    }

    let mut blocks = Vec::with_capacity(units.len() / chunk_size);
    for chunk in units.chunks(chunk_size) {
        let mut message = BigUint::from(0u8);
        for (index, pair) in chunk.chunks(2).enumerate() {
            let low = BigUint::from(pair[0]);
            let high = BigUint::from(pair.get(1).copied().unwrap_or(0)) << 8;
            message += (low + high) << (16 * index);
        }
        let cipher = message.modpow(&exponent, &modulus);
        let width = (cipher.bits().div_ceil(16) * 4).max(4) as usize;
        blocks.push(format!("{:0>width$}", format!("{cipher:x}"), width = width));
    }
    Ok(blocks.join(" "))
}

fn parse_json(body: &str) -> Option<Value> {
    let text = body.trim().trim_start_matches('\u{feff}');
    serde_json::from_str(text).ok().or_else(|| {
        let start = text.find('{')?;
        let end = text.rfind('}')?;
        serde_json::from_str(&text[start..=end]).ok()
    })
}

fn interpret(body: &str) -> AuthOutcome {
    let Some(value) = parse_json(body) else {
        return AuthOutcome::Failed {
            msg: "锐捷登录响应不是 JSON".into(),
        };
    };
    let result = value
        .get("result")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let message = value
        .get("message")
        .and_then(Value::as_str)
        .or_else(|| value.get("msg").and_then(Value::as_str))
        .unwrap_or("")
        .to_string();

    if matches!(result.as_str(), "success" | "ok" | "1" | "true")
        || message.to_ascii_lowercase().contains("success")
    {
        return AuthOutcome::Success;
    }
    let lower = message.to_ascii_lowercase();
    if lower.contains("已在线")
        || lower.contains("already online")
        || lower.contains("ip_already_online")
    {
        return AuthOutcome::AlreadyOnline;
    }
    if lower.contains("服务") && (lower.contains("选择") || lower.contains("service")) {
        return AuthOutcome::Failed {
            msg: "锐捷门户要求选择认证服务，请在设置页填写，或从网页登录 HAR 导入".into(),
        };
    }
    if lower.contains("密码") || lower.contains("账号") || lower.contains("用户") {
        return AuthOutcome::Failed {
            msg: format!("锐捷认证失败：{}", safe_message(&message)),
        };
    }
    AuthOutcome::Failed {
        msg: if message.is_empty() {
            format!("锐捷认证失败（result={result}）")
        } else {
            format!("锐捷认证失败：{}", safe_message(&message))
        },
    }
}

fn safe_message(message: &str) -> String {
    message.chars().take(160).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_list_keeps_wire_values_and_skips_unrelated_controls() {
        let html = r#"<select name=service><option>menu</select>
            <script>"<select name=service><option>fake</select>"</script>
            <form><input type=password><select name=service>
            <option disabled value="">请选择<option value="">门户默认
            <option selected value="A&amp;B">校园网<option value="A&amp;B">重复
            <optgroup disabled><option value="hidden">隐藏</optgroup>
            <option label="中国移动">移动</select></form>"#;
        let list = static_services(html);
        assert_eq!(
            list["services"],
            serde_json::json!([
                {"label":"门户默认","value":"","selected":false},
                {"label":"校园网","value":"A&B","selected":true},
                {"label":"中国移动","value":"移动","selected":false}
            ])
        );
    }

    #[test]
    fn service_list_failure_states() {
        assert_eq!(
            static_services("<form><select name=menu><option>电信</form>")["state"],
            "no_static_list"
        );
        assert_eq!(
            static_services("<script>getServices()</script>")["state"],
            "dynamic_hint"
        );
        let select = "<form action=InterFace.do><select name=service><option>移动</select></form>";
        assert_eq!(static_services(&select.repeat(2))["state"], "unsupported");
        assert_eq!(
            static_services(&"x".repeat(256 * 1024 + 1))["state"],
            "unsupported"
        );
        assert_eq!(read_services(&Config::default())["state"], "not_classic");
    }

    #[test]
    fn service_list_matches_login_fields_and_normalizes_fallback_text() {
        let html = r#"<form><SELECT id=service><option> A<!-- -->B &amp;   C </select>
            <fieldset disabled><select name=service></select></fieldset>
            <template><select name=service></select></template>
            <select id=service name=other></select><select name=service multiple></select>
            <select name=service form=other></select><input type=PASSWORD></form>"#;
        assert_eq!(
            static_services(html)["services"],
            serde_json::json!([
                {"value":"AB & C","label":"AB & C","selected":false}
            ])
        );
        let long = "x ".repeat(4096);
        for (attrs, state) in [(r#"value="a" label="A""#, "ok"), ("value=a", "unsupported")] {
            let page =
                format!("<form action=InterFace.do><select name=service><option {attrs}>{long}");
            assert_eq!(static_services(&page)["state"], state);
        }
        assert_eq!(
            static_services("<script>GETSERVICES()</script>")["state"],
            "dynamic_hint"
        );
    }

    #[test]
    fn reads_static_service_through_portal_redirect_with_get_only() {
        use std::io::{BufRead, BufReader, Write};
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let path = "/eportal/index.jsp?wlanuserip=192.0.2.7";
        let cfg = Config {
            protocol: "ruijie_eportal".into(),
            check_url: serve_redirect(&format!("http://{addr}{path}")),
            auth_url: format!("http://{addr}"),
            password: "fixture-secret".into(),
            ..Config::default()
        };
        let responder = std::thread::spawn(move || {
            let (mut stream, _) = server.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            assert_eq!(line.trim(), format!("GET {path} HTTP/1.1"));
            let body = "<form><input type=password><select name=service><option value=campus>校园网</select></form>";
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });
        let result = read_services(&cfg);
        responder.join().unwrap();
        assert_eq!(result["services"][0]["value"], "campus");
        assert!(!result.to_string().contains("wlanuserip"));
    }

    #[test]
    fn extracts_index_url_from_script() {
        let body = "<script>top.self.location.href='http://10.0.0.1/eportal/index.jsp?wlanuserip=1.2.3.4&mac=aa-bb'</script>";
        assert_eq!(
            find_index_url(body).as_deref(),
            Some("http://10.0.0.1/eportal/index.jsp?wlanuserip=1.2.3.4&mac=aa-bb")
        );
    }

    #[test]
    fn portal_from_full_index_url() {
        let portal =
            portal_from_url("http://10.0.0.1/eportal/index.jsp?wlanuserip=1.2.3.4&mac=aa%3Abb")
                .unwrap();
        assert_eq!(portal.api_base, "http://10.0.0.1/eportal");
        assert_eq!(portal.query_string, "wlanuserip=1.2.3.4&mac=aa%3Abb");
        assert_eq!(portal.mac, "aa:bb");
    }

    #[test]
    fn body_single_and_double_encoding() {
        let mut cfg = Config {
            student_id: "20240001".into(),
            password: "p@ss&1".into(),
            ruijie_service: "student_mobile".into(),
            ruijie_password_mode: "plain".into(),
            ..Config::default()
        };
        let portal = Portal {
            origin: "http://10.0.0.1".into(),
            api_base: "http://10.0.0.1/eportal".into(),
            index_url: "http://10.0.0.1/eportal/index.jsp?wlanuserip=1.2.3.4".into(),
            query_string: "wlanuserip=1.2.3.4".into(),
            mac: String::new(),
        };
        let single = build_login_body(&cfg, &portal, "p@ss&1", false);
        assert!(single.contains("userId=20240001"));
        assert!(single.contains("password=p%40ss%261"));
        assert!(single.contains("queryString=wlanuserip%3D1.2.3.4"));
        assert!(single.contains("passwordEncrypt=false"));

        cfg.ruijie_encoding = "double".into();
        let double = build_login_body(&cfg, &portal, "p@ss&1", false);
        assert!(double.contains("password=p%2540ss%25261"));
        assert!(double.contains("queryString=wlanuserip%253D1.2.3.4"));
    }

    #[test]
    fn rsa_encrypts_with_textbook_padding() {
        // 固定的小 RSA 参数，只用于验证 BigUint/modpow 和 hex 补零。
        let encrypted = rsa_encrypt("abc>aa:bb", "10001", "ffffffffffffffffffff").unwrap();
        assert_eq!(encrypted, "e4077f04668320fa7a38");
    }

    #[test]
    fn rsa_js_matches_reversed_little_endian_vectors() {
        assert_eq!(
            rsa_encrypt_js("abc>aa:bb", "10001", "ffffffffffffffffffff").unwrap(),
            "91db476c85654fb6b5fd 5bcbff2d769f74a5ba22"
        );
        assert_eq!(
            rsa_encrypt_js("p@ss>aa:bb", "10001", "ffffffffffffffffffff").unwrap(),
            "08e9aa4944cc26be56b4 e59301e7bb84c3ab0995"
        );
        assert!(rsa_encrypt_js("密码", "10001", "ffffffffffffffffffff").is_err());
    }

    #[test]
    fn quickauth_sends_userid_password_and_optional_params() {
        let base = serve_quickauth();
        let cfg = Config {
            protocol: "ruijie_eportal".into(),
            ruijie_variant: "quickauth".into(),
            auth_url: format!("{base}/quickauth.do?wlanuserip=1.2.3.4&wlanacname=AC&vlan=7&mac=aa"),
            student_id: "20240001".into(),
            password: "p@ss".into(),
            ruijie_quickauth_suffix: "@schoolyd".into(),
            ..Config::default()
        };
        assert_eq!(authenticate(&cfg), AuthOutcome::Success);
    }

    #[test]
    fn quickauth_uses_redirect_location_params() {
        let qa = serve_quickauth();
        let location = format!("{qa}/quickauth.do?wlanuserip=1.2.3.4&wlanacname=AC&vlan=7&mac=aa");
        let redirect = serve_redirect(&location);
        let cfg = Config {
            protocol: "ruijie_eportal".into(),
            ruijie_variant: "quickauth".into(),
            auth_url: qa,
            check_url: redirect,
            student_id: "20240001".into(),
            password: "p@ss".into(),
            ruijie_quickauth_suffix: "@schoolyd".into(),
            ..Config::default()
        };
        assert_eq!(authenticate(&cfg), AuthOutcome::Success);
    }

    #[test]
    fn quickauth_interprets_business_messages() {
        assert_eq!(
            interpret_quickauth(r#"{"message":"认证成功"}"#),
            AuthOutcome::Success
        );
        assert_eq!(
            interpret_quickauth(r#"{"message":"已认证通过"}"#),
            AuthOutcome::AlreadyOnline
        );
        assert!(matches!(
            interpret_quickauth(r#"{"message":"账号或密码不正确"}"#),
            AuthOutcome::Failed { .. }
        ));
        assert!(matches!(
            interpret_quickauth(r#"{"message":"检测到代理"}"#),
            AuthOutcome::Failed { .. }
        ));
        assert!(matches!(
            interpret_quickauth(r#"{"message":"请输入验证码"}"#),
            AuthOutcome::Failed { .. }
        ));
    }

    fn serve_redirect(location: &str) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let location = location.to_string();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut raw = [0u8; 4096];
                let _ = stream.read(&mut raw);
                let response = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        format!("http://{addr}")
    }

    fn serve_quickauth() -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut raw = [0u8; 4096];
                let count = stream.read(&mut raw).unwrap_or(0);
                let request = String::from_utf8_lossy(&raw[..count]);
                let first = request.lines().next().unwrap_or("");
                let ok = first.contains("/quickauth.do")
                    && first.contains("userid=20240001%40schoolyd")
                    && first.contains("passwd=p%40ss")
                    && first.contains("wlanuserip=1.2.3.4")
                    && first.contains("wlanacname=AC")
                    && first.contains("vlan=7")
                    && first.contains("mac=aa");
                let body = if ok {
                    r#"{"message":"认证成功"}"#
                } else {
                    r#"{"message":"bad request"}"#
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn plaintext_login_flow_uses_session_cookie_and_fields() {
        let base = serve_ruijie();
        let cfg = Config {
            protocol: "ruijie_eportal".into(),
            auth_url: format!("{base}/eportal/index.jsp?wlanuserip=1.2.3.4&mac=aa"),
            student_id: "20240001".into(),
            password: "p@ss".into(),
            ruijie_password_mode: "plain".into(),
            ..Config::default()
        };
        assert_eq!(authenticate(&cfg), AuthOutcome::Success);
    }

    #[test]
    fn auto_rejects_missing_public_key() {
        let base = serve_ruijie();
        let cfg = Config {
            protocol: "ruijie_eportal".into(),
            auth_url: format!("{base}/eportal/index.jsp?wlanuserip=1.2.3.4&mac=aa"),
            ruijie_password_mode: "auto".into(),
            ..Config::default()
        };
        assert!(
            matches!(authenticate(&cfg), AuthOutcome::Failed {msg} if msg.contains("publicKeyExponent"))
        );
        assert!(rsa_encrypt("abc", "1", "ffffffffffff").is_err());
    }

    fn serve_ruijie() -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut raw = Vec::new();
                let mut buffer = [0u8; 4096];
                let head_end = loop {
                    let Ok(count) = stream.read(&mut buffer) else {
                        break 0;
                    };
                    if count == 0 {
                        break 0;
                    }
                    raw.extend_from_slice(&buffer[..count]);
                    if let Some(position) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break position + 4;
                    }
                };
                if head_end == 0 {
                    continue;
                }
                let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
                let first = head.lines().next().unwrap_or("");
                let content_length = head
                    .lines()
                    .find_map(|line| {
                        let (key, value) = line.split_once(':')?;
                        key.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                while raw.len() < head_end + content_length {
                    let Ok(count) = stream.read(&mut buffer) else {
                        break;
                    };
                    if count == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buffer[..count]);
                }
                let body = String::from_utf8_lossy(&raw[head_end..]).to_string();
                let (headers, response_body) = if first.contains("index.jsp") {
                    (
                        "Set-Cookie: SID=abc; Path=/\r\n",
                        "<html>ok</html>".to_string(),
                    )
                } else if first.contains("method=pageInfo") {
                    (
                        "",
                        "{\"publicKeyExponent\":\"\",\"publicKeyModulus\":\"\"}".to_string(),
                    )
                } else if first.contains("method=login") {
                    let ok = body.contains("userId=20240001")
                        && body.contains("password=p%40ss")
                        && body.contains("passwordEncrypt=false")
                        && head.contains("Cookie: SID=abc");
                    (
                        "",
                        if ok {
                            "{\"result\":\"success\",\"userIndex\":\"x\"}".to_string()
                        } else {
                            "{\"result\":\"fail\",\"message\":\"bad body\"}".to_string()
                        },
                    )
                } else {
                    ("", "{}".to_string())
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                    response_body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn interprets_success_already_and_failure() {
        assert_eq!(
            interpret(r#"{"result":"success","userIndex":"secret"}"#),
            AuthOutcome::Success
        );
        assert_eq!(
            interpret(r#"{"result":"fail","message":"您已在线"}"#),
            AuthOutcome::AlreadyOnline
        );
        assert!(matches!(
            interpret(r#"{"result":"fail","message":"请输入验证码"}"#),
            AuthOutcome::Failed { .. }
        ));
    }
}
