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
use crate::sam_sso::{self, Clue};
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

pub(crate) struct Session {
    /// (origin, name, value)。Cookie 只发回设置它的源站，跨源跟随不带凭据。
    cookies: Vec<(String, String, String)>,
    options: HttpOptions,
}

impl Session {
    pub(crate) fn new(options: HttpOptions) -> Self {
        Self {
            cookies: Vec::new(),
            options,
        }
    }

    fn get(&mut self, url: &str) -> Result<Response, http::Error> {
        self.request(url, None, &[])
    }

    fn post(&mut self, url: &str, body: &str, referer: &str) -> Result<Response, http::Error> {
        self.request(url, Some(body), &[("Referer", referer)])
    }

    pub(crate) fn request(
        &mut self,
        url: &str,
        body: Option<&str>,
        extra: &[(&str, &str)],
    ) -> Result<Response, http::Error> {
        let origin =
            crate::web::origin(url).ok_or_else(|| http::Error::BadUrl("门户地址无效".into()))?;
        let cookie = self.cookie_header(&origin);
        let mut headers = extra.to_vec();
        if let Some(cookie) = cookie.as_deref() {
            headers.push(("Cookie", cookie));
        }
        let response = if let Some(body) = body {
            http::post_form_with(url, body, &headers, READ_TIMEOUT, &self.options)
        } else {
            http::get_with_headers(url, CONNECT_TIMEOUT, &headers, &self.options)
        };
        if let Ok(response) = &response {
            self.store_cookies(&origin, &response.headers);
        }
        response
    }

    fn cookie_header(&self, origin: &str) -> Option<String> {
        let matching: Vec<_> = self
            .cookies
            .iter()
            .filter(|(cookie_origin, _, _)| cookie_origin.eq_ignore_ascii_case(origin))
            .collect();
        if matching.is_empty() {
            return None;
        }
        Some(
            matching
                .iter()
                .map(|(_, name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }

    fn store_cookies(&mut self, origin: &str, headers: &[(String, String)]) {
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
            self.cookies.retain(|(existing_origin, existing, _)| {
                !(existing_origin.eq_ignore_ascii_case(origin) && existing == key)
            });
            if !value.is_empty() && self.cookies.len() < 16 {
                self.cookies
                    .push((origin.to_string(), key.to_string(), value.to_string()));
            }
        }
    }
}

/// 登录一次。按 `ruijie_variant` 分派 classic / quickauth / sam_sso。
pub fn authenticate(cfg: &Config) -> AuthOutcome {
    if cfg.ruijie_variant == "cuit_cas" {
        return crate::cuit_cas::authenticate(cfg);
    }
    if cfg.ruijie_sam_recognition() {
        return sam_sso::authenticate(cfg);
    }
    if quickauth_mode(cfg) {
        quickauth_authenticate(cfg)
    } else {
        classic_authenticate(cfg)
    }
}

fn quickauth_mode(cfg: &Config) -> bool {
    cfg.ruijie_variant == "quickauth"
        || (cfg.ruijie_variant == "auto"
            && http::parse_url(&cfg.auth_url).is_some_and(|(_, _, _, path)| {
                path.split('?')
                    .next()
                    .unwrap_or("")
                    .rsplit('/')
                    .next()
                    .is_some_and(|segment| segment.eq_ignore_ascii_case("quickauth.do"))
            }))
}

/// 经典 `InterFace.do`。`ruijie_password_mode` 支持：
/// auto/plain/rsa/rsa_mac/rsa_js/rsa_js_mac。
fn classic_authenticate(cfg: &Config) -> AuthOutcome {
    let mut session = Session::new(cfg.http_options());
    let portal = match discover_portal(cfg, &mut session) {
        Ok(PortalLookup::Portal(portal)) => portal,
        Ok(PortalLookup::Online) => return AuthOutcome::AlreadyOnline,
        Ok(PortalLookup::Sam(clue)) => return sam_sso::stopped_before_classic(&clue),
        Ok(PortalLookup::LegacySso) => return sam_sso::legacy_stopped_before_classic(),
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
            // 页面或它的重定向/iframe 指向 SAM/SSO 时，必须在取公钥和登录前停止。
            if let Some(clue) = sam_sso::inspect_page(
                &portal.index_url,
                response.header("location"),
                &response.body,
            ) {
                return sam_sso::stopped_before_classic(&clue);
            }
            let body = response.body.to_ascii_lowercase();
            if sam_sso::legacy_sso_marker(&body) {
                return sam_sso::legacy_stopped_before_classic();
            }
            if response
                .header("location")
                .is_some_and(sam_sso::legacy_sso_marker)
            {
                return sam_sso::legacy_stopped_before_classic();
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
    if crate::cuit_cas::online(&response) {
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
    let value = crate::auth::json_object(body);
    let message = value
        .as_ref()
        .and_then(|value| value.get("message").or_else(|| value.get("msg")))
        .and_then(Value::as_str)
        .unwrap_or(body)
        .to_string();
    let lower = message.to_ascii_lowercase();

    let result = value.as_ref().and_then(|v| v.get("result"));
    if result.is_some_and(success_result)
        || result.is_none() && message.trim().trim_end_matches(['。', '！', '!']) == "认证成功"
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
    if cfg.protocol != "ruijie_eportal" || quickauth_mode(cfg) || cfg.ruijie_variant == "cuit_cas" {
        return json!({"state":"not_classic"});
    }
    if cfg.ruijie_sam_recognition() {
        return json!({
            "state":"sam_sso",
            "detail":"当前配置为锐捷 SAM/SSO；Classic 服务读取不适用，一期不提交凭据"
        });
    }
    if let Err(reason) = crate::egress::check_ipv4(cfg) {
        return json!({"state":"no_ipv4", "detail":reason});
    }
    let mut session = Session::new(cfg.http_options());
    let url = if is_index_url(&cfg.auth_url) {
        cfg.auth_url.clone()
    } else {
        match find_login_index(cfg, &mut session) {
            Ok(IndexLookup::Index(url)) if is_index_url(&url) => url,
            Ok(IndexLookup::Online) => return json!({"state":"online"}),
            Ok(IndexLookup::Sam(clue)) => {
                return json!({
                    "state":"sam_sso",
                    "detail": sam_sso::describe_clue(&clue)
                })
            }
            Ok(IndexLookup::LegacySso) => {
                return json!({
                    "state":"sam_sso",
                    "detail":"检测到旧版统一身份/SSO 标记"
                })
            }
            _ => return json!({"state":"portal_unavailable"}),
        }
    };
    match session.get(&url) {
        Ok(response) => {
            let location = response.header("location");
            if let Some(clue) = sam_sso::inspect_page(&url, location, &response.body) {
                json!({"state":"sam_sso", "detail":sam_sso::describe_clue(&clue)})
            } else if sam_sso::legacy_sso_marker(&response.body)
                || location.is_some_and(sam_sso::legacy_sso_marker)
            {
                json!({"state":"sam_sso", "detail":"检测到旧版统一身份/SSO 标记"})
            } else if response.status == 200 {
                static_services(&response.body)
            } else {
                json!({"state":"portal_unavailable"})
            }
        }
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

enum IndexLookup {
    Index(String),
    Online,
    Sam(Clue),
    LegacySso,
}

enum PortalLookup {
    Portal(Portal),
    Online,
    Sam(Clue),
    LegacySso,
}

/// 触发拦截并提取 index.jsp 的 queryString；发现 SAM/SSO 时在提交前停止。
fn discover_portal(cfg: &Config, session: &mut Session) -> Result<PortalLookup, String> {
    // 用户直接给了 index.jsp?queryString 时，不再触发探测。
    if let Some(portal) = portal_from_url(&cfg.auth_url) {
        return Ok(PortalLookup::Portal(portal));
    }

    match find_login_index(cfg, session)? {
        IndexLookup::Index(url) => portal_from_url(&url)
            .map(PortalLookup::Portal)
            .ok_or_else(|| "门户 index.jsp 地址无法解析".to_string()),
        IndexLookup::Online => Ok(PortalLookup::Online),
        IndexLookup::Sam(clue) => Ok(PortalLookup::Sam(clue)),
        IndexLookup::LegacySso => Ok(PortalLookup::LegacySso),
    }
}

fn is_index_url(url: &str) -> bool {
    http::parse_url(url).is_some_and(|(_, _, _, path)| {
        path.split(['?', '#'])
            .next()
            .is_some_and(|p| p.to_ascii_lowercase().ends_with("/index.jsp"))
    })
}

fn find_login_index(cfg: &Config, session: &mut Session) -> Result<IndexLookup, String> {
    let response = session
        .get(&cfg.check_url)
        .map_err(|error| format!("触发门户失败：{error}"))?;
    if crate::cuit_cas::online(&response) {
        return Ok(IndexLookup::Online);
    }

    if let Some(location) = response.header("location") {
        if let Some(clue) = sam_sso::clue_from_redirect(&cfg.check_url, location) {
            return Ok(IndexLookup::Sam(clue));
        }
        if sam_sso::legacy_sso_marker(location) {
            return Ok(IndexLookup::LegacySso);
        }
        let resolved = crate::web::resolve_url(&cfg.check_url, location);
        if let Some(url) = resolved.as_deref().filter(|url| is_index_url(url)) {
            return Ok(IndexLookup::Index(url.to_string()));
        }
        // 重定向到普通门户落地页时只跟随一次，读取其中的 iframe 或 index.jsp。
        if let Some(resolved) = resolved {
            if let Ok(page) = session.get(&resolved) {
                if let Some(clue) =
                    sam_sso::inspect_page(&resolved, page.header("location"), &page.body)
                {
                    return Ok(IndexLookup::Sam(clue));
                }
                if sam_sso::legacy_sso_marker(&page.body)
                    || page
                        .header("location")
                        .is_some_and(sam_sso::legacy_sso_marker)
                {
                    return Ok(IndexLookup::LegacySso);
                }
                if let Some(location) = page.header("location") {
                    if let Some(url) =
                        crate::web::resolve_url(&resolved, location).filter(|url| is_index_url(url))
                    {
                        return Ok(IndexLookup::Index(url));
                    }
                }
                if let Some(url) = find_index_url(&page.body)
                    .map(|url| crate::web::resolve_url(&resolved, &url).unwrap_or(url))
                {
                    return Ok(IndexLookup::Index(url));
                }
            }
        }
    } else {
        if let Some(clue) = sam_sso::inspect_page(&cfg.check_url, None, &response.body) {
            return Ok(IndexLookup::Sam(clue));
        }
        if sam_sso::legacy_sso_marker(&response.body) {
            return Ok(IndexLookup::LegacySso);
        }
        if let Some(url) = find_index_url(&response.body)
            .map(|url| crate::web::resolve_url(&cfg.check_url, &url).unwrap_or(url))
        {
            return Ok(IndexLookup::Index(url));
        }
    }

    Err("未从门户拦截页提取到 index.jsp?queryString；请确认已连接校园网，或在认证地址中填写完整 index.jsp URL".into())
}

fn portal_from_url(url: &str) -> Option<Portal> {
    let (scheme, host, port, path) = http::parse_url(url)?;
    let (index, query) = path.split_once('?')?;
    if !index.to_ascii_lowercase().ends_with("/index.jsp") {
        return None;
    }
    let query = query.to_owned();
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
    let candidate = crate::web::html_unescape(&body[start..end]);
    // 只接受路径最后一段就是 index.jsp 的地址；查询值里的同名片段不算。
    let path = candidate.split(['?', '#']).next().unwrap_or("");
    path.rsplit('/')
        .next()
        .and_then(|last| last.split(';').next())
        .is_some_and(|last| last.eq_ignore_ascii_case("index.jsp"))
        .then_some(candidate)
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
    let value = crate::auth::json_object(&response.body)
        .ok_or_else(|| "pageInfo 响应不是 JSON".to_string())?;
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

fn success_result(result: &Value) -> bool {
    match result {
        Value::String(text) => matches!(
            text.trim().to_ascii_lowercase().as_str(),
            "success" | "ok" | "1" | "true"
        ),
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_i64() == Some(1),
        _ => false,
    }
}

fn interpret(body: &str) -> AuthOutcome {
    let Some(value) = crate::auth::json_object(body) else {
        return AuthOutcome::Failed {
            msg: "锐捷登录响应不是 JSON".into(),
        };
    };
    let result = value.get("result");
    let message = value
        .get("message")
        .and_then(Value::as_str)
        .or_else(|| value.get("msg").and_then(Value::as_str))
        .unwrap_or("")
        .to_string();

    if result.is_some_and(success_result)
        || result.is_none() && message.trim().eq_ignore_ascii_case("success")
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
            "锐捷门户未确认登录成功".into()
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
        assert!(find_index_url(
            "<script>location='http://10.0.0.1/portal?next=/eportal/index.jsp'</script>"
        )
        .is_none());
        assert!(find_index_url(
            "<script>location='http://10.0.0.1/eportal/index.jsp/extra'</script>"
        )
        .is_none());
        assert_eq!(
            find_index_url(
                "<script>location='http://10.0.0.1/eportal/index.jsp;jsessionid=x?wlanuserip=1'</script>"
            )
            .as_deref(),
            Some("http://10.0.0.1/eportal/index.jsp;jsessionid=x?wlanuserip=1")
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
        assert_eq!(interpret_quickauth(r#"{"result":1}"#), AuthOutcome::Success);
        assert!(!interpret_quickauth(r#"{"result":"fail","message":"未认证成功"}"#).is_ok());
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

    fn response(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn serve_sequence(responses: Vec<String>) -> (String, std::thread::JoinHandle<Vec<String>>) {
        use std::io::{Read, Write};
        use std::time::Instant;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let mut lines = Vec::new();
            let started = Instant::now();
            let mut served = 0usize;
            while started.elapsed() < Duration::from_secs(3) {
                if served >= responses.len() && started.elapsed() > Duration::from_millis(120) {
                    break;
                }
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut raw = [0u8; 4096];
                        let count = stream.read(&mut raw).unwrap_or(0);
                        let request = String::from_utf8_lossy(&raw[..count]).to_string();
                        lines.push(request.lines().next().unwrap_or("").to_string());
                        let reply = responses.get(served).cloned().unwrap_or_else(|| {
                            "HTTP/1.1 500 Unexpected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
                        });
                        served += 1;
                        let _ = stream.write_all(reply.as_bytes());
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            lines
        });
        (format!("http://{addr}"), worker)
    }

    #[test]
    fn get_sends_cookies_only_to_the_setting_origin() {
        use std::io::{BufRead, BufReader, Write};
        let listen = || std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let portal = listen();
        let identity = listen();
        let a = format!("http://{}/", portal.local_addr().unwrap());
        let b = format!("http://{}/", identity.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let mut sent = Vec::new();
            for (listener, headers) in [
                (&portal, "Set-Cookie: SID=example\r\n"),
                (&portal, ""),
                (&identity, ""),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let request: Vec<_> = BufReader::new(&stream)
                    .lines()
                    .map(Result::unwrap)
                    .take_while(|line| !line.is_empty())
                    .collect();
                sent.push(request.iter().any(|line| line == "Cookie: SID=example"));
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\n{headers}Content-Length: 0\r\n\r\n"
                )
                .unwrap();
            }
            sent
        });
        let mut session = Session::new(HttpOptions::default());
        for url in [&a, &a, &b] {
            session.get(url).unwrap();
        }
        assert_eq!(server.join().unwrap(), [false, true, false]);
    }

    #[test]
    fn reading_a_classic_index_with_an_identity_iframe_stops() {
        let (base, server) = serve_sequence(vec![response(
            "<iframe src='/sam-sso/login?ticket=private'></iframe>",
        )]);
        let cfg = Config {
            protocol: "ruijie_eportal".into(),
            auth_url: format!("{base}/eportal/index.jsp"),
            ..Config::default()
        };
        let result = read_services(&cfg);
        assert_eq!(result["state"], "sam_sso");
        assert!(!result.to_string().contains("private"));
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[test]
    fn explicit_sam_sso_identifies_identity_iframe_without_any_post() {
        let (base, server) = serve_sequence(vec![response(
            "<html><iframe src=\"/sam-sso/login?flowSessionId=private\"></iframe></html>",
        )]);
        let cfg = Config {
            protocol: "ruijie_eportal".into(),
            ruijie_variant: "sam_sso".into(),
            auth_url: format!("{base}/portal/entry/pc/authenticate"),
            student_id: "20240001".into(),
            password: "example-secret".into(),
            ..Config::default()
        };
        let outcome = authenticate(&cfg);
        let text = outcome.to_json().to_string();
        assert!(text.contains("sam_sso_identity_unverified"), "{text}");
        assert!(!text.contains("example-secret"));
        assert!(!text.contains("20240001"));
        assert!(!text.contains("flowSessionId"));
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("GET /portal/entry/pc/authenticate "));
        assert!(!requests.iter().any(|line| line.starts_with("POST ")));
    }

    #[test]
    fn auto_known_entry_uses_sam_branch_without_classic_requests() {
        let (base, server) = serve_sequence(vec![response("<html>entry page</html>")]);
        let cfg = Config {
            protocol: "ruijie_eportal".into(),
            ruijie_variant: "auto".into(),
            auth_url: format!("{base}/portal/entry/pc/authenticate"),
            student_id: "20240001".into(),
            password: "example-secret".into(),
            ..Config::default()
        };
        let outcome = authenticate(&cfg);
        let text = outcome.to_json().to_string();
        assert!(text.contains("sam_sso_entry_unconfirmed"), "{text}");
        assert!(!text.contains("example-secret"));
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("GET /portal/entry/pc/authenticate "));
        assert!(!requests.iter().any(|line| line.starts_with("POST ")));
    }

    #[test]
    fn auto_plain_base_stops_before_classic_on_sam_redirect() {
        let (base, server) = serve_sequence(vec![
            "HTTP/1.1 302 Found\r\nLocation: /sam-sso/login?flowSessionId=private\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
        ]);
        let cfg = Config {
            protocol: "ruijie_eportal".into(),
            ruijie_variant: "auto".into(),
            auth_url: format!("{base}/?next=quickauth.do"),
            check_url: format!("{base}/check"),
            student_id: "20240001".into(),
            password: "example-secret".into(),
            ..Config::default()
        };
        let outcome = authenticate(&cfg);
        let text = outcome.to_json().to_string();
        assert!(text.contains("sam_sso_stopped_before_classic"), "{text}");
        assert!(!text.contains("example-secret"));
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("GET /check "));
        assert!(!requests.iter().any(|line| line.starts_with("POST ")));
    }

    #[test]
    fn auto_plain_base_stops_before_classic_on_sam_iframe() {
        let (base, server) = serve_sequence(vec![response(
            "<html><iframe src=\"/cas-sso/login\"></iframe></html>",
        )]);
        let cfg = Config {
            protocol: "ruijie_eportal".into(),
            ruijie_variant: "auto".into(),
            auth_url: base.clone(),
            check_url: format!("{base}/check"),
            student_id: "20240001".into(),
            password: "example-secret".into(),
            ..Config::default()
        };
        let outcome = authenticate(&cfg);
        let text = outcome.to_json().to_string();
        assert!(text.contains("sam_sso_stopped_before_classic"), "{text}");
        assert!(!text.contains("example-secret"));
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("GET /check "));
        assert!(!requests.iter().any(|line| line.starts_with("POST ")));
    }

    #[test]
    fn auto_plain_base_follows_landing_page_iframe_before_classic() {
        let (base, server) = serve_sequence(vec![
            "HTTP/1.1 302 Found\r\nLocation: /portal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
            response("<html><iframe src=\"/sam-sso/login\"></iframe></html>"),
        ]);
        let cfg = Config {
            protocol: "ruijie_eportal".into(),
            ruijie_variant: "auto".into(),
            auth_url: base.clone(),
            check_url: format!("{base}/check"),
            student_id: "20240001".into(),
            password: "example-secret".into(),
            ..Config::default()
        };
        let outcome = authenticate(&cfg);
        let text = outcome.to_json().to_string();
        assert!(text.contains("sam_sso_stopped_before_classic"), "{text}");
        assert!(!text.contains("example-secret"));
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].starts_with("GET /check "));
        assert!(requests[1].starts_with("GET /portal "));
        assert!(!requests.iter().any(|line| line.starts_with("POST ")));
    }

    #[test]
    fn sam_service_read_is_dispatched_without_network_or_credentials() {
        let cfg = Config {
            protocol: "ruijie_eportal".into(),
            ruijie_variant: "sam_sso".into(),
            auth_url: "http://127.0.0.1:9/portal/entry/pc/authenticate".into(),
            password: "example-secret".into(),
            ..Config::default()
        };
        let result = read_services(&cfg);
        assert_eq!(result["state"], "sam_sso");
        assert!(!result.to_string().contains("example-secret"));
    }
    #[test]
    fn interprets_success_already_and_failure() {
        assert_eq!(interpret(r#"{"result":true}"#), AuthOutcome::Success);
        assert!(!interpret(r#"{"result":"fail","message":"unsuccessful"}"#).is_ok());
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
