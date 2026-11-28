//! 认证协议调度与 Dr.COM JSONP 实现。
//!
//! `authenticate_with_ac` 按配置将请求分派到各协议模块；本文件保留 Dr.COM JSONP
//! 和老通道表单的实现。Dr.COM JSONP 协议要点如下：
//! - 请求：GET `{base}/eportal/portal/login?callback=dr1005&login_method=1&...`
//! - `user_account` 的前缀与后缀由 `Config::account_value_for` 生成；模板可覆盖运营商默认后缀
//! - 响应：JSONP `dr1005({"result":1,"msg":"...","ret_code":0})`
//! - `result=1` 成功；`result=0` 且 `ret_code=2` 已在线（视为成功）；其余失败
//!
//! 相对上游的两处改动：候选 IP 的语义（见 [`candidate_ips`]），以及日志脱敏
//! （见 [`redact_password`]）。

use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::config::Config;
use crate::http;
use crate::ipdetect;
use crate::{log_info, log_warn};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    Success,
    AlreadyOnline,
    Failed { msg: String },
    NetworkError { msg: String },
}

impl AuthOutcome {
    pub fn is_ok(&self) -> bool {
        matches!(self, AuthOutcome::Success | AuthOutcome::AlreadyOnline)
    }

    pub fn to_json(&self) -> Value {
        match self {
            AuthOutcome::Success => json!({"kind": "success", "msg": ""}),
            AuthOutcome::AlreadyOnline => json!({"kind": "already_online", "msg": ""}),
            AuthOutcome::Failed { msg } => json!({"kind": "failed", "msg": msg}),
            AuthOutcome::NetworkError { msg } => json!({"kind": "network_error", "msg": msg}),
        }
    }

    pub fn describe(&self) -> String {
        match self {
            AuthOutcome::Success => "成功".into(),
            AuthOutcome::AlreadyOnline => "已在线".into(),
            AuthOutcome::Failed { msg } => format!("失败({msg})"),
            AuthOutcome::NetworkError { msg } => format!("网络错误({msg})"),
        }
    }
}

/// URL 百分号编码（RFC 3986 非保留字符外的全部转义）。
pub fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// 构造认证 URL。`ac` 为 (wlan_ac_ip, wlan_ac_name)，从 captive portal 重定向提取；未知传空。
pub fn build_login_url(cfg: &Config, ip: &str, callback: &str, ac: Option<(&str, &str)>) -> String {
    let account = cfg.account_value_for("eportal_jsonp");
    let (ac_ip, ac_name) = ac.unwrap_or(("", ""));
    let mac = resolve_mac(cfg, ip).unwrap_or_default();
    let ipv6 = resolve_ipv6(cfg).unwrap_or_default();
    let callback = if cfg.jsonp_callback.is_empty() {
        callback
    } else {
        &cfg.jsonp_callback
    };
    let v = match cfg.jsonp_v_mode.as_str() {
        "random" => ((SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos()
            % 9999)
            + 1)
        .to_string(),
        "timestamp" => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .to_string(),
        _ => cfg.jsonp_version.clone(),
    };
    let overrides = jsonp_params(&cfg.jsonp_extra).unwrap_or_default();
    let override_value = |key, default| {
        overrides
            .iter()
            .find(|(k, _)| *k == key)
            .map_or(default, |(_, v)| *v)
    };
    let controller = [
        ("wlan_ac_ip", override_value("wlan_ac_ip", ac_ip)),
        ("wlan_ac_name", override_value("wlan_ac_name", ac_name)),
    ];
    // Business-mode portals put these two fields ahead of jsVersion.
    let business = overrides.iter().any(|(k, _)| *k == "business_type");
    let is_business = |key: &str| business && matches!(key, "authex_enable" | "business_type");
    let defaults = [
        ("jsVersion", cfg.jsonp_js_version.as_str()),
        ("terminal_type", "1"),
        ("lang", "zh-cn"),
        ("v", v.as_str()),
        ("lang", "zh"),
    ];
    // 保留原始门户的字段顺序和两个 lang；显式覆盖时移除该键的所有默认值。
    let fields = defaults
        .into_iter()
        .filter(|(key, _)| !overrides.iter().any(|(custom, _)| custom == key));
    let ssid =
        (!cfg.wlan_user_ssid.is_empty()).then_some(("wlan_user_ssid", cfg.wlan_user_ssid.as_str()));
    let mut url = format!(
        "{}?callback={}&login_method=1&user_account={}&user_password={}\
         &wlan_user_ip={}&wlan_user_ipv6={}&wlan_user_mac={}",
        cfg.auth_url,
        urlencode(callback),
        urlencode(&account),
        urlencode(&cfg.password),
        urlencode(ip),
        urlencode(&ipv6),
        mac,
    );
    let extra = overrides.iter().copied();
    for (key, value) in controller
        .into_iter()
        .chain(extra.clone().filter(|(k, _)| is_business(k)))
        .chain(fields)
        .chain(ssid)
        .chain(
            extra.filter(|(k, _)| !matches!(*k, "wlan_ac_ip" | "wlan_ac_name") && !is_business(k)),
        )
    {
        url.push('&');
        url.push_str(key);
        url.push('=');
        url.push_str(&urlencode(value));
    }
    url
}

fn resolve_ipv6(cfg: &Config) -> Option<String> {
    if cfg.wlan_user_ipv6.eq_ignore_ascii_case("auto") {
        let (_, host, port, _) = http::parse_url(&cfg.auth_url)?;
        return ipdetect::source_ipv6_for(&host, port);
    }
    let value = cfg.wlan_user_ipv6.trim();
    if value.is_empty() {
        None
    } else {
        value
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .map(|v| v.to_string())
    }
}

fn bistu_is_online(body: &str) -> bool {
    json_object(body).and_then(|v| integer(v.get("result")?)) == Some(1)
}

pub fn normalize_mac(value: &str) -> Option<String> {
    let mac: String = value.chars().filter(|c| *c != ':' && *c != '-').collect();
    (mac.len() == 12 && mac.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| mac.to_ascii_lowercase())
}

fn resolve_mac(cfg: &Config, ip: &str) -> Option<String> {
    if cfg.wlan_user_mac == "auto" {
        // IP 所属的实际设备，避免误把 LAN MAC 或逻辑接口名当成上联设备。
        ipdetect::list_adapters()
            .into_iter()
            .find(|a| a.ip == ip)
            .and_then(|a| a.mac)
            .and_then(|mac| normalize_mac(&mac))
    } else {
        normalize_mac(&cfg.wlan_user_mac)
    }
}

/// 老通道扩展参数。凭据与 IP 不允许通过此入口覆盖。
pub fn legacy_params(value: &str) -> Result<Vec<(&str, &str)>, &'static str> {
    let mut fields = Vec::new();
    if value.is_empty() {
        return Ok(fields);
    }
    for field in value.split('&') {
        let (key, val) = field.split_once('=').ok_or("参数缺少等号")?;
        if !matches!(key, "R1" | "R2" | "R3" | "R6" | "para" | "v" | "ver")
            || fields.iter().any(|(k, _)| *k == key)
        {
            return Err("参数未知或重复");
        }
        fields.push((key, val));
    }
    Ok(fields)
}

/// JSONP 附加参数白名单。凭据、会话 IP/MAC 和 callback 由程序生成，不能被配置覆盖。
pub fn jsonp_params(value: &str) -> Result<Vec<(&str, &str)>, &'static str> {
    const ALLOWED: &[&str] = &[
        "wlan_vlan_id",
        "authex_enable",
        "business_type",
        "wlan_ac_ip",
        "wlan_ac_name",
        "terminal_type",
        "lang",
    ];
    let mut fields = Vec::new();
    if value.trim().is_empty() {
        return Ok(fields);
    }
    for field in value.split('&') {
        let (key, val) = field.split_once('=').ok_or("参数缺少等号")?;
        if !ALLOWED.contains(&key) || fields.iter().any(|(k, _)| *k == key) {
            return Err("参数未知或重复");
        }
        fields.push((key, val));
    }
    Ok(fields)
}

pub fn build_legacy_form(cfg: &Config) -> Result<String, &'static str> {
    let account = cfg.account_value_for("eportal_legacy");
    let mut body = format!(
        "DDDDD={}&upass={}",
        urlencode(&account),
        urlencode(&cfg.password)
    );
    for (key, value) in legacy_params(&cfg.legacy_params)? {
        body.push_str(&format!("&{}={}", urlencode(key), urlencode(value)));
    }
    body.push_str(&format!("&0MKKey={}", urlencode(&cfg.legacy_mkkey)));
    Ok(body)
}

pub fn interpret_legacy(resp: &http::Response) -> AuthOutcome {
    if !(200..400).contains(&resp.status) {
        return AuthOutcome::NetworkError {
            msg: format!("HTTP {}", resp.status),
        };
    }
    // 错误码优先；不把失败页里的成功页链接误认为认证成功。
    if let Some((_, rest)) = resp.body.split_once("Msg=") {
        let code: String = rest
            .trim_start_matches(['\'', '"', ' '])
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .take(8)
            .collect();
        return AuthOutcome::Failed {
            msg: if code.is_empty() {
                "老通道返回错误 Msg，需当前响应样本定标".into()
            } else {
                format!("老通道返回错误码 Msg={code}")
            },
        };
    }
    if resp.body.contains("Dr.COMWebLoginID_3.htm")
        || resp
            .header("Location")
            .is_some_and(|v| v.contains("Dr.COMWebLoginID_3.htm"))
    {
        return AuthOutcome::Success;
    }
    AuthOutcome::Failed {
        msg: "未识别老通道成功标记，需当前响应样本定标".into(),
    }
}

fn authenticate_legacy(cfg: &Config) -> AuthOutcome {
    let body = match build_legacy_form(cfg) {
        Ok(body) => body,
        Err(_) => {
            return AuthOutcome::Failed {
                msg: "老通道参数无效".into(),
            }
        }
    };
    let options = cfg.http_options();
    let page_url = cfg.login_page_url();
    let cookie = http::get_with(&page_url, Duration::from_secs(5), &options)
        .ok()
        .map(|resp| {
            resp.headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("Set-Cookie"))
                .filter_map(|(_, v)| v.split(';').next())
                .filter(|v| v.contains('='))
                .collect::<Vec<_>>()
                .join("; ")
        })
        .unwrap_or_default();
    let mut headers = vec![("Referer", page_url.as_str())];
    if !cookie.is_empty() {
        headers.push(("Cookie", cookie.as_str()));
    }
    log_info!("认证协议: eportal_legacy（POST，表单及 Cookie 不写入日志）");
    match http::post_form_with(
        &cfg.auth_url,
        &body,
        &headers,
        Duration::from_secs(10),
        &options,
    ) {
        Ok(resp) => interpret_legacy(&resp),
        Err(e) => AuthOutcome::NetworkError { msg: e.to_string() },
    }
}

/// 抹掉 URL 里 `user_password` 的值，供日志使用。
///
/// 上游把完整 URL（含明文密码）直接打进日志。在 Windows 桌面版上那只落在本机文件里；
/// 在路由器上它会进 syslog、被 `logread` 看到、被用户贴进 issue。所以这里必须脱敏。
pub fn redact_password(url: &str) -> String {
    const KEY: &str = "user_password=";
    let Some(start) = url.find(KEY) else {
        return url.to_string();
    };
    let val_start = start + KEY.len();
    let val_end = url[val_start..]
        .find('&')
        .map(|i| val_start + i)
        .unwrap_or(url.len());
    format!("{}***{}", &url[..val_start], &url[val_end..])
}

/// Parse a complete JSON object or a JSONP callback, without accepting fragments in HTML.
pub(crate) fn json_object(text: &str) -> Option<Value> {
    let text = text.trim().trim_start_matches('\u{feff}').trim();
    let text = text.strip_prefix("/**/").unwrap_or(text).trim_start();
    let data = if text.starts_with('{') {
        text
    } else {
        let call = text.strip_suffix(';').unwrap_or(text).trim_end();
        let (name, rest) = call.split_once('(')?;
        if name.trim().is_empty()
            || !name
                .trim()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_$.".contains(&b))
        {
            return None;
        }
        rest.strip_suffix(')')?
    };
    let value: Value = serde_json::from_str(data).ok()?;
    value.is_object().then_some(value)
}

fn integer(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str()?.trim().parse().ok())
}

fn parse_jsonp(text: &str) -> Option<(i64, Option<i64>, String)> {
    let v = json_object(text)?;
    let result = integer(v.get("result")?)?;
    let ret_code = v.get("ret_code").and_then(integer);
    let msg = v
        .get("msg")
        .and_then(|m| m.as_str())
        .unwrap_or("")
        .to_string();
    Some((result, ret_code, msg))
}

/// 根据 JSONP 响应判定认证结果。
pub fn interpret(jsonp: &str) -> AuthOutcome {
    let parsed = parse_jsonp(jsonp);
    if let Some((result, code, _)) = &parsed {
        log_info!(
            "Dr.COM 响应：result={result}，ret_code={}",
            code.map(|c| c.to_string())
                .unwrap_or_else(|| "未提供".into())
        );
    }
    match parsed {
        Some((1, _msg, _)) => AuthOutcome::Success,
        Some((0, Some(2), _msg)) => AuthOutcome::AlreadyOnline,
        Some((0, code, msg)) => AuthOutcome::Failed {
            msg: if msg.is_empty() {
                format!(
                    "门户拒绝认证（ret_code={}）",
                    code.map(|v| v.to_string()).unwrap_or_else(|| "未知".into())
                )
            } else {
                msg
            },
        },
        Some((code, _, _)) => AuthOutcome::Failed {
            msg: format!("未知 result={code}"),
        },
        None => AuthOutcome::Failed {
            msg: "未识别门户登录响应，缺少有效的 JSON 或 JSONP result 字段".into(),
        },
    }
}

/// 执行一次认证。
pub fn authenticate(cfg: &Config) -> AuthOutcome {
    authenticate_with_ac(cfg, None)
}

/// 带门户 AC 参数的认证（captive portal 检测到后调用）。
/// `ac` = (wlanacip, wlanacname, wlanuserip)。
pub fn authenticate_with_ac(cfg: &Config, ac: Option<(&str, &str, &str)>) -> AuthOutcome {
    let problems = cfg.validate();
    if !problems.is_empty() {
        return AuthOutcome::Failed {
            msg: problems.join("；"),
        };
    }
    if cfg.protocol == "feiyoung_wispr" {
        return crate::feiyoung_wispr::authenticate(cfg);
    }
    if cfg.protocol == "feiyoung_hbct" {
        // 一次性命令不保持后台心跳；守护进程通过 Session 保持适配器。
        return crate::session::Session::default().authenticate(cfg, ac);
    }
    if cfg.protocol == "eportal_legacy" {
        // 老通道按 TCP 源地址登记；不为不同候选 IP 重复发送同一表单。
        return authenticate_legacy(cfg);
    }
    if cfg.protocol == "srun" {
        return crate::srun::authenticate(cfg, &candidate_ips(cfg, ac.map(|(_, _, u)| u)));
    }
    if cfg.protocol == "ruijie_eportal" {
        return crate::ruijie::authenticate(cfg);
    }
    let (ac_ip, ac_name) = ac.map(|(i, n, _)| (i, n)).unwrap_or(("", ""));
    let portal_ip = ac.map(|(_, _, u)| u);

    let candidates = candidate_ips(cfg, portal_ip);
    if candidates.is_empty() {
        return AuthOutcome::NetworkError {
            msg: "未探测到可用于认证的本机 IP".into(),
        };
    }
    log_info!("认证候选 IP: {candidates:?}");

    let mut last: Option<AuthOutcome> = None;
    for (i, ip) in candidates.iter().enumerate() {
        let mut outcome = authenticate_with_ip(cfg, ip, (ac_ip, ac_name));
        if let AuthOutcome::Failed { msg } | AuthOutcome::NetworkError { msg } = &mut outcome {
            *msg = msg
                .replace(&cfg.password, "***")
                .replace(&urlencode(&cfg.password), "***");
        }
        log_info!(
            "候选 {}/{} IP {ip} 结果: {}",
            i + 1,
            candidates.len(),
            outcome.describe()
        );
        if outcome.is_ok() {
            return outcome; // 成功/已在线立即返回
        }
        last = Some(outcome);
    }
    last.unwrap_or_else(|| AuthOutcome::NetworkError {
        msg: "全部候选 IP 认证失败".into(),
    })
}

/// 按优先级收集候选 IP。
///
/// 上游是「枚举本机全部网卡按评分排序」—— 那台 PC 本身就是校园网客户端，合理。
/// 路由器上不行：`br-lan`、docker 网桥、Tailscale 的地址都会被拿去认证。所以这里改成：
///
/// 1. `fixed_ip` —— 用户显式指定，永远最高优先级
/// 2. **内核选出的、通往门户的源 IP** —— 路由器上这就是门户看到的那个地址，最权威
/// 3. 门户在重定向里报的会话 IP —— 交叉验证；多 WAN 或门户会话过期时可能才是对的
/// 4. 兜底：按接口名 / 网段打分枚举（[`ipdetect::detect_local_ip`]）
///
/// 顺序与上游不同（上游把门户报的 IP 放第一）。路由器上内核的答案总是最新的，
/// 而门户报的 IP 可能来自 DHCP 换址之前的旧会话，所以内核优先。
fn candidate_ips(cfg: &Config, portal_ip: Option<&str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();

    if let Some(f) = cfg.fixed_ip.as_deref() {
        push_unique(&mut out, f);
    }

    // 用门户地址做一次路由查找，问内核「从哪个地址出去」
    let kernel_ip = http::parse_url(&cfg.auth_url).and_then(|(_, host, port, _)| {
        let route_host = cfg.portal_resolve_ip.as_deref().unwrap_or(&host);
        ipdetect::source_ipv4_for(route_host, port)
    });
    if let Some(ip) = kernel_ip.as_deref() {
        push_unique(&mut out, ip);
    }

    if let Some(ip) = portal_ip {
        push_unique(&mut out, ip);
    }

    if let Some(ip) = ipdetect::detect_local_ip(cfg.wan_iface.as_deref()) {
        push_unique(&mut out, &ip);
    }

    // 两者不一致值得记一条：多半是 DHCP 刚换过地址，或存在多 WAN。
    // 没有这条日志的话，认证失败时很难判断到底该信谁。
    if let (Some(k), Some(p)) = (kernel_ip.as_deref(), portal_ip) {
        let p = p.trim();
        if !p.is_empty() && k != p {
            log_warn!(
                "源 IP 与门户报告的会话 IP 不一致：内核={k} 门户={p}（DHCP 刚变更或多 WAN？）"
            );
        }
    }

    out
}

fn push_unique(out: &mut Vec<String>, ip: &str) {
    let ip = ip.trim();
    if !ip.is_empty() && !out.iter().any(|x| x == ip) {
        out.push(ip.to_string());
    }
}

#[derive(Default)]
struct LoginPage {
    cookies: crate::web::CookieJar,
    page: Option<url::Url>,
}

impl LoginPage {
    fn get(
        &mut self,
        cfg: &Config,
        url: &str,
        timeout: Duration,
    ) -> Result<http::Response, http::Error> {
        let (scheme, host, _, path) =
            http::parse_url(url).ok_or_else(|| http::Error::BadUrl("登录地址无效".into()))?;
        let cookie = self.cookies.header(scheme, &host, &path);
        let reference = self.page.as_ref().and_then(|page| {
            let target = url::Url::parse(url).ok()?;
            if page.scheme() == "https" && target.scheme() == "http" {
                return None;
            }
            if page.origin() == target.origin() {
                Some(page.as_str().to_owned())
            } else {
                Some(format!("{}/", page.origin().ascii_serialization()))
            }
        });
        let mut headers = Vec::new();
        for (key, value) in [
            ("Cookie", cookie.as_str()),
            ("Referer", reference.as_deref().unwrap_or("")),
            ("User-Agent", cfg.jsonp_user_agent.as_str()),
            ("Accept-Language", cfg.jsonp_accept_language.as_str()),
        ] {
            if !value.is_empty() {
                headers.push((key, value));
            }
        }
        http::get_with_headers(url, timeout, &headers, &cfg.http_options())
    }

    fn visit(&mut self, cfg: &Config, timeout: Duration) {
        let address = cfg.login_page_url();
        // A configured page is the referring document, including when a separate
        // preflight GET is unavailable. Never forward a fragment or URL userinfo.
        if let (Ok(response), Some((_, host, _, path))) =
            (self.get(cfg, &address, timeout), http::parse_url(&address))
        {
            if let Err(reason) = self.cookies.receive(&host, &path, &response) {
                log_warn!("登录页 Cookie 处理提示：{reason}");
            }
        }
        self.page = url::Url::parse(&address)
            .ok()
            .filter(|u| u.username().is_empty() && u.password().is_none());
        if let Some(page) = &mut self.page {
            page.set_fragment(None);
        }
    }
}

fn authenticate_with_ip(cfg: &Config, ip: &str, ac: (&str, &str)) -> AuthOutcome {
    /// 连门户通常是内网一跳，5s 足够
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
    /// 门户偶有慢响应，读放宽到 10s
    const READ_TIMEOUT: Duration = Duration::from_secs(10);

    if resolve_mac(cfg, ip).is_none() {
        return AuthOutcome::Failed {
            msg: "无法找到认证 IP 所属设备的 MAC，请确认上联 IP 或填写实际 MAC".into(),
        };
    }

    let options = cfg.http_options();

    if let Some(status_url) = cfg.status_url() {
        if let Ok(resp) = http::get_with(&status_url, CONNECT_TIMEOUT, &options) {
            if (200..300).contains(&resp.status) && bistu_is_online(&resp.body) {
                if crate::netcheck::check(&cfg.check_url, CONNECT_TIMEOUT)
                    == crate::netcheck::NetStatus::Connected
                {
                    log_info!("状态查询及出口检测确认已在线");
                    return AuthOutcome::AlreadyOnline;
                }
                log_info!("门户状态仍显示在线，但出口未通，继续登录");
            }
        }
    }

    let mut page = LoginPage::default();
    page.visit(cfg, CONNECT_TIMEOUT);
    let url = build_login_url(cfg, ip, &cfg.jsonp_callback, Some(ac));
    log_info!("认证请求: {}", crate::web::public_url(&url));

    match page.get(cfg, &url, READ_TIMEOUT) {
        Ok(resp) => interpret_login_response(resp),
        Err(error) => {
            if let Some(outcome) = try_http_fallback(cfg, ip, ac, &mut page, &error) {
                return outcome;
            }
            AuthOutcome::NetworkError {
                msg: error.to_string(),
            }
        }
    }
}

fn interpret_login_response(resp: http::Response) -> AuthOutcome {
    log_info!("登录请求返回 HTTP {}", resp.status);
    if !(200..300).contains(&resp.status) {
        return AuthOutcome::NetworkError {
            msg: format!("登录请求返回 HTTP {}", resp.status),
        };
    }
    interpret(&resp.body)
}

/// 仅 ePortal JSONP、仅连接类失败、且用户显式开启时才回退到 HTTP:801。
/// 证书错误和 TLS 未编译不降级。
fn try_http_fallback(
    cfg: &Config,
    ip: &str,
    ac: (&str, &str),
    page: &mut LoginPage,
    error: &http::Error,
) -> Option<AuthOutcome> {
    if !cfg.allow_http_fallback || cfg.protocol != "eportal_jsonp" {
        return None;
    }
    if matches!(
        error,
        http::Error::Tls(_) | http::Error::TlsNotBuilt | http::Error::BadUrl(_)
    ) {
        return None;
    }
    let (_, host, _, path) = http::parse_url(&cfg.auth_url)?;
    if !cfg.auth_url.starts_with("https://") {
        return None;
    }
    let fallback_url = format!("http://{host}:801{path}");
    log_warn!("HTTPS 连接失败，按配置回退到 HTTP:801（明文，仅本次）：{fallback_url}");
    let mut fallback_cfg = cfg.clone();
    fallback_cfg.auth_url = fallback_url;
    let login_url = build_login_url(&fallback_cfg, ip, &fallback_cfg.jsonp_callback, Some(ac));
    match page.get(&fallback_cfg, &login_url, Duration::from_secs(10)) {
        Ok(resp) => Some(interpret_login_response(resp)),
        Err(fallback_error) => {
            log_warn!("HTTP 回退也失败: {fallback_error}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Operator;

    fn cfg() -> Config {
        Config {
            auth_url: "http://10.0.0.1:801/eportal/portal/login".into(),
            student_id: "12345678".into(),
            operator: Operator::Unicom,
            password: "TestPass123".into(),
            ..Config::default()
        }
    }

    #[test]
    fn url_encode_account() {
        assert_eq!(urlencode(",0,12345678@unicom"), "%2C0%2C12345678%40unicom");
        assert_eq!(urlencode("pw/1+2"), "pw%2F1%2B2");
    }

    #[test]
    fn urlencode_edge_empty_and_special() {
        assert_eq!(urlencode(""), "");
        assert_eq!(urlencode("=&%#+"), "%3D%26%25%23%2B");
        assert_eq!(urlencode("中文"), "%E4%B8%AD%E6%96%87");
        assert_eq!(urlencode("a b"), "a%20b");
        assert_eq!(urlencode("-_.~"), "-_.~"); // 非保留字符
    }

    #[test]
    fn login_url_shape() {
        let url = build_login_url(&cfg(), "10.20.30.40", "dr1005", None);
        assert!(url.starts_with("http://10.0.0.1:801/eportal/portal/login?callback=dr1005&"));
        assert!(url.contains("user_account=%2C0%2C12345678%40unicom"));
        assert!(url.contains("user_password=TestPass123"));
        assert!(url.contains("wlan_user_ip=10.20.30.40"));
        assert!(url.contains("jsVersion=4.1.3"));
    }

    #[test]
    fn jsonp_login_uses_custom_account_affixes() {
        let mut c = cfg();
        c.account_prefix_mode = "custom".into();
        c.account_prefix = ",b,".into();
        c.account_suffix_mode = "custom".into();
        c.account_suffix = "@isp.example".into();
        let url = build_login_url(&c, "10.20.30.40", "dr1005", None);
        assert!(url.contains("user_account=%2Cb%2C12345678%40isp.example"));
    }

    #[test]
    fn bistu_jsonp_uses_portal_operator_suffix_mapping() {
        let mut c = cfg();
        c.portal_preset = "bistu".into();
        let url = build_login_url(&c, "10.20.30.40", "dr1004", None);
        assert!(url.contains("user_account=%2C0%2C12345678%40lt"));
    }

    #[test]
    fn interpret_success() {
        let o = interpret(r#"dr1005({"result":1,"msg":"Portal协议认证成功！"});"#);
        assert_eq!(o, AuthOutcome::Success);
    }

    #[test]
    fn bistu_status_requires_success_result() {
        assert!(bistu_is_online(r#"{"result":1,"v4ip":"10.0.0.2"}"#));
        assert!(bistu_is_online(r#"dr1001({"result":1});"#));
        assert!(!bistu_is_online(r#"{"result":0}"#));
        assert!(!bistu_is_online("not json"));
    }

    #[test]
    fn interpret_already_online() {
        let o =
            interpret(r#"dr1005({"result":0,"msg":"IP: 10.20.30.41 已经在线！","ret_code":2});"#);
        assert_eq!(o, AuthOutcome::AlreadyOnline);
    }

    #[test]
    fn interpret_ac_fail() {
        let o = interpret(r#"dr1005({"result":0,"msg":"AC认证失败","ret_code":1});"#);
        assert_eq!(
            o,
            AuthOutcome::Failed {
                msg: "AC认证失败".into()
            }
        );
    }

    #[test]
    fn interpret_garbage() {
        assert!(matches!(interpret("not jsonp"), AuthOutcome::Failed { .. }));
    }

    #[test]
    fn numeric_strings_plain_json_and_jsonp_are_supported() {
        assert_eq!(
            interpret(r#"dr1005({"result":"1","msg":"ok"});"#),
            AuthOutcome::Success
        );
        assert_eq!(
            interpret("\u{feff} {\"result\":\"0\",\"ret_code\":\"2\"}"),
            AuthOutcome::AlreadyOnline
        );
        assert!(matches!(
            interpret(r#"<script>cb({"result":1})</script>"#),
            AuthOutcome::Failed { .. }
        ));
    }

    #[test]
    fn parse_jsonp_msg_with_brackets() {
        // msg 内含括号：rfind(')') 应正确取到最外层
        let o = interpret(r#"dr1005({"result":0,"msg":"失败(原因:AC(x))","ret_code":1});"#);
        assert_eq!(
            o,
            AuthOutcome::Failed {
                msg: "失败(原因:AC(x))".into()
            }
        );
    }

    #[test]
    fn interpret_unknown_result_code() {
        let o = interpret(r#"dr1005({"result":3,"msg":"奇怪"});"#);
        assert!(matches!(o, AuthOutcome::Failed { .. }));
    }

    #[test]
    fn parse_jsonp_no_parens() {
        assert!(matches!(interpret("dr1005"), AuthOutcome::Failed { .. }));
    }

    #[test]
    fn outcome_describe_covers_all() {
        assert_eq!(AuthOutcome::Success.describe(), "成功");
        assert_eq!(AuthOutcome::AlreadyOnline.describe(), "已在线");
        assert!(AuthOutcome::Success.is_ok());
        assert!(!AuthOutcome::Failed { msg: "x".into() }.is_ok());
    }

    // --- 脱敏 ---

    #[test]
    fn redact_hides_password() {
        let url = build_login_url(&cfg(), "10.20.30.40", "dr1005", None);
        let safe = redact_password(&url);
        assert!(!safe.contains("TestPass123"), "密码不该出现在日志里");
        assert!(safe.contains("user_password=***"));
        // 其余部分必须原样保留，否则日志就没用了
        assert!(safe.contains("wlan_user_ip=10.20.30.40"));
        assert!(safe.contains("user_account=%2C0%2C12345678%40unicom"));
    }

    #[test]
    fn redact_password_in_middle_and_at_end() {
        assert_eq!(
            redact_password("http://x/?a=1&user_password=pw&b=2"),
            "http://x/?a=1&user_password=***&b=2"
        );
        assert_eq!(
            redact_password("http://x/?user_password=pw"),
            "http://x/?user_password=***"
        );
    }

    #[test]
    fn redact_no_password_is_noop() {
        assert_eq!(redact_password("http://x/?a=1"), "http://x/?a=1");
    }

    #[test]
    fn redact_handles_urlencoded_password() {
        // 密码含特殊字符时会被编码，脱敏按 `&` 边界切，仍应整体抹掉
        let mut c = cfg();
        c.password = "p&w=1".into();
        let url = build_login_url(&c, "10.20.30.40", "dr1005", None);
        let safe = redact_password(&url);
        assert!(!safe.contains("p%26w%3D1"));
        assert!(safe.contains("user_password=***&wlan_user_ip="));
    }

    // --- 候选 IP 顺序 ---

    #[test]
    fn fixed_ip_comes_first() {
        let mut c = cfg();
        c.fixed_ip = Some("10.9.9.9".into());
        let got = candidate_ips(&c, Some("10.8.8.8"));
        assert_eq!(got[0], "10.9.9.9");
    }

    #[test]
    fn portal_ip_is_a_candidate() {
        let mut c = cfg();
        c.fixed_ip = None;
        let got = candidate_ips(&c, Some("10.8.8.8"));
        assert!(got.contains(&"10.8.8.8".to_string()));
    }

    #[test]
    fn candidates_are_deduplicated() {
        let mut c = cfg();
        c.fixed_ip = Some("10.8.8.8".into());
        let got = candidate_ips(&c, Some("10.8.8.8"));
        assert_eq!(got.iter().filter(|x| *x == "10.8.8.8").count(), 1);
    }

    #[test]
    fn blank_portal_ip_ignored() {
        let mut c = cfg();
        c.fixed_ip = None;
        let got = candidate_ips(&c, Some("   "));
        assert!(!got.iter().any(|x| x.trim().is_empty()));
    }

    #[test]
    fn http_fallback_does_not_handle_tls_or_bad_url() {
        let mut cfg = Config {
            auth_url: "https://portal.example/eportal/portal/login".into(),
            allow_http_fallback: true,
            ..Config::default()
        };
        let mut page = LoginPage::default();
        assert!(try_http_fallback(
            &cfg,
            "10.0.0.1",
            ("", ""),
            &mut page,
            &http::Error::Tls("bad ca".into())
        )
        .is_none());
        assert!(try_http_fallback(
            &cfg,
            "10.0.0.1",
            ("", ""),
            &mut page,
            &http::Error::BadUrl("bad".into())
        )
        .is_none());
        cfg.allow_http_fallback = false;
        assert!(try_http_fallback(
            &cfg,
            "10.0.0.1",
            ("", ""),
            &mut page,
            &http::Error::Connect("down".into())
        )
        .is_none());
    }

    #[test]
    fn candidates_never_empty_when_fixed_ip_set() {
        // 即使门户地址无法解析、枚举也拿不到地址，fixed_ip 也必须在
        let mut c = cfg();
        c.auth_url = "http://this-host-does-not-exist.invalid/eportal/portal/login".into();
        c.fixed_ip = Some("10.1.2.3".into());
        let got = candidate_ips(&c, None);
        assert!(got.contains(&"10.1.2.3".to_string()));
    }

    #[test]
    fn jsonp_custom_mac_ssid_and_versions_are_encoded() {
        let mut c = cfg();
        c.wlan_user_mac = "AA:BB:CC:DD:EE:FF".into();
        c.wlan_user_ssid = "BISTU Wi-Fi&测试".into();
        c.jsonp_js_version = "4.2.1".into();
        c.jsonp_version = "1907".into();
        c.wlan_user_ipv6 = "2001:db8::1234".into();
        let url = build_login_url(&c, "10.20.30.40", "dr1005", None);
        assert!(url.contains("wlan_user_mac=aabbccddeeff"));
        assert!(url.contains("wlan_user_ssid=BISTU%20Wi-Fi%26%E6%B5%8B%E8%AF%95"));
        assert!(url.contains("jsVersion=4.2.1"));
        assert!(url.contains("wlan_user_ipv6=2001%3Adb8%3A%3A1234"));
        assert!(url.contains("&v=1907&"));
        assert!(!build_login_url(&cfg(), "10.20.30.40", "dr1005", None).contains("wlan_user_ssid"));
        assert_eq!(normalize_mac("oops"), None);
        c.wlan_user_mac = "auto".into();
        assert_eq!(
            resolve_mac(&c, "198.18.255.254"),
            None,
            "不能回退到其他设备 MAC"
        );
    }

    #[test]
    fn jsonp_bistu_extra_parameters_are_encoded_and_reserved_keys_rejected() {
        let mut c = cfg();
        c.jsonp_callback = "dr1004".into();
        c.jsonp_js_version = "4.2.1".into();
        c.jsonp_version = "1907".into();
        c.jsonp_extra = "wlan_vlan_id=0&authex_enable=undefined".into();
        let url = build_login_url(&c, "10.20.30.40", "ignored", None);
        assert!(url.contains("callback=dr1004"));
        assert!(url.contains("jsVersion=4.2.1"));
        assert!(url.contains(
            "&terminal_type=1&lang=zh-cn&v=1907&lang=zh&wlan_vlan_id=0&authex_enable=undefined"
        ));
        assert!(jsonp_params("user_password=x").is_err());
        assert!(jsonp_params("wlan_vlan_id=0&wlan_vlan_id=1").is_err());
        assert!(jsonp_params("wlan_vlan_id").is_err());
        assert_eq!(
            jsonp_params("wlan_vlan_id=0&authex_enable=undefined")
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn jsonp_overrides_replace_all_default_values_and_encode_once() {
        let mut c = cfg();
        c.jsonp_extra = "wlan_ac_ip=&wlan_ac_name=校区 A+1&terminal_type=2&lang=en".into();
        let url = build_login_url(&c, "10.20.30.40", "cb", Some(("10.0.0.1", "original")));
        let query = url.split_once('?').unwrap().1;
        for (key, expected) in [
            ("wlan_ac_ip", ""),
            ("wlan_ac_name", "%E6%A0%A1%E5%8C%BA%20A%2B1"),
            ("terminal_type", "2"),
            ("lang", "en"),
        ] {
            let values: Vec<_> = query
                .split('&')
                .filter_map(|p| p.split_once('='))
                .filter(|(k, _)| *k == key)
                .map(|(_, v)| v)
                .collect();
            assert_eq!(values, [expected], "{key}");
        }
    }

    #[test]
    fn jsonp_v_modes_generate_expected_values() {
        let mut c = cfg();
        c.jsonp_v_mode = "random".into();
        let random = build_login_url(&c, "10.20.30.40", "dr1005", None);
        c.jsonp_v_mode = "timestamp".into();
        let timestamp = build_login_url(&c, "10.20.30.40", "dr1005", None);
        assert!(
            random
                .split("&v=")
                .nth(1)
                .unwrap()
                .split('&')
                .next()
                .unwrap()
                .parse::<u32>()
                .unwrap()
                >= 1
        );
        assert!(
            timestamp
                .split("&v=")
                .nth(1)
                .unwrap()
                .split('&')
                .next()
                .unwrap()
                .len()
                >= 10
        );
    }

    #[test]
    fn legacy_form_encodes_credentials_without_jsonp_prefix() {
        let mut c = cfg();
        c.password = "p&=+中文".into();
        c.legacy_mkkey = "key+1".into();
        c.legacy_params = "R1=0&R6=0&para=00&ver=1.3.5&v=42".into();
        assert_eq!(build_legacy_form(&c).unwrap(),
            "DDDDD=12345678%40unicom&upass=p%26%3D%2B%E4%B8%AD%E6%96%87&R1=0&R6=0&para=00&ver=1.3.5&v=42&0MKKey=key%2B1");
        assert!(legacy_params("DDDDD=someone").is_err());
        assert!(legacy_params("R1=0&R1=1").is_err());
        assert!(legacy_params("R1").is_err());
    }

    #[test]
    fn legacy_form_supports_explicit_custom_account_prefix() {
        let mut c = cfg();
        c.account_prefix_mode = "custom".into();
        c.account_prefix = ",legacy,".into();
        c.account_suffix_mode = "none".into();
        assert!(build_legacy_form(&c)
            .unwrap()
            .starts_with("DDDDD=%2Clegacy%2C12345678&"));
    }

    #[test]
    fn legacy_response_requires_evidence_and_prioritizes_failure() {
        let mut resp = http::Response {
            status: 200,
            headers: vec![],
            body: "Dr.COMWebLoginID_3.htm".into(),
        };
        assert_eq!(interpret_legacy(&resp), AuthOutcome::Success);
        resp.body = "Msg=14; link=Dr.COMWebLoginID_3.htm".into();
        assert_eq!(
            interpret_legacy(&resp),
            AuthOutcome::Failed {
                msg: "老通道返回错误码 Msg=14".into()
            }
        );
        resp.body = "<html>unknown</html>".into();
        assert!(!interpret_legacy(&resp).is_ok());
        resp.status = 302;
        resp.headers = vec![("Location".into(), "/Dr.COMWebLoginID_3.htm".into())];
        assert_eq!(interpret_legacy(&resp), AuthOutcome::Success);
        resp.status = 500;
        assert!(matches!(
            interpret_legacy(&resp),
            AuthOutcome::NetworkError { .. }
        ));
    }

    #[test]
    fn unsupported_protocol_or_missing_key_never_attempts_login() {
        let mut c = cfg();
        c.protocol = "unknown".into();
        assert!(
            matches!(authenticate(&c), AuthOutcome::Failed { msg } if msg.contains("protocol"))
        );
        c.protocol = "eportal_legacy".into();
        c.auth_url = "http://127.0.0.1/eportal/?c=ACSetting&a=Login".into();
        assert!(matches!(authenticate(&c), AuthOutcome::Failed { msg } if msg.contains("0MKKey")));
    }

    #[test]
    fn legacy_login_preserves_session_and_sends_actual_post_form() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for reply in [
                "HTTP/1.1 200 OK\r\nSet-Cookie: PHPSESSID=session123; Path=/; HttpOnly\r\nContent-Length: 0\r\n\r\n",
                "HTTP/1.1 302 Found\r\nLocation: /Dr.COMWebLoginID_3.htm\r\nContent-Length: 0\r\n\r\n",
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut bytes = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    let n = stream.read(&mut buf).unwrap();
                    assert!(n > 0);
                    bytes.extend_from_slice(&buf[..n]);
                    if let Some(pos) = bytes.windows(4).position(|s| s == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&bytes[..pos]);
                        let length: usize = head.lines().find_map(|line| line.strip_prefix("Content-Length: "))
                            .and_then(|v| v.parse().ok()).unwrap_or(0);
                        if bytes.len() >= pos + 4 + length { break; }
                    }
                }
                requests.push(String::from_utf8(bytes).unwrap());
                stream.write_all(reply.as_bytes()).unwrap();
            }
            requests
        });
        let mut c = cfg();
        c.protocol = "eportal_legacy".into();
        c.auth_url = format!("http://127.0.0.1:{port}/eportal/?c=ACSetting&a=Login");
        c.legacy_mkkey = "fixture-key".into();
        c.password = "p&=+中文".into();
        assert_eq!(authenticate(&c), AuthOutcome::Success);
        let requests = server.join().unwrap();
        assert!(requests[0].starts_with("GET / HTTP/1.1"));
        assert!(requests[1].starts_with("POST /eportal/?c=ACSetting&a=Login HTTP/1.1"));
        assert!(requests[1].contains(&format!("Host: 127.0.0.1:{port}\r\n")));
        assert!(requests[1].contains("Cookie: PHPSESSID=session123\r\n"));
        assert!(!requests[1].contains("HttpOnly"));
        assert!(requests[1].contains("Content-Type: application/x-www-form-urlencoded\r\n"));
        assert!(requests[1].ends_with(&build_legacy_form(&c).unwrap()));
    }
}
