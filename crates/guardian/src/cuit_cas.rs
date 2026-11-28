//! 成都信息工程大学公开 SAM/CAS 报文。在显式选择此变种时才提交一次凭据。
use aes::cipher::{BlockEncrypt, KeyInit};
use base64::{engine::general_purpose::STANDARD, Engine};
use scraper::{ElementRef, Html};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::{form_urlencoded, Url};

use crate::auth::AuthOutcome;
use crate::http::{self, Response};
use crate::ruijie::Session;
use crate::{ipdetect, Config};

type Step<T> = Result<T, &'static str>;
const ENTRY: &str = "成都 CAS 未取得有效的门户会话";
const ORIGIN: &str = "成都 CAS 跳转离开配置的门户源站，已停止";
const PAGE: &str = "成都 CAS 身份页结构不匹配或需要额外交互，未提交凭据";
const EXPIRED: &str = "成都 CAS 会话已失效，本轮已结束";
const IO: &str = "成都 CAS 门户请求失败";
const SERVICES: &str = "成都 CAS 身份已通过，服务列表尚未确认";
const RELEASE: &str = "成都 CAS 身份已通过，尚未检测到网络放行";

pub fn fixed_entry(raw: &str) -> bool {
    http::parse_url(raw).is_some()
        && !raw.contains(['?', '#', ';', '%', '\\'])
        && Url::parse(raw)
            .is_ok_and(|u| matches!(u.path(), "/" | "/entry" | "/portal/entry/pc/authenticate"))
}

fn trusted(base: &Url, reference: &Url, target: &str) -> Step<Url> {
    let next = reference.join(target).map_err(|_| ORIGIN)?;
    if next.origin() != base.origin() || !next.username().is_empty() || next.password().is_some() {
        return Err(ORIGIN);
    }
    Ok(next)
}

fn param(url: &Url, key: &str) -> Option<String> {
    let mut values = url.query_pairs().filter(|(k, _)| k == key);
    let (_, v) = values.next()?;
    (!v.is_empty() && v.len() <= 2048 && values.next().is_none()).then(|| v.into_owned())
}

// The default check URL returns literal Microsoft Connect Test. An intercepted
// 200 login page must never count as network release.
pub(crate) fn online(response: &Response) -> bool {
    response.status == 204
        || (response.status == 200 && response.body.trim() == "Microsoft Connect Test")
}

fn check(cfg: &Config) -> Step<Response> {
    http::get(&cfg.check_url, Duration::from_secs(5)).map_err(|_| "成都 CAS 连通性检测失败")
}

fn session_page(session: &mut Session, base: &Url, mut next: Url) -> Step<Url> {
    let mut visited = HashSet::new();
    let mut previous = base.clone();
    for _ in 0..8 {
        next.set_fragment(None);
        if !visited.insert(next.clone()) {
            return Err("成都 CAS 入口跳转出现循环");
        }
        let response = session
            .request(
                next.as_str(),
                None,
                &[("Referer", previous.as_str()), ("isPortal", "true")],
            )
            .map_err(|_| IO)?;
        if response.status == 200
            && next.path() == "/portal/portal-main"
            && param(&next, "sessionId").is_some()
        {
            return Ok(next);
        }
        if !matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            return Err(ENTRY);
        }
        previous = next;
        next = trusted(base, &previous, response.header("location").ok_or(ENTRY)?)?;
    }
    Err("成都 CAS 入口跳转次数达到上限")
}

fn encrypt(key: &[u8], input: &[u8]) -> Step<String> {
    let cipher = aes::Aes128::new_from_slice(key).map_err(|_| PAGE)?;
    let mut data = input.to_vec();
    let padding = 16 - data.len() % 16;
    data.resize(data.len() + padding, padding as u8);
    for block in data.chunks_exact_mut(16) {
        cipher.encrypt_block(block.into());
    }
    Ok(STANDARD.encode(data))
}

fn fields(html: &str, page: &Url) -> Step<(String, String)> {
    if html.len() > 256 * 1024 {
        return Err(PAGE);
    }
    let doc = Html::parse_document(html);
    let (mut key, mut execution) = (None, None);
    for el in doc.tree.nodes().filter_map(ElementRef::wrap) {
        if el.value().name() == "form" {
            if let Some(action) = el.attr("action") {
                let target = trusted(page, page, action)?;
                if target.path() != page.path() {
                    return Err(PAGE);
                }
            }
        }
        if matches!(el.value().name(), "select" | "input" | "textarea") {
            let name = el.attr("name").unwrap_or("");
            let hidden = el
                .attr("type")
                .is_some_and(|t| t.eq_ignore_ascii_case("hidden"));
            if !hidden
                && (el.attr("required").is_some() && !matches!(name, "username" | "password")
                    || name.to_ascii_lowercase().contains("captcha")
                    || name.eq_ignore_ascii_case("otp"))
            {
                return Err(PAGE);
            }
        }
        let slot = match el.attr("id") {
            Some("login-croypto") => &mut key,
            Some("login-page-flowkey") => &mut execution,
            _ => continue,
        };
        let value = el.text().collect::<String>();
        let value = value.trim();
        if slot.is_some()
            || value.is_empty()
            || value.len() > 2048
            || value.chars().any(char::is_control)
        {
            return Err(PAGE);
        }
        *slot = Some(value.to_owned());
    }
    Ok((key.ok_or(PAGE)?, execution.ok_or(PAGE)?))
}

fn post_json(
    session: &mut Session,
    base: &Url,
    path: &str,
    referer: &Url,
    payload: Value,
    error: &'static str,
) -> Step<Value> {
    let url = base.join(path).map_err(|_| ENTRY)?;
    let response = session
        .request(
            url.as_str(),
            Some(&payload.to_string()),
            &[
                ("Content-Type", "application/json"),
                ("Referer", referer.as_str()),
                ("isPortal", "true"),
            ],
        )
        .map_err(|_| error)?;
    if matches!(response.status, 401 | 403 | 410) {
        return Err(EXPIRED);
    }
    if response.status != 200 {
        return Err(error);
    }
    let value: Value = serde_json::from_str(&response.body).map_err(|_| error)?;
    if value.get("code").is_some_and(|code| code != 200) {
        return Err(error);
    }
    Ok(value)
}

fn pick_service<'a>(items: &'a [Value], wanted: &str) -> Step<Option<&'a str>> {
    if items.is_empty() {
        return Ok(None);
    }
    let mut selected = None;
    for item in items {
        let value = item["value"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
            .ok_or(SERVICES)?;
        if wanted == value
            || item["key"].as_str() == Some(wanted) && !wanted.is_empty()
            || wanted.is_empty() && items.len() == 1
        {
            if selected.replace(value).is_some() {
                return Err(SERVICES);
            }
        }
    }
    selected
        .map(Some)
        .ok_or("成都 CAS 身份已通过，请在认证服务中填写当前线路的运营商名称或服务值")
}

pub fn authenticate(cfg: &Config) -> AuthOutcome {
    match login(cfg) {
        Ok(outcome) => outcome,
        Err(msg) if msg == IO => AuthOutcome::NetworkError { msg: msg.into() },
        Err(msg) => AuthOutcome::Failed { msg: msg.into() },
    }
}

fn login(cfg: &Config) -> Step<AuthOutcome> {
    if !fixed_entry(&cfg.auth_url) {
        return Err(ENTRY);
    }
    let base = Url::parse(&cfg.auth_url).map_err(|_| ENTRY)?;
    let probe = check(cfg)?;
    if online(&probe) {
        return Ok(AuthOutcome::AlreadyOnline);
    }
    let mut session = Session::new(cfg.http_options());
    let start = if matches!(probe.status, 301 | 302 | 303 | 307 | 308) {
        let reference = Url::parse(&cfg.check_url).map_err(|_| ENTRY)?;
        trusted(&base, &reference, probe.header("location").ok_or(ENTRY)?)?
    } else if matches!(probe.status, 200 | 511) {
        let mut entry = base.join("/entry").map_err(|_| ENTRY)?;
        let host = base.host_str().ok_or(ENTRY)?;
        let route = cfg.portal_resolve_ip.as_deref().unwrap_or(host);
        if let Some(ip) =
            ipdetect::source_ipv4_for(route, base.port_or_known_default().ok_or(ENTRY)?)
        {
            if let Some(mac) = ipdetect::list_adapters()
                .into_iter()
                .find(|a| a.ip == ip)
                .and_then(|a| a.mac)
                .and_then(|m| crate::auth::normalize_mac(&m))
            {
                entry.query_pairs_mut().append_pair("mac", &mac);
            }
        }
        entry
    } else {
        return Err(ENTRY);
    };
    let landing = session_page(&mut session, &base, start)?;
    let sid = param(&landing, "sessionId").ok_or(ENTRY)?;
    let nas = param(&landing, "nasIp")
        .filter(|s| s != "1.1.1.1")
        .ok_or("成都 CAS 缺少真实接入设备地址，请从当前校园出口触发门户")?;
    if let Some(flow) = param(&landing, "flowKey") {
        post_json(
            &mut session,
            &base,
            "/eportal/workFlow/getCurrentNode",
            &landing,
            json!({"sessionId":sid,"flowKey":flow}),
            "成都 CAS 工作流尚未确认",
        )?;
    }
    let mut cas = base.join("/cas-sso/login").map_err(|_| ENTRY)?;
    let timer = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .to_string();
    cas.query_pairs_mut().extend_pairs([
        ("flowSessionId", sid.as_str()),
        (
            "customPageId",
            &param(&landing, "customPageId").unwrap_or_default(),
        ),
        ("preview", "false"),
        ("appType", "normal"),
        ("language", "zh-CN"),
        ("timer", &timer),
        ("nasIp", &nas),
        ("userIp", &param(&landing, "userIp").ok_or(ENTRY)?),
        ("userMac", &param(&landing, "userMac").ok_or(ENTRY)?),
    ]);
    let page = session
        .request(
            cas.as_str(),
            None,
            &[("Referer", landing.as_str()), ("isPortal", "true")],
        )
        .map_err(|_| IO)?;
    if page.status != 200 {
        return Err(PAGE);
    }
    let (encoded, execution) = fields(&page.body, &cas)?;
    let key = STANDARD.decode(&encoded).map_err(|_| PAGE)?;
    let password = encrypt(&key, cfg.password.as_bytes())?;
    // The published password form includes an encrypted empty JSON object.
    let empty = encrypt(&key, b"{}")?;
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("username", cfg.student_id.as_str()),
            ("password", &password),
            ("croypto", &encoded),
            ("captcha_payload", &empty),
            ("type", "UsernamePassword"),
            ("_eventId", "submit"),
            ("geolocation", ""),
            ("execution", &execution),
        ])
        .finish();
    let mut referer = cas.clone();
    referer.set_path("/pc/center");
    cas.query_pairs_mut()
        .append_pair("accept-language", "zh-CN");
    let response = session
        .request(
            cas.as_str(),
            Some(&body),
            &[
                ("Referer", referer.as_str()),
                ("Origin", &base.origin().ascii_serialization()),
                ("isPortal", "true"),
            ],
        )
        .map_err(|_| IO)?;
    if response.status == 401 {
        return Err("成都 CAS 拒绝了本次身份认证");
    }
    if matches!(response.status, 403 | 410) {
        return Err(EXPIRED);
    }
    if !matches!(response.status, 302 | 303) {
        return Err("成都 CAS 未确认身份通过");
    }
    let result = trusted(
        &base,
        &cas,
        response
            .header("location")
            .ok_or("成都 CAS 未收到身份票据")?,
    )?;
    if result.path() == cas.path()
        || !param(&result, "ticket").is_some_and(|s| s.starts_with("ST-") && s.len() > 3)
    {
        return Err("成都 CAS 未收到有效身份票据");
    }
    let services = post_json(
        &mut session,
        &base,
        "/eportal/network/serviceSelection",
        &referer,
        json!({"sessionId":sid}),
        SERVICES,
    )?;
    let items = services["data"].as_array().ok_or(SERVICES)?;
    if let Some(value) = pick_service(items, cfg.ruijie_service.trim())? {
        let confirmation = post_json(
            &mut session,
            &base,
            "/eportal/network/serviceLogin",
            &referer,
            json!({"sessionId":sid,"service":value}),
            "成都 CAS 运营商确认失败",
        )?;
        if confirmation["code"] != 200 {
            return Err("成都 CAS 运营商确认结果未知");
        }
    }
    // A gateway may apply the service grant after its HTTP acknowledgement.
    for attempt in 0..3 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_secs(1));
        }
        if check(cfg).is_ok_and(|r| online(&r)) {
            return Ok(AuthOutcome::Success);
        }
    }
    Err(RELEASE)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn session_targets_require_the_configured_origin() {
        let base = Url::parse("https://school.example/entry").unwrap();
        for target in [
            "http://school.example/entry",
            "//school.example:8443/entry",
            "//user@school.example/entry",
        ] {
            assert!(trusted(&base, &base, target).is_err());
        }
        assert!(!fixed_entry(
            "https://school.example/entry?sessionId=fixture"
        ));
    }

    #[test]
    fn public_password_vector() {
        let key = STANDARD.decode("Qvy2L55c2aTCHUc6uX/Llw==").unwrap();
        assert_eq!(
            encrypt(&key, b"zzprobe0001").unwrap(),
            "Uz/UJgU3BdOiWO9Bfrykrg=="
        );
    }
}
