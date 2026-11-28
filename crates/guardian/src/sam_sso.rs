//! 锐捷 SAM / SSO 一期识别与诊断。
//!
//! 本模块只做只读探测：从配置的固定入口或连通性地址读取门户页与跳转，
//! 识别 `/portal/entry/pc/authenticate`、`/sam-sso/login`、`/cas-sso/login`
//! 以及旧版 `login_sso` 标记。**不下发账号、密码、Cookie 或身份令牌，
//! 也不宣称登录成功**；公开样本尚缺纯 HTTP 成功链，二期接入前保持可诊断。
//!
//! 路径按完整段匹配，查询值和正文文本里的路径片段不算登录地址。

use std::collections::HashSet;
use std::time::Duration;

use scraper::{ElementRef, Html};

use crate::auth::AuthOutcome;
use crate::config::Config;
use crate::http::{self, Scheme};
use crate::web;

const READ_TIMEOUT: Duration = Duration::from_secs(12);
/// 一次诊断最多请求的页面数（含入口）。
const MAX_REQUESTS: usize = 4;
/// 只解析有上限的门户正文，避免异常页面占用路由器内存。
const MAX_HTML: usize = 512 * 1024;

/// 四川样本的固定门户入口；只作为候选线索，不证明身份流程。
pub const ENTRY_PATH: &str = "/portal/entry/pc/authenticate";
/// 四川样本中的 SAM 身份页。
pub const SAM_PATH: &str = "/sam-sso/login";
/// 成都样本中的 CAS 身份页。
pub const CAS_PATH: &str = "/cas-sso/login";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClueKind {
    /// 门户入口；尚未确认后续身份流程。
    Entry,
    /// SAM 统一身份页入口。
    SamIdentity,
    /// CAS 统一身份页入口。
    CasIdentity,
}

impl ClueKind {
    pub fn label(self) -> &'static str {
        match self {
            ClueKind::Entry => "锐捷门户入口",
            ClueKind::SamIdentity => "SAM 统一身份入口",
            ClueKind::CasIdentity => "CAS 统一身份入口",
        }
    }

    pub fn path(self) -> &'static str {
        match self {
            ClueKind::Entry => ENTRY_PATH,
            ClueKind::SamIdentity => SAM_PATH,
            ClueKind::CasIdentity => CAS_PATH,
        }
    }

    pub fn is_identity(self) -> bool {
        matches!(self, ClueKind::SamIdentity | ClueKind::CasIdentity)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClueSource {
    /// 配置地址本身。
    Address,
    /// HTTP 重定向的 Location。
    Redirect,
    /// 门户页里的 iframe/frame src。
    Iframe,
}

impl ClueSource {
    pub fn label(self) -> &'static str {
        match self {
            ClueSource::Address => "配置地址",
            ClueSource::Redirect => "重定向",
            ClueSource::Iframe => "内嵌 iframe",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clue {
    pub kind: ClueKind,
    /// 已去除查询、片段和分号参数的公开地址。
    pub url: String,
    pub source: ClueSource,
}

/// 从单个绝对/相对 URL 识别精确路径线索。
pub fn clue_for_url(url: &str) -> Option<Clue> {
    let (_, _, _, path) = http::parse_url(url)?;
    let path = canonical_path(&path);
    let kind = exact_kind(&path)?;
    Some(Clue {
        kind,
        url: public_entry(url, kind),
        source: ClueSource::Address,
    })
}

/// 自动模式判定：配置地址是否已经是已知 SAM/SSO 入口。
pub fn known_entry(url: &str) -> Option<ClueKind> {
    clue_for_url(url).map(|clue| clue.kind)
}

/// 解析 `Location` 并识别路径线索。只接受精确路径，查询串不参与判断。
pub fn clue_from_redirect(reference: &str, location: &str) -> Option<Clue> {
    let location = web::resolve_url(reference, location)?;
    let mut clue = clue_for_url(&location)?;
    clue.source = ClueSource::Redirect;
    Some(clue)
}

/// 只读取结构化的 iframe/frame 地址；正文里出现的路径文本不算线索。
fn iframe_clue(page_url: &str, body: &str) -> Option<Clue> {
    if body.is_empty() || body.len() > MAX_HTML {
        return None;
    }
    let contains = |needle: &[u8]| {
        body.as_bytes()
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
    };
    if !contains(b"<iframe") && !contains(b"<frame") {
        return None;
    }
    let document = Html::parse_document(body);
    let mut entry = None;
    for element in document.tree.nodes().filter_map(ElementRef::wrap) {
        if !matches!(element.value().name(), "iframe" | "frame") {
            continue;
        }
        let Some(src) = element.attr("src") else {
            continue;
        };
        let Some(url) = web::resolve_url(page_url, src) else {
            continue;
        };
        if let Some(mut clue) = clue_for_url(&url) {
            clue.source = ClueSource::Iframe;
            if clue.kind.is_identity() {
                return Some(clue);
            }
            entry.get_or_insert(clue);
        }
    }
    entry
}

/// 页面级识别：先看 Location，再看页面 URL，最后只看 iframe。
pub fn inspect_page(page_url: &str, location: Option<&str>, body: &str) -> Option<Clue> {
    if let Some(location) = location {
        if let Some(clue) = clue_from_redirect(page_url, location) {
            return Some(clue);
        }
    }
    if let Some(clue) = clue_for_url(page_url) {
        if clue.kind.is_identity() {
            return Some(clue);
        }
        // 入口页里的 iframe 若已指向身份页，比“入口待确认”更具体。
        return iframe_clue(page_url, body).or(Some(clue));
    }
    iframe_clue(page_url, body)
}

/// 旧版统一身份/SSO 标记。保留原有识别能力，不把正文中的路径当地址。
pub fn legacy_sso_marker(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("login_sso") || lower.contains("lyuapserver") || lower.contains("oauth2.0")
}

#[derive(Debug, Clone, Default)]
pub struct Probe {
    pub start: String,
    pub redirects: Vec<String>,
    pub clue: Option<Clue>,
    pub legacy_sso: bool,
    /// 跳转离开了入口源站（诊断用途，不证明身份域可信）。
    pub cross_origin: bool,
    /// HTTPS 入口被跳到 HTTP；一期直接停止，不降级发请求。
    pub downgrade: bool,
    pub final_status: Option<u16>,
    pub error: Option<String>,
}

/// 只读探测固定入口：最多 4 次 GET，不提交任何表单。
pub fn probe(cfg: &Config) -> Result<Probe, String> {
    let start = cfg.auth_url.trim();
    if start.is_empty() {
        return Err("认证服务器地址未填写".into());
    }
    if http::parse_url(start).is_none() {
        return Err("认证服务器地址无法解析".into());
    }
    let options = cfg.http_options();
    let mut probe = Probe {
        start: web::public_url(start),
        clue: clue_for_url(start),
        ..Probe::default()
    };
    let mut current = start.to_string();
    let mut seen = HashSet::new();
    seen.insert(current.split('#').next().unwrap().to_owned());

    for request_number in 1..=MAX_REQUESTS {
        let response = match http::get_with(&current, READ_TIMEOUT, &options) {
            Ok(response) => response,
            Err(error) => {
                probe.error = Some(error.to_string());
                break;
            }
        };
        probe.final_status = Some(response.status);
        if (300..400).contains(&response.status) {
            let Some(location) = response.header("location") else {
                break;
            };
            let Some(next) = web::resolve_url(&current, location) else {
                probe.error = Some("门户重定向地址无效".into());
                break;
            };
            if is_downgrade(&current, &next) {
                probe.downgrade = true;
                probe.redirects.push(web::public_url(&next));
                break;
            }
            if !same_origin(&current, &next) {
                probe.cross_origin = true;
            }
            probe.redirects.push(web::public_url(&next));
            if let Some(mut clue) = clue_for_url(&next) {
                clue.source = ClueSource::Redirect;
                let identity = clue.kind.is_identity();
                probe.clue = Some(clue);
                if identity {
                    break;
                }
            }
            if !seen.insert(next.split('#').next().unwrap().to_owned()) {
                probe.error = Some("门户重定向出现循环".into());
                break;
            }
            if request_number == MAX_REQUESTS {
                probe.error = Some("门户重定向超过探测次数上限".into());
                break;
            }
            current = next;
            continue;
        }
        if (200..300).contains(&response.status) {
            if let Some(clue) = iframe_clue(&current, &response.body) {
                if !same_origin(&current, &clue.url) {
                    probe.cross_origin = true;
                }
                // iframe 指向身份页时优先于“入口”候选。
                if probe
                    .clue
                    .as_ref()
                    .is_none_or(|existing| !existing.kind.is_identity() || clue.kind.is_identity())
                {
                    probe.clue = Some(clue);
                }
            }
            if probe.clue.is_none() {
                probe.clue = clue_for_url(&current);
            }
            probe.legacy_sso = legacy_sso_marker(&response.body);
            break;
        }
        break;
    }
    Ok(probe)
}

fn same_origin(left: &str, right: &str) -> bool {
    web::origin(left)
        .zip(web::origin(right))
        .is_some_and(|(left, right)| left.eq_ignore_ascii_case(&right))
}

fn is_downgrade(current: &str, next: &str) -> bool {
    http::parse_url(current)
        .zip(http::parse_url(next))
        .is_some_and(|((scheme, _, _, _), (next_scheme, _, _, _))| {
            scheme == Scheme::Https && next_scheme == Scheme::Http
        })
}

/// 对已探测结果给出稳定、可读、不含凭据的当前能力说明。
pub fn classify(probe: &Probe) -> AuthOutcome {
    if probe.downgrade {
        return AuthOutcome::Failed {
            msg: format!(
                "锐捷 SAM/SSO：入口被重定向到 HTTP，已停止且未提交凭据（sam_sso_https_downgrade{}）",
                probe
                    .redirects
                    .last()
                    .map(|url| format!("，目标 {url}"))
                    .unwrap_or_default()
            ),
        };
    }
    if let Some(error) = &probe.error {
        return AuthOutcome::NetworkError {
            msg: format!("锐捷 SAM/SSO 门户探测失败：{error}（sam_sso_probe_failed）"),
        };
    }
    if let Some(clue) = &probe.clue {
        if clue.kind.is_identity() {
            return AuthOutcome::Failed {
                msg: format!(
                    "锐捷 SAM/SSO：已识别{} {}（来源：{}，跨源：{}）；当前未支持该登录流程，一期不下发凭据、未提交凭据（sam_sso_identity_unverified）",
                    clue.kind.label(),
                    clue.url,
                    clue.source.label(),
                    if probe.cross_origin { "是" } else { "否" }
                ),
            };
        }
        return AuthOutcome::Failed {
            msg: format!(
                "锐捷 SAM/SSO：仅识别到门户入口 {}，尚未确认统一身份流程；未提交凭据（sam_sso_entry_unconfirmed）",
                clue.url
            ),
        };
    }
    if probe.legacy_sso {
        return AuthOutcome::Failed {
            msg: "锐捷 SAM/SSO：页面含旧版统一身份/SSO 标记，当前未支持该登录流程；未提交凭据（sam_sso_legacy_unverified）".into(),
        };
    }
    AuthOutcome::Failed {
        msg: match probe.final_status {
            Some(status) => format!(
                "锐捷 SAM/SSO：入口返回 HTTP {status}，未命中已证实的身份流程；未提交凭据（sam_sso_flow_unconfirmed）"
            ),
            None => "锐捷 SAM/SSO：未命中已证实的身份流程；未提交凭据（sam_sso_flow_unconfirmed）".into(),
        },
    }
}

/// 显式 `sam_sso` 或自动模式命中已知入口时的独立分支。
pub fn authenticate(cfg: &Config) -> AuthOutcome {
    match probe(cfg) {
        Ok(probe) => classify(&probe),
        Err(error) => AuthOutcome::NetworkError {
            msg: format!("锐捷 SAM/SSO 门户探测失败：{error}（sam_sso_probe_failed）"),
        },
    }
}

/// Classic 在提交前发现 SAM/SSO 时的停止结果。
pub fn stopped_before_classic(clue: &Clue) -> AuthOutcome {
    AuthOutcome::Failed {
        msg: format!(
            "锐捷 SAM/SSO：已在 Classic 提交前停止，识别到{} {}（来源：{}）；未提交凭据（sam_sso_stopped_before_classic）",
            clue.kind.label(),
            clue.url,
            clue.source.label()
        ),
    }
}

/// Classic 在提交前发现旧版统一身份/SSO 时的停止结果。
pub fn legacy_stopped_before_classic() -> AuthOutcome {
    AuthOutcome::Failed {
        msg: "锐捷 SAM/SSO：检测到旧版统一身份/SSO，已在 Classic 提交前停止；未提交凭据（sam_sso_legacy_stopped_before_classic）".into(),
    }
}

pub fn describe_clue(clue: &Clue) -> String {
    format!(
        "已识别{} {}（来源：{}）",
        clue.kind.label(),
        clue.url,
        clue.source.label()
    )
}

fn canonical_path(path: &str) -> String {
    let path = path.split(['?', '#']).next().unwrap_or("");
    let path = path.strip_suffix('/').unwrap_or(path);
    // Only the last path segment can carry the session suffix of a known entry.
    let path = match path.split_once(';') {
        Some((base, params)) if !params.contains('/') => base,
        _ => path,
    };
    path.to_ascii_lowercase()
}

fn exact_kind(path: &str) -> Option<ClueKind> {
    [
        ClueKind::Entry,
        ClueKind::SamIdentity,
        ClueKind::CasIdentity,
    ]
    .into_iter()
    .find(|kind| path.eq_ignore_ascii_case(kind.path()))
}

fn public_entry(url: &str, kind: ClueKind) -> String {
    let Some((scheme, host, port, _)) = http::parse_url(url) else {
        return web::public_url(url);
    };
    let scheme = if scheme == Scheme::Https {
        "https"
    } else {
        "http"
    };
    let default = (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
    let origin = if default {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    };
    format!("{origin}{}", kind.path())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_paths_are_clues_and_approximate_paths_are_not() {
        assert_eq!(
            clue_for_url("http://campus.example/portal/entry/pc/authenticate").map(|c| c.kind),
            Some(ClueKind::Entry)
        );
        assert_eq!(
            clue_for_url("https://sso.example/sam-sso/login/").map(|c| c.kind),
            Some(ClueKind::SamIdentity)
        );
        assert_eq!(
            clue_for_url("https://sso.example/cas-sso/login?flowSessionId=secret").map(|c| c.kind),
            Some(ClueKind::CasIdentity)
        );
        for path in [
            "/sam-sso/login-extra",
            "/sam-sso/login.jsp",
            "/sam-sso/login;id=example/extra",
            "/x/sam-sso/login",
            "/portal/entry/pc/authenticate/v2",
            "/portal/entry/pc",
            "/",
        ] {
            assert!(
                clue_for_url(&format!("http://campus.example{path}")).is_none(),
                "{path}"
            );
        }
        assert_eq!(
            clue_for_url("http://campus.example/sam-sso/login;jsessionid=abc").map(|c| c.url),
            Some("http://campus.example/sam-sso/login".into())
        );
        assert_eq!(known_entry("http://campus.example/"), None);
    }

    #[test]
    fn iframe_src_is_a_clue_but_plain_text_is_not() {
        let page = "https://portal.example/portal/entry";
        let clue = iframe_clue(
            page,
            r#"<iframe src="/sam-sso/login?flowSessionId=1"></iframe>"#,
        );
        let clue = clue.unwrap();
        assert_eq!(clue.kind, ClueKind::SamIdentity);
        assert_eq!(clue.source, ClueSource::Iframe);
        assert_eq!(clue.url, "https://portal.example/sam-sso/login");
        assert!(iframe_clue(
            page,
            "<p>next=/sam-sso/login</p><script>var x='/cas-sso/login'</script>"
        )
        .is_none());
        assert!(iframe_clue(
            "https://portal.example/portal",
            r#"<iframe src="https://sso.example/sam-sso/login/x"></iframe>"#
        )
        .is_none());
        let clue = inspect_page(
            "https://portal.example/portal/entry/pc/authenticate",
            None,
            r#"<iframe src="/portal/entry/pc/authenticate"></iframe><iframe src="/sam-sso/login"></iframe>"#,
        )
        .unwrap();
        assert_eq!(clue.kind, ClueKind::SamIdentity);
    }

    #[test]
    fn query_values_and_redirect_locations_are_distinguished() {
        let clue = clue_from_redirect(
            "http://campus.example/portal?next=/sam-sso/login",
            "/sam-sso/login",
        )
        .unwrap();
        assert_eq!(clue.kind, ClueKind::SamIdentity);
        assert_eq!(clue.source, ClueSource::Redirect);
        assert_eq!(clue.url, "http://campus.example/sam-sso/login");
        assert!(clue_from_redirect(
            "http://campus.example/portal?next=/sam-sso/login",
            "?next=/sam-sso/login"
        )
        .is_none());
        assert!(inspect_page(
            "http://campus.example/portal?next=/sam-sso/login",
            None,
            "<p>open /sam-sso/login</p>"
        )
        .is_none());
    }

    #[test]
    fn downgrade_and_origin_helpers() {
        assert!(is_downgrade(
            "https://campus.example/portal",
            "http://campus.example/portal"
        ));
        assert!(!is_downgrade(
            "http://campus.example/portal",
            "https://campus.example/portal"
        ));
        assert!(same_origin(
            "https://campus.example/portal",
            "https://CAMPUS.example/login"
        ));
        assert!(!same_origin(
            "https://campus.example/portal",
            "https://sso.example/login"
        ));
    }

    #[test]
    fn classification_names_unverified_states_without_secrets() {
        let mut probe = Probe {
            start: "http://campus.example/portal/entry/pc/authenticate".into(),
            clue: clue_for_url(&"http://campus.example/portal/entry/pc/authenticate".to_string()),
            ..Probe::default()
        };
        let message = classify(&probe).to_json()["msg"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(message.contains("sam_sso_entry_unconfirmed"));
        assert!(!message.contains("secret"));

        probe.clue = clue_for_url("https://sso.example/sam-sso/login");
        probe.cross_origin = true;
        let message = classify(&probe).to_json()["msg"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(message.contains("sam_sso_identity_unverified"));
        assert!(message.contains("跨源：是"));

        probe.clue = None;
        probe.legacy_sso = true;
        let message = classify(&probe).to_json()["msg"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(message.contains("sam_sso_legacy_unverified"));

        probe.legacy_sso = false;
        probe.downgrade = true;
        probe.redirects = vec!["http://campus.example/login".into()];
        let message = classify(&probe).to_json()["msg"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(message.contains("sam_sso_https_downgrade"));
    }

    fn serve(responses: Vec<&'static str>) -> (String, std::thread::JoinHandle<Vec<String>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let mut lines = Vec::new();
            for response in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut raw = [0u8; 4096];
                let count = stream.read(&mut raw).unwrap_or(0);
                let request = String::from_utf8_lossy(&raw[..count]).to_string();
                lines.push(request.lines().next().unwrap_or("").to_string());
                let _ = stream.write_all(response.as_bytes());
            }
            lines
        });
        (format!("http://{addr}"), worker)
    }

    #[test]
    fn probe_follows_redirect_and_reports_identity_without_credentials() {
        let (base, server) = serve(vec![
            "HTTP/1.1 302 Found\r\nLocation: /sam-sso/login?flowSessionId=secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ]);
        let cfg = Config {
            auth_url: format!("{base}/portal/entry/pc/authenticate"),
            student_id: "20240001".into(),
            password: "example-secret".into(),
            ..Config::default()
        };
        let probe = probe(&cfg).unwrap();
        let outcome = classify(&probe);
        let text = outcome.to_json().to_string();
        assert!(text.contains("sam_sso_identity_unverified"));
        assert!(!text.contains("example-secret"));
        assert!(!text.contains("20240001"));
        assert!(!text.contains("flowSessionId"));
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("GET /portal/entry/pc/authenticate "));
    }

    #[test]
    fn session_redirects_continue_to_the_identity_iframe() {
        let (base, server) = serve(vec![
            "HTTP/1.1 302 Found\r\nLocation: ?stage=private\r\n\r\n",
            "HTTP/1.1 302 Found\r\nLocation: /portal/entry/pc/authenticate\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\n<iframe src='/cas-sso/login?ticket=private'></iframe>",
        ]);
        let cfg = Config {
            protocol: "ruijie_eportal".into(),
            ruijie_variant: "sam_sso".into(),
            auth_url: format!("{base}/landing"),
            ..Config::default()
        };
        let result = crate::auth::authenticate(&cfg).to_json().to_string();
        assert!(result.contains("sam_sso_identity_unverified"), "{result}");
        assert!(!result.contains("private"));
        assert_eq!(server.join().unwrap().len(), 3);
    }

    #[test]
    fn repeated_redirects_exhaust_the_four_request_budget() {
        let (base, server) = serve(vec![
            "HTTP/1.1 302 Found\r\nLocation: /a\r\n\r\n",
            "HTTP/1.1 302 Found\r\nLocation: /b\r\n\r\n",
            "HTTP/1.1 302 Found\r\nLocation: /c\r\n\r\n",
            "HTTP/1.1 302 Found\r\nLocation: /d\r\n\r\n",
        ]);
        let cfg = Config {
            auth_url: base,
            ..Config::default()
        };
        assert!(
            matches!(authenticate(&cfg), AuthOutcome::NetworkError { msg } if msg.contains("次数上限"))
        );
        assert_eq!(server.join().unwrap().len(), 4);
    }

    #[test]
    fn redirect_errors_take_precedence_over_an_entry_candidate() {
        let (base, server) = serve(vec![
            "HTTP/1.1 302 Found\r\nLocation: /portal/entry/pc/authenticate\r\n\r\n",
        ]);
        let cfg = Config {
            auth_url: format!("{base}/portal/entry/pc/authenticate"),
            ..Config::default()
        };
        assert!(
            matches!(authenticate(&cfg), AuthOutcome::NetworkError { msg } if msg.contains("循环"))
        );
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[test]
    fn unreachable_entry_is_a_network_error_not_a_confirmed_flow() {
        let cfg = Config {
            protocol: "ruijie_eportal".into(),
            ruijie_variant: "sam_sso".into(),
            auth_url: "http://127.0.0.1:9/portal/entry/pc/authenticate".into(),
            ..Config::default()
        };
        assert!(matches!(
            authenticate(&cfg),
            AuthOutcome::NetworkError { msg } if msg.contains("sam_sso_probe_failed")
        ));
    }

    #[test]
    fn probe_stops_on_https_downgrade_helper_contract() {
        let mut probe = Probe {
            start: "https://campus.example/portal".into(),
            downgrade: true,
            redirects: vec!["http://campus.example/login".into()],
            ..Probe::default()
        };
        let outcome = classify(&probe);
        assert!(matches!(outcome, AuthOutcome::Failed { .. }));
        probe.downgrade = false;
        probe.error = Some("loop".into());
        assert!(matches!(classify(&probe), AuthOutcome::NetworkError { .. }));
    }
}
