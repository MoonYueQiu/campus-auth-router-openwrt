//! SRun Web 协议（BitSrunLoginGo 兼容实现）。
//!
//! 流程：`get_challenge` 取 token，HMAC-MD5 派生密码，XEncode + SRun Base64
//! 加密 `info`，SHA1 生成 `chksum`，最后请求 `srun_portal?action=login`。

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use serde_json::Value;
use sha1::Sha1;

use crate::auth::{urlencode, AuthOutcome};
use crate::config::Config;
use crate::http;
use crate::{log_info, log_warn};

type HmacMd5 = Hmac<Md5>;

const SRUN_BASE64: &[u8; 64] = b"LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA";

fn ordat(bytes: &[u8], idx: usize) -> u32 {
    bytes.get(idx).copied().unwrap_or(0) as u32
}

fn sens_code(bytes: &[u8], key: bool) -> Vec<u32> {
    let mut out = Vec::with_capacity(bytes.len().div_ceil(4) + usize::from(key));
    for i in (0..bytes.len()).step_by(4) {
        out.push(
            ordat(bytes, i)
                | ordat(bytes, i + 1) << 8
                | ordat(bytes, i + 2) << 16
                | ordat(bytes, i + 3) << 24,
        );
    }
    if key {
        out.push(bytes.len() as u32);
    }
    out
}

/// JS `xencode` 的无符号 32 位整数实现。
pub fn xencode(content: &str, key: &str) -> Vec<u8> {
    if content.is_empty() {
        return Vec::new();
    }
    let mut v = sens_code(content.as_bytes(), true);
    let mut k = sens_code(key.as_bytes(), false);
    while k.len() < 4 {
        k.push(0);
    }
    let n = v.len() - 1;
    let mut z = v[n];
    let mut y;
    let c: u32 = 0x9E3779B9;
    let mut d = 0u32;
    let mut q = 6 + 52 / (n as u32 + 1);
    while q > 0 {
        d = d.wrapping_add(c);
        let e = (d >> 2) & 3;
        for p in 0..n {
            y = v[p + 1];
            let m = ((z >> 5 ^ y << 2).wrapping_add((y >> 3 ^ z << 4) ^ (d ^ y)))
                .wrapping_add(k[(p & 3) ^ e as usize] ^ z);
            v[p] = v[p].wrapping_add(m);
            z = v[p];
        }
        y = v[0];
        let p = n;
        let m = ((z >> 5 ^ y << 2).wrapping_add((y >> 3 ^ z << 4) ^ (d ^ y)))
            .wrapping_add(k[(p & 3) ^ e as usize] ^ z);
        v[n] = v[n].wrapping_add(m);
        z = v[n];
        q -= 1;
    }
    let mut out = Vec::with_capacity(v.len() * 4);
    for word in v {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out
}

pub fn srun_base64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(SRUN_BASE64[(n >> 18) as usize] as char);
        out.push(SRUN_BASE64[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            SRUN_BASE64[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            SRUN_BASE64[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn hmac_md5_hex(token: &str, password: &str) -> String {
    let mut mac = HmacMd5::new_from_slice(token.as_bytes()).expect("HMAC accepts every key length");
    mac.update(password.as_bytes());
    hex(&mac.finalize().into_bytes())
}

pub fn sha1_hex(content: &str) -> String {
    let mut digest = Sha1::new();
    digest.update(content.as_bytes());
    hex(&digest.finalize())
}

fn username(cfg: &Config) -> String {
    cfg.account_value_for("srun")
}

fn origin(cfg: &Config) -> Option<String> {
    let (scheme, host, port, _) = http::parse_url(&cfg.auth_url)?;
    let scheme = if scheme == http::Scheme::Https {
        "https"
    } else {
        "http"
    };
    let default = (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
    Some(if default {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    })
}

fn endpoint(cfg: &Config, path: &str) -> Option<String> {
    Some(format!("{}{path}", origin(cfg)?.trim_end_matches('/')))
}

fn callback() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    format!("jQueryCampusAuth_{millis}")
}

fn query_url(base: String, params: &[(&str, String)]) -> String {
    let mut out = format!("{base}?callback={}", urlencode(&callback()));
    for (key, value) in params {
        out.push('&');
        out.push_str(key);
        out.push('=');
        out.push_str(&urlencode(value));
    }
    out.push_str("&_=");
    out.push_str(
        &SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .to_string(),
    );
    out
}

/// 从 URL 的 query 中读取 `ac_id`。同时接受绝对地址、相对 Location 和 `%xx` 编码。
fn ac_id_from_url(url: &str) -> Option<String> {
    let query = url.split_once('?')?.1.split('#').next()?;
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        if !key.eq_ignore_ascii_case("ac_id") {
            return None;
        }
        percent_decode(value).filter(|value| valid_ac_id(value))
    })
}

/// 页面正文里的常见写法：`name="ac_id" value="1"`、`"ac_id":"1"`、`var ac_id = 1`。
fn ac_id_from_body(body: &str) -> Option<String> {
    const KEY: &str = "ac_id";
    let lower = body.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut from = 0;

    while let Some(pos) = lower[from..].find(KEY) {
        let start = from + pos;
        let end = start + KEY.len();
        let before_ok = start == 0 || !is_word_byte(bytes[start - 1]);
        let after_ok = end == bytes.len() || !is_word_byte(bytes[end]);
        if before_ok && after_ok {
            if let Some(value) = ac_id_value_after(body, end) {
                return Some(value);
            }
        }
        from = end;
    }
    None
}

fn ac_id_value_after(body: &str, start: usize) -> Option<String> {
    let rest = body.get(start..)?;
    let mut rest = rest.trim_start_matches(is_ac_id_prefix);

    // HTML 常见形式是 name="ac_id" value="1"，跳过 value 属性名。
    if rest
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("value"))
        && rest.get(5..6).is_none_or(|next| {
            next.chars()
                .next()
                .is_some_and(|c| c.is_whitespace() || matches!(c, '=' | ':' | '"' | '\'' | '>'))
        })
    {
        rest = rest[5..].trim_start_matches(is_ac_id_prefix);
    }

    let end = rest
        .find(|c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '&' | '<' | '>' | ';' | ',' | ')' | '}')
        })
        .unwrap_or(rest.len());
    let value = rest[..end].trim();
    valid_ac_id(value).then(|| value.to_string())
}

fn is_ac_id_prefix(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '=' | ':' | '>')
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn valid_ac_id(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-.:@".contains(&byte))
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

fn detect_acid(cfg: &Config) -> Option<String> {
    // 先看门户是否把页面重定向到带 ac_id 的登录页；这是最新值。
    let page = http::get_with(
        &cfg.login_page_url(),
        Duration::from_secs(5),
        &cfg.http_options(),
    )
    .ok();
    if let Some(location) = page.as_ref().and_then(|page| page.header("Location")) {
        if let Some(value) = ac_id_from_url(location) {
            return Some(value);
        }
    }
    // 完整登录页 URL 自带 query 时，不需要依赖页面正文。
    if let Some(value) = ac_id_from_url(&cfg.auth_url) {
        return Some(value);
    }
    // 兜底解析页面内的常见写法。
    page.and_then(|page| ac_id_from_body(&page.body))
}

/// 从已经取到的门户页面解析 `var enc = ...`，供 discover 复用，避免重复拉页面。
fn enc_from_page(cfg: &Config, page_url: &str, page_body: &str) -> Option<String> {
    let lower = page_body.to_ascii_lowercase();
    let marker = lower.find("portal")?;
    let src_start = page_body[..marker].rfind("src=")? + 4;
    let quoted = page_body[src_start..].trim_start_matches([' ', '\'', '"']);
    let end = quoted.find(['\'', '"', '>']).unwrap_or(quoted.len());
    let src = &quoted[..end];
    let js_url = crate::web::resolve_url(page_url, src).or_else(|| {
        if src.starts_with('/') {
            origin(cfg).map(|origin| format!("{origin}{src}"))
        } else {
            origin(cfg).map(|origin| format!("{origin}/{src}"))
        }
    })?;
    let script = http::get_with(&js_url, Duration::from_secs(5), &cfg.http_options())
        .ok()?
        .body;
    let lower = script.to_ascii_lowercase();
    let pos = lower.find("var enc")?;
    let tail = &script[pos..];
    let declaration = tail.split([';', ',']).next()?;
    let (_, expr) = declaration.split_once('=')?;
    let value: String = expr
        .split('+')
        .map(|part| part.trim().trim_matches(['\'', '"']))
        .collect();
    (!value.is_empty()).then_some(value)
}

fn detect_enc(cfg: &Config) -> Option<String> {
    let page_url = cfg.login_page_url();
    let page = http::get_with(&page_url, Duration::from_secs(5), &cfg.http_options()).ok()?;
    enc_from_page(cfg, &page_url, &page.body)
}

/// discover 阶段提前解析的 SRun 参数。
#[derive(Debug, Default, Clone)]
pub(crate) struct SrunProbe {
    pub ac_id: Option<String>,
    pub enc: Option<String>,
    pub source: Option<String>,
}

impl SrunProbe {
    /// 同时拿到 ac_id 和 enc，才认为“可用参数”，可据此判定为 SRun。
    pub(crate) fn usable(&self) -> bool {
        self.ac_id.is_some() && self.enc.is_some()
    }
}

/// 只读地从门户页面/重定向中解析 ac_id，再按需读取 portal 脚本中的 enc。
/// 不提交凭据，不执行 JavaScript。
pub(crate) fn probe_params(
    cfg: &Config,
    page_url: &str,
    page_body: &str,
    redirect: &str,
) -> SrunProbe {
    let (ac_id, source) = match ac_id_from_url(redirect) {
        Some(value) => (value, "redirect"),
        None => match ac_id_from_url(page_url) {
            Some(value) => (value, "page_url"),
            None => match ac_id_from_body(page_body) {
                Some(value) => (value, "page_body"),
                None => return SrunProbe::default(),
            },
        },
    };
    let enc = enc_from_page(cfg, page_url, page_body);
    SrunProbe {
        ac_id: Some(ac_id),
        enc,
        source: Some(source.to_string()),
    }
}

fn auth_one(cfg: &Config, ip: &str) -> AuthOutcome {
    let user = username(cfg);
    let acid = if cfg.srun_auto_acid {
        match detect_acid(cfg) {
            Some(value) => {
                log_info!("SRun ac_id 自动解析: {value}");
                value
            }
            None => {
                log_warn!("SRun 未从门户解析到 ac_id，使用配置值 {}", cfg.srun_ac_id);
                cfg.srun_ac_id.clone()
            }
        }
    } else {
        cfg.srun_ac_id.clone()
    };
    let acid = acid.trim().to_string();
    if acid.is_empty() {
        return AuthOutcome::Failed {
            msg: "SRun 未解析到 ac_id，请在设置页填写或检查门户地址".into(),
        };
    }
    let enc = if cfg.srun_auto_enc {
        detect_enc(cfg).unwrap_or_else(|| cfg.srun_enc.clone())
    } else {
        cfg.srun_enc.clone()
    };
    let challenge_url = match endpoint(cfg, "/cgi-bin/get_challenge") {
        Some(base) => query_url(base, &[("username", user.clone()), ("ip", ip.to_string())]),
        None => {
            return AuthOutcome::NetworkError {
                msg: "SRun 认证地址无法解析".into(),
            }
        }
    };
    let options = cfg.http_options();
    let challenge = match http::get_with(&challenge_url, Duration::from_secs(10), &options) {
        Ok(resp) if !(200..300).contains(&resp.status) => {
            Err(format!("SRun challenge 返回 HTTP {}", resp.status))
        }
        Ok(resp) => crate::auth::json_object(&resp.body)
            .and_then(|v| {
                v.get("challenge")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .ok_or_else(|| "SRun 未返回 challenge".to_string()),
        Err(e) => Err(e.to_string()),
    };
    let token = match challenge {
        Ok(v) => v,
        Err(msg) => return AuthOutcome::NetworkError { msg },
    };
    let password_md5 = hmac_md5_hex(&token, &cfg.password);
    let info_json = serde_json::json!({
        "username": user,
        "password": cfg.password,
        "ip": ip,
        "acid": acid,
        "enc_ver": enc,
    })
    .to_string();
    let info = format!(
        "{}{}",
        if cfg.srun_info_prefix.is_empty() {
            String::new()
        } else {
            format!("{{{}}}", cfg.srun_info_prefix)
        },
        srun_base64(&xencode(&info_json, &token))
    );
    let checksum_input = [
        token.as_str(),
        user.as_str(),
        token.as_str(),
        password_md5.as_str(),
        token.as_str(),
        acid.as_str(),
        token.as_str(),
        ip,
        token.as_str(),
        cfg.srun_n.as_str(),
        token.as_str(),
        cfg.srun_type.as_str(),
        token.as_str(),
        info.as_str(),
    ]
    .concat();
    let chksum = sha1_hex(&checksum_input);
    let login_url = match endpoint(cfg, "/cgi-bin/srun_portal") {
        Some(base) => query_url(
            base,
            &[
                ("action", "login".into()),
                ("username", username(cfg)),
                ("password", format!("{{MD5}}{password_md5}")),
                ("ac_id", acid),
                ("ip", ip.to_string()),
                ("info", info),
                ("chksum", chksum),
                ("n", cfg.srun_n.clone()),
                ("type", cfg.srun_type.clone()),
                ("os", cfg.srun_os.clone()),
                ("name", cfg.srun_name.clone()),
                (
                    "double_stack",
                    if cfg.srun_double_stack { "1" } else { "0" }.into(),
                ),
            ],
        ),
        None => {
            return AuthOutcome::NetworkError {
                msg: "SRun 认证地址无法解析".into(),
            }
        }
    };
    match http::get_with(&login_url, Duration::from_secs(10), &options) {
        Ok(resp) if !(200..300).contains(&resp.status) => AuthOutcome::NetworkError {
            msg: format!("SRun 登录返回 HTTP {}", resp.status),
        },
        Ok(resp) => match crate::auth::json_object(&resp.body)
            .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_string))
        {
            Some(error) if error == "ok" => AuthOutcome::Success,
            Some(error)
                if matches!(
                    error.as_str(),
                    "ip_already_online_error" | "already_online" | "online"
                ) =>
            {
                AuthOutcome::AlreadyOnline
            }
            Some(error) => AuthOutcome::Failed {
                msg: format!("SRun: {error}"),
            },
            None => AuthOutcome::Failed {
                msg: "SRun 响应未包含 error 字段".into(),
            },
        },
        Err(e) => AuthOutcome::NetworkError { msg: e.to_string() },
    }
}

pub fn authenticate(cfg: &Config, candidates: &[String]) -> AuthOutcome {
    if candidates.is_empty() {
        return AuthOutcome::NetworkError {
            msg: "未探测到可用于认证的本机 IP".into(),
        };
    }
    let mut last = None;
    for ip in candidates {
        let result = auth_one(cfg, ip);
        if result.is_ok() {
            return result;
        }
        last = Some(result);
    }
    last.unwrap_or_else(|| AuthOutcome::Failed {
        msg: "SRun 认证失败".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srun_base64_matches_known_bytes() {
        assert_eq!(srun_base64(b"abc"), "ZaRk");
        assert_eq!(srun_base64(b"a"), "Z+==");
    }

    #[test]
    fn srun_username_uses_shared_account_rules() {
        let automatic = Config {
            student_id: "student".into(),
            operator: crate::config::Operator::Unicom,
            ..Config::default()
        };
        assert_eq!(username(&automatic), "student@unicom");

        let cfg = Config {
            student_id: "student".into(),
            account_prefix_mode: "custom".into(),
            account_prefix: "acct:".into(),
            account_suffix_mode: "custom".into(),
            account_suffix: "@campus.example".into(),
            ..Config::default()
        };
        assert_eq!(username(&cfg), "acct:student@campus.example");
    }

    #[test]
    fn crypto_vectors_are_stable() {
        assert_eq!(
            hmac_md5_hex("token", "password"),
            "fd07c716fa2b6a86413916082c8bfdc3"
        );
        assert_eq!(sha1_hex("abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    }

    #[test]
    fn xencode_is_not_empty_and_is_deterministic() {
        let a = xencode("{\"username\":\"u\"}", "token");
        assert!(!a.is_empty());
        assert_eq!(a, xencode("{\"username\":\"u\"}", "token"));
    }

    #[test]
    fn ac_id_from_url_accepts_query_and_percent_encoding() {
        assert_eq!(
            ac_id_from_url("http://10.0.0.1/srun_portal_pc?ac_id=1&theme=basic"),
            Some("1".into())
        );
        assert_eq!(
            ac_id_from_url("/srun_portal_pc?theme=basic&AC_ID=7"),
            Some("7".into())
        );
        assert_eq!(ac_id_from_url("?ac_id=%31"), Some("1".into()));
        assert_eq!(ac_id_from_url("?ac_id="), None);
        assert_eq!(ac_id_from_url("?ac_id=1%2F2"), None);
        assert_eq!(ac_id_from_url("?wlan_ac_id=3"), None);
    }

    #[test]
    fn ac_id_from_body_handles_html_js_and_word_boundaries() {
        assert_eq!(
            ac_id_from_body(r#"<input name="ac_id" value="5">"#),
            Some("5".into())
        );
        assert_eq!(
            ac_id_from_body(r#"<script>var ac_id = 6;</script>"#),
            Some("6".into())
        );
        assert_eq!(ac_id_from_body(r#"{"ac_id":"7"}"#), Some("7".into()));
        assert_eq!(ac_id_from_body("ac_id=8&theme=basic"), Some("8".into()));
        assert_eq!(ac_id_from_body("wlan_ac_id=9"), None);
        assert_eq!(ac_id_from_body("ac_id_name=9"), None);
        assert_eq!(ac_id_from_body("ac_id="), None);
    }

    #[test]
    fn detect_acid_prefers_redirect_then_configured_url_then_body() {
        let base = serve_once(
            "302 Found",
            &[("Location", "/srun_portal_pc?ac_id=7&theme=basic")],
            "",
        );
        let cfg = Config {
            auth_url: base,
            ..Config::default()
        };
        assert_eq!(detect_acid(&cfg), Some("7".into()));

        let base = serve_once("200 OK", &[], "");
        let cfg = Config {
            auth_url: format!("{base}/srun_portal_pc?ac_id=9&theme=basic"),
            ..Config::default()
        };
        assert_eq!(detect_acid(&cfg), Some("9".into()));

        let base = serve_once("200 OK", &[], r#"<script>var ac_id = 3;</script>"#);
        let cfg = Config {
            auth_url: base,
            ..Config::default()
        };
        assert_eq!(detect_acid(&cfg), Some("3".into()));
    }

    #[test]
    fn probe_params_reads_ac_id_and_portal_script_enc() {
        let js_base = serve_once("200 OK", &[], "var enc = 'srun_bx1';");
        let page =
            format!(r#"<script src="{js_base}/portal.js"></script><input name="ac_id" value="7">"#);
        let probe = probe_params(
            &Config::default(),
            "http://10.0.0.1/srun_portal_pc",
            &page,
            "",
        );
        assert!(probe.usable());
        assert_eq!(probe.ac_id.as_deref(), Some("7"));
        assert_eq!(probe.enc.as_deref(), Some("srun_bx1"));
    }

    #[test]
    fn unassigned_enc_does_not_consume_the_next_js_statement() {
        let base = serve_once("200 OK", &[], "var enc; other = 'example';");
        let page = "<script src='/portal.js'></script>";
        assert!(enc_from_page(&Config::default(), &base, page).is_none());
    }

    #[test]
    fn detect_acid_returns_none_without_evidence() {
        let base = serve_once("200 OK", &[], "<html>no portal markers</html>");
        let cfg = Config {
            auth_url: base,
            ..Config::default()
        };
        assert_eq!(detect_acid(&cfg), None);
    }

    /// 起一个只服务一次请求的 HTTP 端点；返回 `http://127.0.0.1:<port>`。
    fn serve_once(status: &str, headers: &[(&str, &str)], body: &str) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let status = status.to_string();
        let headers: Vec<(String, String)> = headers
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        let body = body.to_string();

        std::thread::spawn(move || {
            use std::io::{Read, Write};
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0u8; 4096];
                let _ = stream.read(&mut buffer);
                let mut response = format!("HTTP/1.1 {status}\r\n");
                for (key, value) in &headers {
                    response.push_str(&format!("{key}: {value}\r\n"));
                }
                response.push_str(&format!(
                    "Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                ));
                let _ = stream.write_all(response.as_bytes());
            }
        });

        format!("http://{addr}")
    }
}
