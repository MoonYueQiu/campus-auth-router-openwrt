//! 有界 HTTP 会话。Cookie 仅在内存中，按主机/路径发送，不跟随 POST 重定向重投凭据。
use crate::http::{self, Binding, Response};
use std::time::{Duration, Instant};

struct Cookie {
    host: String,
    path: String,
    name: String,
    value: String,
    secure: bool,
    expires: Option<Instant>,
}

pub struct Client {
    pub binding: Binding,
    ua: String,
    jar: CookieJar,
}

#[derive(Default)]
pub(crate) struct CookieJar {
    cookies: Vec<Cookie>,
}

impl Client {
    pub fn new(binding: Binding, ua: &str) -> Self {
        Self {
            binding,
            ua: ua.into(),
            jar: CookieJar::default(),
        }
    }

    pub fn request(&mut self, url: &str, body: Option<&str>) -> Result<Response, String> {
        let (scheme, host, _, path) = http::parse_url(url).ok_or("门户 URL 格式错误")?;
        let cookie = self.jar.header(scheme, &host, &path);
        let mut headers = vec![("User-Agent", self.ua.as_str())];
        if !cookie.is_empty() {
            headers.push(("Cookie", cookie.as_str()));
        }
        let response = http::request_bound(
            url,
            Duration::from_secs(5),
            body,
            &headers,
            Some(&self.binding),
        )
        .map_err(|e| match e {
            http::Error::Dns(_) => "门户 DNS 解析失败".to_string(),
            http::Error::Connect(_) => {
                "校园出口 TCP 连接失败，请检查 IP、网关或设备绑定权限".to_string()
            }
            http::Error::TlsNotBuilt => "当前发行包不支持 TLS".to_string(),
            _ => "门户 HTTP 响应不完整、不支持或请求失败".to_string(),
        })?;
        self.jar.receive(&host, &path, &response)?;
        Ok(response)
    }
}

impl CookieJar {
    pub(crate) fn header(&mut self, scheme: http::Scheme, host: &str, path: &str) -> String {
        self.cookies
            .retain(|c| c.expires.is_none_or(|e| e > Instant::now()));
        let mut matching: Vec<_> = self
            .cookies
            .iter()
            .filter(|c| {
                c.host.eq_ignore_ascii_case(host)
                    && cookie_path_matches(&c.path, path.split('?').next().unwrap_or("/"))
                    && (!c.secure || scheme == http::Scheme::Https)
            })
            .collect();
        matching.sort_by_key(|c| std::cmp::Reverse(c.path.len()));
        matching
            .iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect::<Vec<_>>()
            .join("; ")
    }

    pub(crate) fn receive(
        &mut self,
        host: &str,
        path: &str,
        response: &Response,
    ) -> Result<(), String> {
        for (_, value) in response
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("Set-Cookie"))
        {
            self.store_cookie(host, path, value)?;
        }
        Ok(())
    }

    fn store_cookie(&mut self, host: &str, request_path: &str, raw: &str) -> Result<(), String> {
        if raw.len() > 4096 {
            return Err("门户 Cookie 超过长度限制".into());
        }
        let mut fields = raw.split(';');
        let Some((name, value)) = fields.next().and_then(|v| v.trim().split_once('=')) else {
            return Ok(());
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
            || value.bytes().any(|b| b < 32 || b == 127)
        {
            return Err("门户 Cookie 格式错误".into());
        }
        let path_only = request_path.split('?').next().unwrap_or("/");
        let mut path = path_only
            .rsplit_once('/')
            .map(|(dir, _)| if dir.is_empty() { "/" } else { dir })
            .unwrap_or("/")
            .to_string();
        let mut secure = false;
        let mut max_age = None;
        for field in fields {
            let (key, val) = field.trim().split_once('=').unwrap_or((field.trim(), ""));
            match key.to_ascii_lowercase().as_str() {
                "domain" if !val.trim_start_matches('.').eq_ignore_ascii_case(host) => {
                    return Ok(())
                }
                "path" if val.starts_with('/') => path = val.into(),
                "secure" => secure = true,
                "max-age" => max_age = val.parse::<i64>().ok(),
                _ => (),
            }
        }
        self.cookies
            .retain(|c| !(c.host.eq_ignore_ascii_case(host) && c.path == path && c.name == name));
        if value.is_empty() || max_age.is_some_and(|n| n <= 0) {
            return Ok(());
        }
        if self.cookies.len() >= 16 {
            return Err("门户 Cookie 数量超过限制".into());
        }
        if self
            .cookies
            .iter()
            .map(|c| c.name.len() + c.value.len())
            .sum::<usize>()
            + name.len()
            + value.len()
            > 8192
        {
            return Err("门户 Cookie 总长度超过限制".into());
        }
        self.cookies.push(Cookie {
            host: host.into(),
            path,
            name: name.into(),
            value: value.into(),
            secure,
            expires: max_age
                .and_then(|n| Instant::now().checked_add(Duration::from_secs(n as u64))),
        });
        Ok(())
    }
}

fn cookie_path_matches(cookie: &str, request: &str) -> bool {
    request == cookie
        || request.starts_with(cookie)
            && (cookie.ends_with('/') || request.as_bytes().get(cookie.len()) == Some(&b'/'))
}

pub fn origin(url: &str) -> Option<String> {
    let (scheme, host, port, _) = http::parse_url(url)?;
    Some(format!(
        "{}://{}:{port}",
        if scheme == http::Scheme::Http {
            "http"
        } else {
            "https"
        },
        host.to_ascii_lowercase()
    ))
}

/// 相对跳转遵循当前页面目录；不接受用户信息、非 HTTP 协议或反斜杠。
pub fn resolve_url(reference: &str, location: &str) -> Option<String> {
    let location = html_unescape(location.trim());
    if !location.starts_with("http://")
        && !location.starts_with("https://")
        && location.split('/').next().unwrap_or("").contains(':')
    {
        return None;
    }
    if location.contains('\\')
        || location
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let url = if location.starts_with("http://") || location.starts_with("https://") {
        location
    } else if location.starts_with("//") {
        format!("{}:{}", reference.split(':').next()?, location)
    } else {
        let base = origin(reference)?;
        let (_, _, _, path) = http::parse_url(reference)?;
        if location.is_empty() || location.starts_with('#') {
            format!("{base}{path}{location}")
        } else if location.starts_with('/') {
            format!("{base}{location}")
        } else if location.starts_with('?') {
            format!("{base}{}{location}", path.split('?').next()?)
        } else {
            let directory = path
                .split('?')
                .next()?
                .rsplit_once('/')
                .map(|(d, _)| d)
                .unwrap_or("");
            let joined = format!("{directory}/{location}");
            let (p, query) = joined.split_once('?').unwrap_or((&joined, ""));
            let mut parts = Vec::new();
            for part in p.split('/') {
                match part {
                    "" | "." => (),
                    ".." => {
                        parts.pop();
                    }
                    _ => parts.push(part),
                }
            }
            format!(
                "{base}/{}{}",
                parts.join("/"),
                if query.is_empty() {
                    String::new()
                } else {
                    format!("?{query}")
                }
            )
        }
    };
    http::parse_url(&url).map(|_| url)
}

pub fn public_url(url: &str) -> String {
    // 查询、片段和路径分号参数都可能携带会话或令牌；日志与状态只保留路径。
    url.split(['?', '#'])
        .next()
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .into()
}

pub fn html_unescape(value: &str) -> String {
    value
        .replace("&amp;", "&")
        .replace("&#38;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cookie_scope_deletion_and_redirects() {
        let mut client = CookieJar::default();
        client
            .store_cookie("campus", "/auth/index", "SID=secret; Path=/auth; HttpOnly")
            .unwrap();
        client
            .store_cookie("campus", "/", "evil=secret; Domain=other")
            .unwrap();
        assert_eq!(client.cookies.len(), 1);
        assert!(cookie_path_matches("/auth", "/auth/login"));
        assert!(!cookie_path_matches("/auth", "/authentication"));
        client
            .store_cookie("campus", "/", "SID=x; Path=/auth; Max-Age=0")
            .unwrap();
        assert!(client.cookies.is_empty());
        assert_eq!(
            resolve_url(
                "http://campus:8001/style/pc/index.jsp",
                "../logon.jsp?x=1&amp;y=2"
            ),
            Some("http://campus:8001/style/logon.jsp?x=1&y=2".into())
        );
        assert!(resolve_url("http://campus/", "javascript:bad").is_none());
        assert!(resolve_url("http://campus/", "http://user:pass@evil/").is_none());
        assert_eq!(
            public_url("http://campus/a;jsessionid=secret?token=secret#frag"),
            "http://campus/a"
        );
    }
}
