//! 网络连通性检测与 captive portal 识别。
//!
//! 上游这里自己手写了一份 TcpStream HTTP GET，本仓库已把它抽成 [`crate::http`]，
//! 本模块直接复用 —— 顺带把「状态码 + Location 头」的解析从字符串切分换成了结构化字段。

use std::time::Duration;

use crate::http::{self, Error, Scheme};
use crate::log_warn;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetStatus {
    /// 直连成功
    Connected,
    /// 被劫持到认证门户。`redirect` 是重定向 URL；被 200 拦截时可能为空串
    /// （那时拿不到 `wlanuserip`，认证会退回自行探测 IP）。
    CaptivePortal { redirect: String },
    /// DNS 暂不可用（认证刚成功后常见，DHCP/DNS 未生效）；非硬失败
    DnsPending,
    /// 已确认上联尚无可用 IPv4，等待接口就绪。
    NoIpv4 { reason: String },
    /// 无法联网
    Disconnected { reason: String },
}

/// 从 captive portal 重定向 URL 提取 AC 参数（wlanacip / wlanacname / wlanuserip）。
pub fn extract_ac_params(redirect: &str) -> (String, String, String) {
    let mut fields = (String::new(), String::new(), String::new());
    if let Some((_, query)) = redirect.split_once('?') {
        for (key, value) in
            url::form_urlencoded::parse(query.split('#').next().unwrap_or("").as_bytes())
        {
            let field = match key.to_ascii_lowercase().as_str() {
                "wlanacip" | "wlan_ac_ip" => &mut fields.0,
                "wlanacname" | "wlan_ac_name" => &mut fields.1,
                "wlanuserip" | "wlan_user_ip" => &mut fields.2,
                _ => continue,
            };
            if field.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control) {
                *field = value.into_owned();
            }
        }
    }
    fields
}

fn looks_like_portal(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    [
        "wlanuserip=",
        "wlan_user_ip=",
        "srun_portal",
        "eportal",
        "ac_id=",
        "wispaccessgatewayparam",
        "page_auth.jsp",
        "/sam-sso/",
        "/cas-sso/",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
        || lower.contains("<form") && lower.contains("password")
}

// Known OS probes have a defined response. Schools can also supply their own
// check page, for which ordinary 2xx responses retain their configured meaning.
pub(crate) fn classify(url: &str, resp: &http::Response, strict: bool) -> NetStatus {
    if resp.status == 511 || (300..400).contains(&resp.status) && resp.header("location").is_some()
    {
        return NetStatus::CaptivePortal {
            redirect: resp.header("location").unwrap_or_default().into(),
        };
    }
    let path = url.split(['?', '#']).next().unwrap_or("");
    let expected = if strict {
        crate::cuit_cas::online(resp)
    } else if path.ends_with("/connecttest.txt") {
        resp.status == 200 && resp.body.trim() == "Microsoft Connect Test"
    } else if path.ends_with("/generate_204") || path.ends_with("/gen_204") {
        resp.status == 204
    } else {
        (200..300).contains(&resp.status)
    };
    if resp.status == 200 && (!expected || looks_like_portal(&resp.body)) {
        return NetStatus::CaptivePortal {
            redirect: crate::discover::find_url_in_body(&crate::web::html_unescape(&resp.body))
                .unwrap_or_default(),
        };
    }
    if expected {
        NetStatus::Connected
    } else {
        NetStatus::Disconnected {
            reason: format!("连通性检测返回 HTTP {}", resp.status),
        }
    }
}

/// 检测网络状态。
///
/// 语义与上游一致：**DNS 失败单独成一类**（`DnsPending`），因为刚认证成功、
/// DHCP 还没推 DNS 的时候它会出现，把它当断网会导致立刻重复认证。
pub fn check(url: &str, timeout: Duration) -> NetStatus {
    check_portal(url, timeout, false)
}

pub(crate) fn check_portal(url: &str, timeout: Duration, strict: bool) -> NetStatus {
    match http::get(url, timeout) {
        Ok(resp) => classify(url, &resp, strict),
        Err(Error::Dns(e)) => {
            log_warn!(
                "DNS 解析 {} 失败: {e}（可能认证刚生效，DNS 暂未就绪）",
                crate::web::public_url(url)
            );
            NetStatus::DnsPending
        }
        Err(e) => NetStatus::Disconnected {
            reason: e.to_string(),
        },
    }
}

/// 检测地址是否可用。供 `validate` 子命令提前发现「填了 https 但没编 TLS」这类配置错误。
pub fn check_url_supported(url: &str) -> Result<(), String> {
    match http::parse_url(url) {
        None => Err("无法解析 HTTP 地址".into()),
        Some((Scheme::Https, ..)) => {
            #[cfg(feature = "tls")]
            {
                Ok(())
            }
            #[cfg(not(feature = "tls"))]
            {
                Err("地址是 HTTPS，但当前二进制未编译 TLS 支持".into())
            }
        }
        Some((Scheme::Http, ..)) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_ac_params_full() {
        let (ip, name, user) = extract_ac_params(
            "http://10.0.0.1/a79.htm?wlanuserip=10.20.30.42&wlanacname=&wlanacip=10.0.0.2",
        );
        assert_eq!(ip, "10.0.0.2");
        assert_eq!(name, "");
        assert_eq!(user, "10.20.30.42");
    }

    #[test]
    fn extract_ac_params_missing_and_case() {
        let (ip, name, user) = extract_ac_params("http://x/a.htm?WLANACIP=1.2.3.4&WlanAcName=AC1");
        assert_eq!(ip, "1.2.3.4");
        assert_eq!(name, "AC1");
        assert_eq!(user, "");
    }

    #[test]
    fn extract_ac_params_no_query() {
        let (ip, name, user) = extract_ac_params("http://x/a.htm");
        assert_eq!((ip.as_str(), name.as_str(), user.as_str()), ("", "", ""));
    }

    #[test]
    fn known_probes_require_the_expected_content() {
        let mut resp = http::Response {
            status: 200,
            body: "<html>请登录</html>".into(),
            headers: vec![],
        };
        for url in ["http://probe/generate_204", "http://probe/connecttest.txt"] {
            assert!(matches!(
                classify(url, &resp, false),
                NetStatus::CaptivePortal { .. }
            ));
        }
        resp.body = "Microsoft Connect Test".into();
        assert_eq!(
            classify("http://probe/connecttest.txt", &resp, false),
            NetStatus::Connected
        );
        resp.body = "<FORM><INPUT TYPE=PASSWORD></FORM>".into();
        assert!(matches!(
            classify("http://custom/check", &resp, false),
            NetStatus::CaptivePortal { .. }
        ));
    }

    #[test]
    fn portal_markers() {
        assert!(looks_like_portal(
            "<script>location.href='a79.htm?wlanuserip=1.2.3.4'</script>"
        ));
        assert!(looks_like_portal("<form action='/srun_portal_pc.php'>"));
        assert!(!looks_like_portal("<html><body>hello</body></html>"));
    }

    #[test]
    fn dns_pending_is_not_disconnected() {
        let s = NetStatus::DnsPending;
        assert!(matches!(s, NetStatus::DnsPending));
        assert_ne!(s, NetStatus::Disconnected { reason: "x".into() });
    }

    #[test]
    fn unreachable_host_is_disconnected_not_dns_pending() {
        // 保留地址段，能解析但连不上 → 应是 Disconnected
        let s = check("http://192.0.2.1/", Duration::from_millis(300));
        assert!(
            matches!(s, NetStatus::Disconnected { .. }),
            "期望 Disconnected，实得 {s:?}"
        );
    }

    #[test]
    fn check_url_supported_accepts_http() {
        assert!(check_url_supported("http://www.baidu.com").is_ok());
        assert!(check_url_supported("not a url").is_err());
        assert!(
            !check_url_supported("http://user:secret@campus/?paramStr=token-secret")
                .unwrap_err()
                .contains("secret")
        );
    }

    #[test]
    fn check_url_supported_https_depends_on_feature() {
        let r = check_url_supported("https://example.com");
        #[cfg(feature = "tls")]
        assert!(r.is_ok());
        #[cfg(not(feature = "tls"))]
        assert!(
            r.is_err(),
            "未开 tls feature 时应提前报错而不是运行期才发现"
        );
    }
}
