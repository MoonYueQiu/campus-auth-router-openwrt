//! UCI 配置模型与解析。
//!
//! # 为什么是 UCI 而不是继续用 INI
//!
//! 换成 UCI 的真正收益不是「更 OpenWrt」，而是**省掉一整个 LuCI 配置后端**：
//! 配置既然是 UCI，LuCI 就能用内置的 `uci` RPC 直接读写，配置页不需要写任何自定义
//! ubus 方法。自定义 rpcd 后端只处理运行时查询与操作，包括状态、日志、IP/门户探测、
//! 服务启停和立即认证。
//!
//! 上游的旧版 INI 兼容逻辑（`user_account = ,0,学号@运营商`）已丢弃 —— 新仓库没有存量用户。

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::http;

/// UCI 配置文件路径。
pub const UCI_PATH: &str = "/etc/config/campus-auth-router";

/// 运营商类型。它只表示用户选择的运营商；实际账号后缀由门户模板或显式配置决定。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Operator {
    /// 校园网自有网络
    #[default]
    Campus,
    /// 中国移动
    Cmcc,
    /// 中国联通
    Unicom,
    /// 中国电信
    Telecom,
}

impl Operator {
    pub fn as_str(self) -> &'static str {
        match self {
            Operator::Campus => "campus",
            Operator::Cmcc => "cmcc",
            Operator::Unicom => "unicom",
            Operator::Telecom => "telecom",
        }
    }

    /// 全部运营商，供 UI 下拉框使用。
    pub const ALL: [Operator; 4] = [
        Operator::Campus,
        Operator::Cmcc,
        Operator::Unicom,
        Operator::Telecom,
    ];

    pub fn display(self) -> &'static str {
        match self {
            Operator::Campus => "校园网",
            Operator::Cmcc => "中国移动",
            Operator::Unicom => "中国联通",
            Operator::Telecom => "中国电信",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "campus" => Some(Operator::Campus),
            "cmcc" => Some(Operator::Cmcc),
            "unicom" => Some(Operator::Unicom),
            "telecom" => Some(Operator::Telecom),
            _ => None,
        }
    }
}

impl fmt::Display for Operator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 应用配置。
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    /// OpenWrt 服务的持久化开关；procd 在关闭时停止进程。
    pub enabled: bool,
    pub protocol: String,
    /// JSONP 模板规则。gdufe 仅用于读取旧配置。
    pub portal_preset: String,
    pub auth_url: String,
    /// 可选完整登录页/预请求页 URL。留空按协议和模板推导。
    pub login_page_url: String,
    /// 可选完整在线状态查询 URL。留空时仅 BISTU 模板启用默认查询。
    pub status_url: String,
    /// 可选 HTTPS 自定义 CA 文件（PEM）。空 = 使用系统/webpki 根证书。
    pub tls_ca_file: String,
    /// 可选门户域名解析覆盖 IPv4；不是认证 IP。
    pub portal_resolve_ip: Option<String>,
    /// HTTPS 连接失败时是否允许尝试 HTTP:801；证书错误不降级。
    pub allow_http_fallback: bool,
    /// 锐捷变种：auto、classic、quickauth、sam_sso。
    pub ruijie_variant: String,
    /// 锐捷 ePortal 密码模式：auto、plain、rsa、rsa_mac、rsa_js、rsa_js_mac。
    pub ruijie_password_mode: String,
    /// 锐捷 ePortal 表单编码：auto、single、double。
    pub ruijie_encoding: String,
    /// 锐捷 ePortal 服务出口值；空 = 不额外选择。
    pub ruijie_service: String,
    /// QuickAuth 追加到账号后的学校/运营商后缀，例如 `@kjxyyd`。
    pub ruijie_quickauth_suffix: String,
    pub wlan_user_mac: String,
    /// 认证请求中的 IPv6；`auto` 自动读取上联接口，空值保持 IPv4-only 行为。
    pub wlan_user_ipv6: String,
    pub wlan_user_ssid: String,
    pub jsonp_js_version: String,
    pub jsonp_version: String,
    pub jsonp_callback: String,
    pub jsonp_user_agent: String,
    pub jsonp_accept_language: String,
    pub jsonp_v_mode: String,
    /// 未编码的附加 key=value 列表；用于学校特有的 JSONP 参数。
    pub jsonp_extra: String,
    pub legacy_mkkey: String,
    /// 未编码的 key=value 列表；仅允许已知的老通道参数。
    pub legacy_params: String,
    /// SRun Web 登录参数，来自 `/srun_portal` 请求。
    pub srun_ac_id: String,
    pub srun_n: String,
    pub srun_type: String,
    pub srun_enc: String,
    pub srun_os: String,
    pub srun_name: String,
    pub srun_info_prefix: String,
    pub srun_double_stack: bool,
    pub srun_auto_acid: bool,
    pub srun_auto_enc: bool,
    /// 湖北 school_hbct 新门户；与旧版 WISPr 每日密码不同。
    pub feiyoung_client_type: String,
    pub feiyoung_pwd_type: String,
    pub feiyoung_keepalive: bool,
    pub feiyoung_keepalive_interval: Duration,
    /// 飞Young旧版 WISPr：账号前缀，例如 !^Mdsc0。
    pub feiyoung_wispr_prefix: String,
    /// WISPr 密码模式：static、daily。
    pub feiyoung_wispr_password_mode: String,
    /// WISPr 额外 AidcAuthAttr 等字段，key=value&...，仅白名单键。
    pub feiyoung_wispr_extra: String,
    pub check_url: String,
    pub check_interval: Duration,
    /// WAN 接口名。仅用于 [`crate::ipdetect::detect_local_ip`] 兜底；主路径是 UDP 探测。
    pub wan_iface: Option<String>,
    /// 固定 IP；空 = 自动探测
    pub fixed_ip: Option<String>,
    pub student_id: String,
    pub operator: Operator,
    /// 账号前缀模式：auto、none、custom。
    pub account_prefix_mode: String,
    /// 自定义账号前缀，按门户要求填写，例如 `,0,`。
    pub account_prefix: String,
    /// 运营商后缀模式：auto、none、custom。
    pub account_suffix_mode: String,
    /// 自定义账号后缀，填写精确文本，例如 `@lt`。
    pub account_suffix: String,
    pub password: String,
    pub retry_interval: Duration,
    pub max_retries: u32,
}

pub fn wenzhou_template() -> &'static serde_json::Value {
    static TEMPLATE: std::sync::OnceLock<serde_json::Value> = std::sync::OnceLock::new();
    TEMPLATE.get_or_init(|| {
        serde_json::from_str(include_str!("../assets/drcom-dr1003.json"))
            .expect("内置温州模板格式错误")
    })
}

pub fn valid_header_value(value: &str) -> bool {
    value.len() <= 512 && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

impl Default for Config {
    fn default() -> Self {
        Self {
            // 路由器上默认开启守护 —— 装完就该干活，而不是等用户去点开关
            enabled: true,
            protocol: "eportal_jsonp".into(),
            portal_preset: "generic".into(),
            wlan_user_mac: "000000000000".into(),
            wlan_user_ipv6: String::new(),
            wlan_user_ssid: String::new(),
            jsonp_js_version: "4.1.3".into(),
            jsonp_version: "3015".into(),
            jsonp_callback: "dr1005".into(),
            jsonp_user_agent: String::new(),
            jsonp_accept_language: String::new(),
            jsonp_v_mode: "fixed".into(),
            jsonp_extra: String::new(),
            legacy_mkkey: String::new(),
            legacy_params: "R1=0&R2=0&R3=0&R6=0&para=00".into(),
            srun_ac_id: "5".into(),
            srun_n: "200".into(),
            srun_type: "1".into(),
            srun_enc: "srun_bx1".into(),
            srun_os: "Windows 10".into(),
            srun_name: "windows".into(),
            srun_info_prefix: "SRBX1".into(),
            srun_double_stack: false,
            srun_auto_acid: true,
            srun_auto_enc: true,
            feiyoung_client_type: "pc".into(),
            feiyoung_pwd_type: "1".into(),
            feiyoung_keepalive: true,
            feiyoung_keepalive_interval: Duration::from_secs(300),
            feiyoung_wispr_prefix: "!^Mdsc0".into(),
            feiyoung_wispr_password_mode: "daily".into(),
            feiyoung_wispr_extra: String::new(),
            // 留空而非填占位地址。上游默认值是某校真实门户地址，照抄等于公开自己的学校；
            // 而随便填个假地址又会让未配置的机器拿它去认证。留空 + validate() 报错最诚实。
            auth_url: String::new(),
            login_page_url: String::new(),
            status_url: String::new(),
            tls_ca_file: String::new(),
            portal_resolve_ip: None,
            allow_http_fallback: false,
            ruijie_variant: "auto".into(),
            ruijie_password_mode: "auto".into(),
            ruijie_encoding: "single".into(),
            ruijie_service: String::new(),
            ruijie_quickauth_suffix: String::new(),
            check_url: "http://www.msftconnecttest.com/connecttest.txt".into(),
            check_interval: Duration::from_secs(30),
            // 无线中继通常使用 wwan；auto 监听常见上联，接口名只作兜底。
            wan_iface: Some("auto".into()),
            fixed_ip: None,
            student_id: String::new(),
            operator: Operator::default(),
            account_prefix_mode: "auto".into(),
            account_prefix: String::new(),
            account_suffix_mode: "auto".into(),
            account_suffix: String::new(),
            password: String::new(),
            retry_interval: Duration::from_secs(10),
            max_retries: 3,
        }
    }
}

impl Config {
    pub fn ruijie_sam_recognition(&self) -> bool {
        self.protocol == "ruijie_eportal"
            && (self.ruijie_variant == "sam_sso"
                || self.ruijie_variant == "auto"
                    && crate::sam_sso::known_entry(&self.auth_url).is_some())
    }

    /// 归一化认证地址（generic 模板）。完整 URL 原样保留；裸主机补默认端点。
    pub fn normalize_auth_url(raw: &str) -> String {
        Self::normalize_auth_url_for(raw, "generic")
    }

    /// 按门户模板归一化认证地址。只有裸主机或根路径才补全端口和登录路径；
    /// 已带非根路径的完整 URL 原样保留，避免拼坏自定义端点。
    pub fn normalize_auth_url_for(raw: &str, preset: &str) -> String {
        let s = raw.trim();
        if s.is_empty() {
            return String::new();
        }
        let candidate = if s.contains("://") {
            s.to_string()
        } else if preset == "bistu" {
            format!("https://{s}")
        } else {
            format!("http://{s}")
        };
        let Some((scheme, host, port, path)) = http::parse_url(&candidate) else {
            return s.to_string();
        };
        if !(path.is_empty() || path == "/" || path.starts_with("/?")) {
            return candidate;
        }

        let https = scheme == http::Scheme::Https;
        let after_scheme = candidate.split("://").nth(1).unwrap_or(&candidate);
        let authority = after_scheme
            .split(['/', '?'])
            .next()
            .unwrap_or(after_scheme);
        let explicit_port = authority
            .rsplit_once(':')
            .is_some_and(|(_, value)| value.parse::<u16>().is_ok());
        let port = if explicit_port {
            port
        } else if https {
            if preset == "bistu" {
                802
            } else {
                443
            }
        } else {
            801
        };
        let scheme = if https { "https" } else { "http" };
        format!("{scheme}://{host}:{port}/eportal/portal/login")
    }

    /// 归一化协议地址。preset 只影响 ePortal JSONP 的默认端口。
    pub fn normalize_protocol_url(raw: &str, protocol: &str) -> String {
        Self::normalize_protocol_url_for(raw, protocol, "generic")
    }

    pub fn normalize_protocol_url_for(raw: &str, protocol: &str, preset: &str) -> String {
        if protocol == "ruijie_eportal" {
            let s = raw.trim();
            if s.is_empty() {
                return String::new();
            }
            return if s.contains("://") {
                s.to_string()
            } else {
                format!("http://{s}")
            };
        }
        if protocol == "srun" || protocol == "feiyoung_hbct" || protocol == "feiyoung_wispr" {
            let s = raw.trim();
            if s.is_empty() {
                return String::new();
            }
            let base = if s.contains("://") {
                s.to_string()
            } else {
                format!("http://{s}")
            };
            return base.trim_end_matches('/').to_string();
        }
        if protocol != "eportal_legacy" {
            return Self::normalize_auth_url_for(raw, preset);
        }
        let s = raw.trim();
        // 旧版 HAR 导入曾保存只含 /eportal/ 的老通道登录端点。
        if http::parse_url(s)
            .is_some_and(|(_, _, _, path)| path.ends_with("/eportal/") && !path.contains('?'))
        {
            return format!("{s}?c=ACSetting&a=Login");
        }
        if s.is_empty() || s.contains("/eportal") {
            return s.into();
        }
        let base = if s.contains("://") {
            s.to_string()
        } else {
            format!("http://{s}")
        };
        format!(
            "{}/eportal/?c=ACSetting&a=Login",
            base.trim_end_matches('/')
        )
    }

    /// 认证服务器 origin（scheme + host + 显式端口）。
    pub fn portal_base(&self) -> String {
        let Some((scheme, host, port, _)) = http::parse_url(&self.auth_url) else {
            return self.auth_url.trim_end_matches('/').to_string();
        };
        let scheme = if scheme == http::Scheme::Https {
            "https"
        } else {
            "http"
        };
        let default_port = (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
        if default_port {
            format!("{scheme}://{host}")
        } else {
            format!("{scheme}://{host}:{port}")
        }
    }

    /// 门户的默认端口 origin（443/80），用于页面和状态地址。
    fn portal_origin_default_port(&self) -> Option<String> {
        let (scheme, host, _, _) = http::parse_url(&self.auth_url)?;
        let scheme = if scheme == http::Scheme::Https {
            "https"
        } else {
            "http"
        };
        Some(format!("{scheme}://{host}"))
    }

    /// ePortal 登录页/预请求页地址。用户配置优先；BISTU 默认 443。
    pub fn login_page_url(&self) -> String {
        // SRun/飞Young/锐捷保留各自 URL 规则，不继承 ePortal 的登录页覆盖。
        if matches!(
            self.protocol.as_str(),
            "srun" | "feiyoung_hbct" | "feiyoung_wispr" | "ruijie_eportal"
        ) {
            return self.auth_url.clone();
        }
        if !self.login_page_url.trim().is_empty() {
            return self.login_page_url.trim().to_string();
        }
        if self.protocol == "eportal_legacy" {
            return format!("{}/", self.portal_base());
        }
        if self.protocol == "eportal_jsonp" && self.portal_preset == "bistu" {
            return format!(
                "{}/a79.htm",
                self.portal_origin_default_port()
                    .unwrap_or_else(|| self.portal_base())
            );
        }
        format!("{}/", self.portal_base())
    }

    /// 可选在线状态查询 URL。用户配置优先；BISTU 默认 443。
    pub fn status_url(&self) -> Option<String> {
        if !self.status_url.trim().is_empty() {
            return Some(self.status_url.trim().to_string());
        }
        if self.protocol == "eportal_jsonp" && self.portal_preset == "bistu" {
            return self
                .portal_origin_default_port()
                .map(|origin| format!("{origin}/drcom/chkstatus"));
        }
        None
    }

    /// HTTP 传输选项：自定义 CA 与门户 DNS 覆盖。
    pub fn http_options(&self) -> crate::http::HttpOptions {
        crate::http::HttpOptions {
            tls_ca_file: (!self.tls_ca_file.trim().is_empty())
                .then(|| std::path::PathBuf::from(self.tls_ca_file.trim())),
            portal_dns: self.portal_resolve_ip.as_deref().and_then(|ip| {
                let (_, host, _, _) = http::parse_url(&self.auth_url)?;
                Some((host, ip.parse().ok()?))
            }),
        }
    }

    /// 根据当前协议、门户模板和用户覆盖项生成最终账号。
    ///
    /// `auto` 只使用已知模板规则；`none` 明确不添加；`custom` 使用用户填写的原文。
    /// 运营商枚举不再直接作为后缀，避免把 `unicom` 错当成所有门户都适用的后缀。
    pub fn account_value(&self) -> String {
        self.account_value_for(&self.protocol)
    }

    /// 为指定适配器生成账号；各适配器调用自身协议名，避免测试或旧配置中的
    /// `protocol` 字段顺序影响前缀默认值。
    pub fn account_value_for(&self, protocol: &str) -> String {
        // 飞Young湖北新门户以原始账号登录，不采用 ePortal/SRun 的账号拼接规则。
        if !matches!(protocol, "eportal_jsonp" | "eportal_legacy" | "srun") {
            return self.student_id.clone();
        }
        let prefix = match self.account_prefix_mode.as_str() {
            "none" => "".to_string(),
            "custom" => self.account_prefix.clone(),
            _ if protocol == "eportal_jsonp" => ",0,".to_string(),
            _ => String::new(),
        };
        let suffix = match self.account_suffix_mode.as_str() {
            "none" => String::new(),
            "custom" => self.account_suffix.clone(),
            _ => self.default_account_suffix_for(protocol),
        };
        format!("{prefix}{}{suffix}", self.student_id)
    }

    /// 已知模板的运营商后缀。未知组合保持旧通用规则，以兼容已有配置。
    pub fn default_account_suffix(&self) -> String {
        self.default_account_suffix_for(&self.protocol)
    }

    pub fn default_account_suffix_for(&self, protocol: &str) -> String {
        if protocol == "eportal_jsonp" && self.portal_preset == "bistu" {
            return match self.operator {
                Operator::Campus => String::new(),
                Operator::Telecom => "@dx".into(),
                Operator::Unicom => "@lt".into(),
                // BISTU 当前样本没有验证移动后缀，不能猜测 @yd；暂按校园账号处理。
                Operator::Cmcc => String::new(),
            };
        }
        match self.operator {
            Operator::Campus => String::new(),
            Operator::Cmcc => "@cmcc".into(),
            Operator::Unicom => "@unicom".into(),
            Operator::Telecom => "@telecom".into(),
        }
    }

    // A private portal IP can be reused by other schools. Only infer defaults for
    // this exact endpoint and an untouched JSONP profile; manual mode opts out.
    fn school_options(
        section: &Section,
    ) -> Option<&'static serde_json::Map<String, serde_json::Value>> {
        let get = |key: &str| section.get(key).map(str::trim);
        let url = get("auth_url")?;
        if url.is_empty()
            || get("jsonp_auto_profile").and_then(parse_bool) == Some(false)
            || get("protocol").unwrap_or("eportal_jsonp") != "eportal_jsonp"
            || get("operator").unwrap_or("campus") != "campus"
            || url.contains(['?', '#'])
        {
            return None;
        }
        let school = wenzhou_template();
        if Self::normalize_auth_url(url) != school["auth_url"].as_str()? {
            return None;
        }
        let options = school["options"].as_object()?;
        for key in options.keys().map(String::as_str).chain(["account_suffix"]) {
            let Some(value) = get(key) else { continue };
            let default = match key {
                "portal_preset" => "generic",
                "account_prefix_mode" | "account_suffix_mode" => "auto",
                "wlan_user_mac" => "000000000000",
                "jsonp_callback" => "dr1005",
                "jsonp_js_version" => "4.1.3",
                "jsonp_version" => "3015",
                "jsonp_v_mode" if matches!(value, "fixed" | "random") => continue,
                "jsonp_v_mode" => return None,
                _ => "",
            };
            if value != default {
                return None;
            }
        }
        Some(options)
    }

    /// 解析 UCI 文本。缺失字段保留默认值。
    pub fn parse(text: &str) -> Self {
        let mut sections = parse_uci(text);
        let mut cfg = Config::default();

        // 取名为 main 的节；没有 main 时沿用第一个节
        let index = sections
            .iter()
            .position(|s| s.name.as_deref() == Some("main"))
            .unwrap_or(0);
        let Some(sec) = sections.get_mut(index) else {
            return cfg;
        };
        if let Some(options) = Self::school_options(sec) {
            sec.options.extend(options.iter().map(|(k, v)| {
                (
                    k.clone(),
                    v.as_str().expect("模板参数必须是字符串").to_owned(),
                )
            }));
        }

        if let Some(v) = sec.get("enabled") {
            if let Some(b) = parse_bool(v) {
                cfg.enabled = b;
            }
        }
        // 注意：这里没有「空值就保留默认」的短路 —— 默认本来就是空的，
        // 而显式写空串应当就是「未配置」，由 validate() 报出来。
        if let Some(v) = sec.get("protocol") {
            cfg.protocol = v.trim().into();
        }
        let preset = sec
            .get("portal_preset")
            .filter(|_| cfg.protocol == "eportal_jsonp")
            .map(str::trim);
        // 模板填表时已将北信科默认值与显式参数合并。旧配置仍按原学校规则解释。
        let use_bistu_fields = preset == Some("bistu_fields");
        if let Some(v) = preset {
            cfg.portal_preset = if use_bistu_fields { "bistu" } else { v }.into();
            cfg.apply_portal_preset();
        }
        if let Some(v) = sec.get("auth_url") {
            cfg.auth_url = Config::normalize_protocol_url_for(v, &cfg.protocol, &cfg.portal_preset);
        }
        if let Some(v) = sec.get("login_page_url") {
            cfg.login_page_url = normalize_aux_url(v);
        }
        if let Some(v) = sec.get("status_url") {
            cfg.status_url = normalize_aux_url(v);
        }
        if let Some(v) = sec.get("tls_ca_file") {
            cfg.tls_ca_file = v.trim().to_string();
        }
        if let Some(v) = sec.get("portal_resolve_ip") {
            cfg.portal_resolve_ip = non_empty(v);
        }
        if let Some(v) = sec.get("allow_http_fallback") {
            if let Some(b) = parse_bool(v) {
                cfg.allow_http_fallback = b;
            }
        }
        for (name, field) in [
            ("wlan_user_mac", &mut cfg.wlan_user_mac),
            ("wlan_user_ipv6", &mut cfg.wlan_user_ipv6),
            ("wlan_user_ssid", &mut cfg.wlan_user_ssid),
            ("jsonp_js_version", &mut cfg.jsonp_js_version),
            ("jsonp_version", &mut cfg.jsonp_version),
            ("jsonp_callback", &mut cfg.jsonp_callback),
            ("jsonp_user_agent", &mut cfg.jsonp_user_agent),
            ("jsonp_accept_language", &mut cfg.jsonp_accept_language),
            ("jsonp_v_mode", &mut cfg.jsonp_v_mode),
            ("jsonp_extra", &mut cfg.jsonp_extra),
            ("legacy_mkkey", &mut cfg.legacy_mkkey),
            ("legacy_params", &mut cfg.legacy_params),
            ("account_prefix_mode", &mut cfg.account_prefix_mode),
            ("account_prefix", &mut cfg.account_prefix),
            ("account_suffix_mode", &mut cfg.account_suffix_mode),
            ("account_suffix", &mut cfg.account_suffix),
            ("srun_ac_id", &mut cfg.srun_ac_id),
            ("srun_n", &mut cfg.srun_n),
            ("srun_type", &mut cfg.srun_type),
            ("srun_enc", &mut cfg.srun_enc),
            ("srun_os", &mut cfg.srun_os),
            ("srun_name", &mut cfg.srun_name),
            ("srun_info_prefix", &mut cfg.srun_info_prefix),
            ("feiyoung_client_type", &mut cfg.feiyoung_client_type),
            ("feiyoung_pwd_type", &mut cfg.feiyoung_pwd_type),
            ("feiyoung_wispr_prefix", &mut cfg.feiyoung_wispr_prefix),
            (
                "feiyoung_wispr_password_mode",
                &mut cfg.feiyoung_wispr_password_mode,
            ),
            ("feiyoung_wispr_extra", &mut cfg.feiyoung_wispr_extra),
            ("ruijie_variant", &mut cfg.ruijie_variant),
            ("ruijie_password_mode", &mut cfg.ruijie_password_mode),
            ("ruijie_encoding", &mut cfg.ruijie_encoding),
            ("ruijie_service", &mut cfg.ruijie_service),
            ("ruijie_quickauth_suffix", &mut cfg.ruijie_quickauth_suffix),
        ] {
            if cfg.portal_preset != "generic" && !use_bistu_fields && name.starts_with("jsonp_") {
                continue;
            }
            if let Some(v) = sec.get(name) {
                *field = v.trim().into();
            }
        }
        if cfg.ruijie_encoding == "auto" {
            cfg.ruijie_encoding = "single".into();
        }
        if let Some(v) = sec.get("srun_double_stack") {
            if let Some(b) = parse_bool(v) {
                cfg.srun_double_stack = b;
            }
        }
        if let Some(v) = sec.get("srun_auto_acid") {
            if let Some(b) = parse_bool(v) {
                cfg.srun_auto_acid = b;
            }
        }
        if let Some(v) = sec.get("srun_auto_enc") {
            if let Some(b) = parse_bool(v) {
                cfg.srun_auto_enc = b;
            }
        }
        if let Some(v) = sec.get("feiyoung_keepalive") {
            if let Some(b) = parse_bool(v) {
                cfg.feiyoung_keepalive = b;
            }
        }
        if let Some(v) = sec
            .get("feiyoung_keepalive_interval")
            .and_then(|v| parse_bounded_u64(v, 30, 3600))
        {
            cfg.feiyoung_keepalive_interval = Duration::from_secs(v);
        }
        if let Some(v) = sec.get("check_url") {
            if !v.trim().is_empty() {
                cfg.check_url = v.trim().to_string();
            }
        }
        if let Some(v) = sec
            .get("check_interval")
            .and_then(|v| parse_bounded_u64(v, 1, 86400))
        {
            cfg.check_interval = Duration::from_secs(v);
        }
        if let Some(v) = sec.get("wan_iface") {
            cfg.wan_iface = non_empty(v).map(|v| v.trim().to_string());
        }
        if let Some(v) = sec.get("fixed_ip") {
            cfg.fixed_ip = non_empty(v);
        }
        if let Some(v) = sec.get("student_id") {
            cfg.student_id = v.trim().to_string();
        }
        if let Some(op) = sec.get("operator").and_then(Operator::parse) {
            cfg.operator = op;
        }
        if let Some(v) = sec.get("password") {
            cfg.password = v.to_string();
        }
        if let Some(v) = sec
            .get("retry_interval")
            .and_then(|v| parse_bounded_u64(v, 1, 3600))
        {
            cfg.retry_interval = Duration::from_secs(v);
        }
        if let Some(v) = sec
            .get("max_retries")
            .and_then(|v| parse_bounded_u64(v, 1, 100))
        {
            cfg.max_retries = v as u32;
        }

        cfg
    }

    /// 公开项目验证过的默认参数。预设只改变默认值，后续 UCI 字段仍然覆盖它们。
    pub fn apply_portal_preset(&mut self) {
        match self.portal_preset.as_str() {
            "bistu" => {
                self.jsonp_callback = "dr1004".into();
                self.jsonp_js_version = "4.2.1".into();
                self.jsonp_version = "1907".into();
                self.jsonp_v_mode = "random".into();
                self.jsonp_extra = "wlan_vlan_id=0&authex_enable=undefined".into();
                if self.wlan_user_mac == "000000000000" {
                    self.wlan_user_mac = "auto".into();
                }
                if self.wlan_user_ipv6.is_empty() {
                    self.wlan_user_ipv6 = "auto".into();
                }
            }
            "gdufe" => {
                self.jsonp_callback = "dr1003".into();
                self.jsonp_js_version = "4.1.3".into();
                self.jsonp_v_mode = "random".into();
                self.jsonp_version = "".into();
                self.jsonp_extra = String::new();
            }
            _ => {
                self.portal_preset = "generic".into();
            }
        }
    }

    /// 从文件读取配置。文件不存在时返回默认配置（不写文件 —— 默认配置由 ipk 提供）。
    pub fn load(path: &Path) -> std::io::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(Config::parse(&text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(e),
        }
    }

    /// 默认配置路径。
    pub fn default_path() -> PathBuf {
        PathBuf::from(UCI_PATH)
    }

    /// 校验配置，返回问题列表（空 = 没问题）。
    ///
    /// 供 `campus-auth-router validate` 与 LuCI 的即时反馈使用。
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();

        match self.protocol.as_str() {
            "eportal_jsonp" => {
                if self.wlan_user_mac != "auto"
                    && crate::auth::normalize_mac(&self.wlan_user_mac).is_none()
                {
                    problems
                        .push("认证 MAC 必须为 auto 或 12 位十六进制 MAC（wlan_user_mac）".into());
                }
                if !self.wlan_user_ipv6.is_empty()
                    && !self.wlan_user_ipv6.eq_ignore_ascii_case("auto")
                    && self.wlan_user_ipv6.parse::<std::net::Ipv6Addr>().is_err()
                {
                    problems
                        .push("认证 IPv6 必须为空、auto 或合法 IPv6 地址（wlan_user_ipv6）".into());
                }
                if self.portal_preset != "generic"
                    && self.portal_preset != "bistu"
                    && self.portal_preset != "gdufe"
                {
                    problems.push("Portal 预设必须为 generic、bistu 或 gdufe".into());
                }
                if self.jsonp_callback.trim().is_empty()
                    || self
                        .jsonp_callback
                        .chars()
                        .any(|c| !c.is_ascii_alphanumeric() && c != '_')
                {
                    problems.push("JSONP callback 只能包含字母、数字和下划线".into());
                }
                if !matches!(self.jsonp_v_mode.as_str(), "fixed" | "random" | "timestamp") {
                    problems.push("JSONP v 模式必须为 fixed、random 或 timestamp".into());
                }
                if !valid_header_value(&self.jsonp_user_agent)
                    || !valid_header_value(&self.jsonp_accept_language)
                {
                    problems.push("JSONP 请求头仅支持最多 512 字节的可打印 ASCII 字符".into());
                }
                if crate::auth::jsonp_params(&self.jsonp_extra).is_err() {
                    problems.push(
                        "JSONP 附加参数格式错误，不能覆盖账号、密码、IP、MAC 或 callback".into(),
                    );
                }
            }
            "ruijie_eportal" => {
                if !matches!(
                    self.ruijie_variant.as_str(),
                    "auto" | "classic" | "quickauth" | "sam_sso" | "cuit_cas"
                ) {
                    problems.push(
                        "锐捷变种必须为 auto、classic、quickauth、sam_sso 或 cuit_cas（ruijie_variant）"
                            .into(),
                    );
                }
                if self.ruijie_variant == "cuit_cas"
                    && !crate::cuit_cas::fixed_entry(&self.auth_url)
                {
                    problems.push(
                        "成都 CAS 需要固定门户源站或入口地址，不能包含会话数据（auth_url）".into(),
                    );
                }
                if self.ruijie_variant == "sam_sso"
                    && crate::sam_sso::known_entry(&self.auth_url)
                        .is_some_and(|kind| kind.is_identity())
                {
                    problems.push(
                        "SAM/SSO 的认证地址必须是门户固定入口，不能直接使用独立身份域（auth_url）"
                            .into(),
                    );
                }
                if !matches!(
                    self.ruijie_password_mode.as_str(),
                    "auto" | "plain" | "rsa" | "rsa_mac" | "rsa_js" | "rsa_js_mac"
                ) {
                    problems.push("锐捷密码模式必须为 auto、plain、rsa、rsa_mac、rsa_js 或 rsa_js_mac（ruijie_password_mode）".into());
                }
                if !matches!(self.ruijie_encoding.as_str(), "single" | "double") {
                    problems.push("锐捷表单编码必须为 single 或 double（ruijie_encoding）".into());
                }
                if self.ruijie_service.len() > 128
                    || self.ruijie_service.chars().any(|c| c.is_control())
                {
                    problems.push("锐捷服务值过长或包含控制字符（ruijie_service）".into());
                }
                if self.ruijie_quickauth_suffix.len() > 64
                    || self
                        .ruijie_quickauth_suffix
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace())
                {
                    problems.push(
                        "QuickAuth 账号后缀过长或包含空白/控制字符（ruijie_quickauth_suffix）"
                            .into(),
                    );
                }
            }
            "eportal_legacy" => {
                if self.legacy_mkkey.is_empty() {
                    problems
                        .push("老通道 0MKKey 未填写，须从当前登录请求提取（legacy_mkkey）".into());
                }
                if crate::auth::legacy_params(&self.legacy_params).is_err() {
                    problems.push(
                        "老通道参数格式错误，仅允许 R1/R2/R3/R6/para/v/ver，且不可重复".into(),
                    );
                }
                if !self.auth_url.contains("/eportal/?c=ACSetting&a=Login") {
                    problems
                        .push("老通道须填写 /eportal/?c=ACSetting&a=Login 端点及实际端口".into());
                }
            }
            "srun" => {
                if self.srun_n.trim().is_empty() {
                    problems.push("SRun n 参数未填写（srun_n）".into());
                }
                if self.srun_type.trim().is_empty() {
                    problems.push("SRun type 参数未填写（srun_type）".into());
                }
                if self.srun_enc.trim().is_empty() {
                    problems.push("SRun enc 参数未填写（srun_enc）".into());
                }
                if !self.srun_auto_acid && self.srun_ac_id.trim().is_empty() {
                    problems.push("SRun AC ID 未填写，或开启自动探测（srun_ac_id）".into());
                }
                if self.srun_info_prefix.chars().any(|c| c == '{' || c == '}') {
                    problems.push("SRun info 前缀不能包含大括号".into());
                }
            }
            "feiyoung_wispr" => {
                if self.feiyoung_wispr_prefix.len() > 32
                    || self
                        .feiyoung_wispr_prefix
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace())
                {
                    problems.push(
                        "飞Young WISPr 账号前缀过长或包含空白/控制字符（feiyoung_wispr_prefix）"
                            .into(),
                    );
                }
                if !matches!(
                    self.feiyoung_wispr_password_mode.as_str(),
                    "static" | "daily"
                ) {
                    problems.push("飞Young WISPr 密码模式必须为 static 或 daily（feiyoung_wispr_password_mode）".into());
                }
                if crate::feiyoung_wispr::parse_extra(&self.feiyoung_wispr_extra).is_err() {
                    problems.push(
                        "飞Young WISPr 额外字段格式错误；仅允许 AidcAuthAttrN 或 createAuthorFlag"
                            .into(),
                    );
                }
            }
            "feiyoung_hbct" => {
                if !matches!(self.feiyoung_client_type.as_str(), "pc" | "mobile") {
                    problems.push("飞Young终端形态必须为 pc 或 mobile".into());
                }
                if self.feiyoung_pwd_type.is_empty()
                    || self.feiyoung_pwd_type.len() > 2
                    || !self.feiyoung_pwd_type.bytes().all(|b| b.is_ascii_digit())
                {
                    problems.push("飞Young pwdType 必须为 1-2 位数字，静态密码默认 1".into());
                }
                if self.wan_iface.as_deref().is_none_or(|s| s.is_empty()) {
                    problems.push("飞Young须选择校园上联接口或 auto（wan_iface）".into());
                }
                if !self.auth_url.is_empty() && !self.auth_url.starts_with("http://") {
                    problems.push("本版飞Young绑定出口仅支持 HTTP 门户".into());
                }
                if !self.check_url.starts_with("http://") {
                    problems.push("本版飞Young须使用 HTTP 连通性检测地址".into());
                }
                if !(30..=3600).contains(&self.feiyoung_keepalive_interval.as_secs()) {
                    problems.push("飞Young保活间隔应在 30-3600 秒之间".into());
                }
            }
            _ => problems.push("不支持的认证协议（protocol）".into()),
        }

        if !matches!(
            self.account_prefix_mode.as_str(),
            "auto" | "none" | "custom"
        ) {
            problems.push("账号前缀模式必须为 auto、none 或 custom（account_prefix_mode）".into());
        }
        if !matches!(
            self.account_suffix_mode.as_str(),
            "auto" | "none" | "custom"
        ) {
            problems
                .push("运营商后缀模式必须为 auto、none 或 custom（account_suffix_mode）".into());
        }
        if self.account_prefix_mode == "custom" && !valid_account_component(&self.account_prefix) {
            problems.push(
                "自定义账号前缀不能为空、不能含控制字符且长度不得超过64字节（account_prefix）"
                    .into(),
            );
        }
        if self.account_suffix_mode == "custom" && !valid_account_component(&self.account_suffix) {
            problems.push(
                "自定义账号后缀不能为空、不能含控制字符且长度不得超过64字节（account_suffix）"
                    .into(),
            );
        }

        let sam_recognition = self.ruijie_sam_recognition();
        if self.student_id.trim().is_empty() && !sam_recognition {
            problems.push("账号未填写（student_id）".into());
        }
        if self.password.is_empty() && !sam_recognition {
            problems.push("密码未填写（password）".into());
        }
        if self.auth_url.trim().is_empty()
            && !matches!(self.protocol.as_str(), "feiyoung_hbct" | "feiyoung_wispr")
        {
            problems.push("认证服务器地址未填写（auth_url）".into());
        } else if !self.auth_url.is_empty() {
            if let Err(e) = crate::netcheck::check_url_supported(&self.auth_url) {
                problems.push(format!("认证服务器地址不可用（auth_url）：{e}"));
            }
        }
        if let Err(e) = crate::netcheck::check_url_supported(&self.check_url) {
            problems.push(format!("连通性检测地址不可用（check_url）：{e}"));
        }
        for (label, field, url) in [
            ("登录页地址", "login_page_url", self.login_page_url.as_str()),
            ("状态查询地址", "status_url", self.status_url.as_str()),
        ] {
            if !url.trim().is_empty() && crate::http::parse_url(url.trim()).is_none() {
                problems.push(format!("{label}无法解析（{field}）"));
            }
        }
        if !self.tls_ca_file.trim().is_empty() {
            let path = Path::new(self.tls_ca_file.trim());
            if !path.is_file() {
                problems.push(format!("TLS CA 文件不存在或不可读：{}", path.display()));
            }
        }
        if let Some(ip) = self.portal_resolve_ip.as_deref() {
            if !crate::ipdetect::is_usable_ipv4(ip) {
                problems.push(format!("门户解析 IP 不是可用的 IPv4 地址：{ip}"));
            }
        }
        if let Some(ip) = self.fixed_ip.as_deref() {
            if !crate::ipdetect::is_usable_ipv4(ip) {
                problems.push(format!("fixed_ip 不是可用的 IPv4 地址：{ip}"));
            }
        }

        problems
    }
}

fn normalize_aux_url(raw: &str) -> String {
    let value = raw.trim();
    if value.is_empty() {
        String::new()
    } else if value.contains("://") {
        value.to_string()
    } else {
        format!("http://{value}")
    }
}

fn non_empty(v: &str) -> Option<String> {
    let t = v.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

pub fn valid_account_component(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64 && !value.chars().any(char::is_control)
}

fn parse_bool(v: &str) -> Option<bool> {
    match v.trim() {
        "1" | "true" | "yes" | "on" | "enabled" => Some(true),
        "0" | "false" | "no" | "off" | "disabled" => Some(false),
        _ => None,
    }
}

/// 解析整数并做区间校验；越界返回 None（调用方保留默认值）。
fn parse_bounded_u64(v: &str, lo: u64, hi: u64) -> Option<u64> {
    let n: u64 = v.trim().parse().ok()?;
    (lo..=hi).contains(&n).then_some(n)
}

// ---------------------------------------------------------------------------
// UCI 解析
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct Section {
    name: Option<String>,
    options: Vec<(String, String)>,
}

impl Section {
    fn get(&self, key: &str) -> Option<&str> {
        self.options
            .iter()
            .rev() // 后写的覆盖先写的
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }
}

/// 解析 UCI 文本为节列表。只关心 `option`，`list` 一并按普通键值处理。
fn parse_uci(text: &str) -> Vec<Section> {
    let mut sections: Vec<Section> = Vec::new();

    let mut input = text.chars();
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut started = false;

    while let Some(ch) = input.next() {
        match ch {
            '\\' if quote != Some('\'') => {
                match input.next() {
                    Some('\n') => continue,
                    Some(c) => word.push(c),
                    None => word.push(ch),
                }
                started = true;
            }
            '\'' | '"' if quote.is_none() => {
                quote = Some(ch);
                started = true;
            }
            c if quote == Some(c) => quote = None,
            c if quote.is_some() => word.push(c),
            '#' | ';' | '\n' => {
                if ch == '#' {
                    for c in input.by_ref() {
                        if c == '\n' {
                            break;
                        }
                    }
                }
                if started {
                    words.push(std::mem::take(&mut word));
                }
                apply_uci_command(&mut sections, &words);
                words.clear();
                started = false;
            }
            c if c.is_ascii_whitespace() => {
                if started {
                    words.push(std::mem::take(&mut word));
                }
                started = false;
            }
            c => {
                word.push(c);
                started = true;
            }
        }
    }
    if quote.is_none() {
        if started {
            words.push(word);
        }
        apply_uci_command(&mut sections, &words);
    }
    sections
}

fn apply_uci_command(sections: &mut Vec<Section>, words: &[String]) {
    match words {
        [cmd, _, rest @ ..] if cmd == "config" => sections.push(Section {
            name: rest.first().cloned(),
            options: Vec::new(),
        }),
        [cmd, key, value] if cmd == "option" || cmd == "list" => {
            if let Some(section) = sections.last_mut() {
                section.options.push((key.clone(), value.clone()));
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feiyoung_wispr_parses_optional_portal_and_fields() {
        let cfg = Config::parse(
            "config x 'main'\noption protocol 'feiyoung_wispr'\noption check_url 'http://www.msftconnecttest.com/redirect'\noption student_id 'student'\noption password 'p'\noption feiyoung_wispr_prefix '!^Adcm0'\noption feiyoung_wispr_password_mode 'static'\noption feiyoung_wispr_extra 'AidcAuthAttr3=abc&createAuthorFlag=0'\n",
        );
        assert_eq!(cfg.feiyoung_wispr_prefix, "!^Adcm0");
        assert_eq!(cfg.feiyoung_wispr_password_mode, "static");
        assert_eq!(
            cfg.feiyoung_wispr_extra,
            "AidcAuthAttr3=abc&createAuthorFlag=0"
        );
        assert!(cfg.validate().is_empty(), "{:?}", cfg.validate());

        let cfg = Config {
            feiyoung_wispr_extra: "Password=secret".into(),
            ..cfg
        };
        assert!(!cfg.validate().is_empty());
    }

    #[test]
    fn feiyoung_auto_discovery_defaults_do_not_require_auth_url() {
        let cfg = Config::parse("config x 'main'\noption protocol 'feiyoung_hbct'\noption student_id '18900000000'\noption password 'static-pass'\noption wan_iface 'wwan'\noption check_interval '86400'\n");
        assert!(cfg.validate().is_empty(), "{:?}", cfg.validate());
        assert_eq!(cfg.feiyoung_keepalive_interval.as_secs(), 300);
        assert_eq!(
            Config::normalize_protocol_url(
                "campus:8001/style/school_hbct/pc/index.jsp",
                "feiyoung_hbct"
            ),
            "http://campus:8001/style/school_hbct/pc/index.jsp"
        );
        let cfg = Config {
            feiyoung_client_type: "unknown".into(),
            ..cfg
        };
        assert!(!cfg.validate().is_empty());
    }

    #[test]
    fn validation_does_not_echo_url_secrets() {
        let cfg = Config {
            protocol: "feiyoung_hbct".into(),
            auth_url: "http://user:secret@campus/?paramStr=token-secret".into(),
            check_url: "http://invalid host/?token=check-secret".into(),
            student_id: "18900000000".into(),
            password: "password-secret".into(),
            ..Config::default()
        };
        let problems = cfg.validate().join(";");
        assert!(problems.contains("auth_url") && problems.contains("check_url"));
        assert!(!problems.contains("secret"));
    }

    const SAMPLE: &str = r#"
config campus-auth-router 'main'
	option enabled '1'
	option auth_url 'http://10.0.0.1:801/eportal/portal/login'
	option check_url 'http://www.baidu.com'
	option check_interval '15'
	option wan_iface 'wan'
	option fixed_ip ''
	option operator 'unicom'
	option student_id '12345678'
	option password 'TestPass123'
	option retry_interval '5'
	option max_retries '7'
"#;

    #[test]
    fn parses_full_config() {
        let cfg = Config::parse(SAMPLE);
        assert!(cfg.enabled);
        assert_eq!(cfg.auth_url, "http://10.0.0.1:801/eportal/portal/login");
        assert_eq!(cfg.check_interval, Duration::from_secs(15));
        assert_eq!(cfg.wan_iface.as_deref(), Some("wan"));
        assert_eq!(cfg.fixed_ip, None, "空值应归一为 None");
        assert_eq!(cfg.operator, Operator::Unicom);
        assert_eq!(cfg.student_id, "12345678");
        assert_eq!(cfg.password, "TestPass123");
        assert_eq!(cfg.retry_interval, Duration::from_secs(5));
        assert_eq!(cfg.max_retries, 7);
    }

    #[test]
    fn empty_text_gives_defaults() {
        assert_eq!(Config::parse(""), Config::default());
        assert_eq!(Config::parse("\n# 只有注释\n   \n"), Config::default());
    }

    #[test]
    fn defaults_enabled_on_router() {
        // 路由器上默认应开启守护：装完即工作
        assert!(Config::default().enabled);
    }

    #[test]
    fn interval_bounds_clamped_to_default() {
        let cfg = Config::parse(
            "config campus-auth-router 'main'\n\toption check_interval '86401'\n\toption retry_interval '0'\n\toption max_retries '9999'\n",
        );
        assert_eq!(cfg.check_interval, Duration::from_secs(30));
        assert_eq!(cfg.retry_interval, Duration::from_secs(10));
        assert_eq!(cfg.max_retries, 3);
    }

    #[test]
    fn interval_bounds_edges_accepted() {
        let lo = Config::parse(
            "config x 'main'\n\toption check_interval '1'\n\toption retry_interval '1'\n\toption max_retries '1'\n",
        );
        assert_eq!(lo.check_interval, Duration::from_secs(1));
        assert_eq!(lo.max_retries, 1);

        let hi = Config::parse(
            "config x 'main'\n\toption check_interval '86400'\n\toption retry_interval '3600'\n\toption max_retries '100'\n",
        );
        assert_eq!(hi.check_interval, Duration::from_secs(86400));
        assert_eq!(hi.max_retries, 100);
    }

    #[test]
    fn legacy_har_path_from_previous_releases_recovers_login_action() {
        let cfg = Config::parse("config x 'main'\noption protocol 'eportal_legacy'\noption auth_url 'http://portal.example:801/eportal/'\n");
        assert_eq!(
            cfg.auth_url,
            "http://portal.example:801/eportal/?c=ACSetting&a=Login"
        );
    }

    #[test]
    fn value_quoting_and_escapes() {
        for (encoded, expected) in [
            (r"'it'\''s'", "it's"),
            (r"'back\\slash'", r"back\\slash"),
            (r#""a\"b"tail"#, "a\"btail"),
            (r"a\ b", "a b"),
            ("'a # b' # comment", "a # b"),
            ("'line one\nline two'", "line one\nline two"),
            ("''", ""),
        ] {
            let cfg = Config::parse(&format!("config x 'main'\noption password {encoded}"));
            assert_eq!(cfg.password, expected);
        }
    }

    #[test]
    fn value_with_equals_and_spaces() {
        let cfg = Config::parse(
            "config x 'main'\n\toption password 'a=b c=d'\n\toption student_id 'x y'\n",
        );
        assert_eq!(cfg.password, "a=b c=d");
        assert_eq!(cfg.student_id, "x y");
    }

    #[test]
    fn anonymous_section_still_parsed() {
        // 没有具名节时退回第一个节，避免手写配置漏了 'main' 就整个失效
        let cfg = Config::parse("config campus-auth-router\n\toption student_id 'abc'\n");
        assert_eq!(cfg.student_id, "abc");
    }

    #[test]
    fn later_option_wins() {
        let cfg =
            Config::parse("config x 'main'\n\toption student_id 'a'\n\toption student_id 'b'\n");
        assert_eq!(cfg.student_id, "b");
    }

    #[test]
    fn unicode_values_survive() {
        let cfg = Config::parse("config x 'main'\n\toption student_id '学号123🎯'\n");
        assert_eq!(cfg.student_id, "学号123🎯");
    }

    #[test]
    fn normalize_auth_url_cases() {
        assert_eq!(
            Config::normalize_auth_url("http://10.0.0.1/"),
            "http://10.0.0.1:801/eportal/portal/login"
        );
        assert_eq!(
            Config::normalize_auth_url("10.0.0.1"),
            "http://10.0.0.1:801/eportal/portal/login"
        );
        assert_eq!(
            Config::normalize_auth_url("http://10.0.0.1:8080/"),
            "http://10.0.0.1:8080/eportal/portal/login"
        );
        // 完整地址原样保留
        assert_eq!(
            Config::normalize_auth_url("http://10.0.0.1:801/eportal/portal/login"),
            "http://10.0.0.1:801/eportal/portal/login"
        );
        assert_eq!(Config::normalize_auth_url(""), "");
    }

    #[test]
    fn normalize_https_ports_and_full_paths() {
        assert_eq!(
            Config::normalize_auth_url_for("https://wlan.bistu.edu.cn", "bistu"),
            "https://wlan.bistu.edu.cn:802/eportal/portal/login"
        );
        assert_eq!(
            Config::normalize_auth_url_for("https://wlan.bistu.edu.cn", "generic"),
            "https://wlan.bistu.edu.cn:443/eportal/portal/login"
        );
        assert_eq!(
            Config::normalize_auth_url_for("https://wlan.bistu.edu.cn:802", "generic"),
            "https://wlan.bistu.edu.cn:802/eportal/portal/login"
        );
        assert_eq!(
            Config::normalize_auth_url_for("https://host/custom/login", "generic"),
            "https://host/custom/login"
        );
        assert_eq!(
            Config::normalize_auth_url_for("https://host:802/eportal/portal/login", "generic"),
            "https://host:802/eportal/portal/login"
        );
    }

    #[test]
    fn bistu_page_and_status_use_default_port_while_login_keeps_802() {
        let cfg = Config {
            portal_preset: "bistu".into(),
            auth_url: "https://wlan.bistu.edu.cn:802/eportal/portal/login".into(),
            ..Config::default()
        };
        assert_eq!(cfg.portal_base(), "https://wlan.bistu.edu.cn:802");
        assert_eq!(cfg.login_page_url(), "https://wlan.bistu.edu.cn/a79.htm");
        assert_eq!(
            cfg.status_url().as_deref(),
            Some("https://wlan.bistu.edu.cn/drcom/chkstatus")
        );
    }

    #[test]
    fn user_page_and_status_urls_override_template_defaults() {
        let cfg = Config {
            portal_preset: "bistu".into(),
            auth_url: "https://wlan.bistu.edu.cn:802/eportal/portal/login".into(),
            login_page_url: "https://login.example/a79.htm".into(),
            status_url: "https://status.example/chk".into(),
            ..Config::default()
        };
        assert_eq!(cfg.login_page_url(), "https://login.example/a79.htm");
        assert_eq!(
            cfg.status_url().as_deref(),
            Some("https://status.example/chk")
        );
    }

    #[test]
    fn parses_endpoint_options_and_bistu_urls() {
        let cfg = Config::parse(
            "config x 'main'\noption protocol 'eportal_jsonp'\noption portal_preset 'bistu'\noption auth_url 'wlan.bistu.edu.cn'\noption login_page_url 'https://wlan.bistu.edu.cn/a79.htm'\noption status_url 'https://wlan.bistu.edu.cn/drcom/chkstatus'\noption portal_resolve_ip '10.1.2.3'\noption allow_http_fallback '1'\n",
        );
        assert_eq!(
            cfg.auth_url,
            "https://wlan.bistu.edu.cn:802/eportal/portal/login"
        );
        assert_eq!(cfg.login_page_url(), "https://wlan.bistu.edu.cn/a79.htm");
        assert_eq!(
            cfg.status_url().as_deref(),
            Some("https://wlan.bistu.edu.cn/drcom/chkstatus")
        );
        assert_eq!(cfg.portal_resolve_ip.as_deref(), Some("10.1.2.3"));
        assert!(cfg.allow_http_fallback);
    }

    #[test]
    fn http_options_forward_ca_and_resolve_ip() {
        let cfg = Config {
            auth_url: "https://portal.example:802/login".into(),
            tls_ca_file: "/tmp/campus-ca.pem".into(),
            portal_resolve_ip: Some("10.1.2.3".into()),
            ..Config::default()
        };
        let options = cfg.http_options();
        assert_eq!(
            options.tls_ca_file.as_deref(),
            Some(std::path::Path::new("/tmp/campus-ca.pem"))
        );
        assert_eq!(
            options.resolve_ip_for("PORTAL.example"),
            Some("10.1.2.3".parse().unwrap())
        );
        assert_eq!(options.resolve_ip_for("probe.example"), None);
    }

    #[test]
    fn ruijie_preserves_index_query_and_reads_options() {
        let cfg = Config::parse(
            "config x 'main'\noption protocol 'ruijie_eportal'\noption auth_url 'http://10.0.0.1/eportal/index.jsp?wlanuserip=1.2.3.4&mac=aa'\noption student_id '20240001'\noption password 'p'\noption ruijie_password_mode 'rsa_mac'\noption ruijie_encoding 'double'\noption ruijie_service 'student_mobile'\n",
        );
        assert_eq!(
            cfg.auth_url,
            "http://10.0.0.1/eportal/index.jsp?wlanuserip=1.2.3.4&mac=aa"
        );
        assert_eq!(cfg.ruijie_password_mode, "rsa_mac");
        assert_eq!(cfg.ruijie_encoding, "double");
        assert_eq!(cfg.ruijie_service, "student_mobile");
        assert_eq!(cfg.ruijie_variant, "auto");
        assert_eq!(cfg.ruijie_quickauth_suffix, "");
        assert_eq!(cfg.account_value_for("ruijie_eportal"), "20240001");
    }

    #[test]
    fn legacy_ruijie_encoding_uses_single_default() {
        let cfg = Config::parse("config x 'main'\noption ruijie_encoding 'auto'\n");
        assert_eq!(cfg.ruijie_encoding, "single");
        assert_eq!(Config::default().ruijie_encoding, "single");
    }

    #[test]
    fn parse_quickauth_variant_and_suffix() {
        let cfg = Config::parse(
            "config x 'main'\noption protocol 'ruijie_eportal'\noption auth_url 'http://10.0.0.1'\noption student_id '20240001'\noption password 'p'\noption ruijie_variant 'quickauth'\noption ruijie_password_mode 'plain'\noption ruijie_quickauth_suffix '@kjxyyd'\n",
        );
        assert_eq!(cfg.ruijie_variant, "quickauth");
        assert_eq!(cfg.ruijie_password_mode, "plain");
        assert_eq!(cfg.ruijie_quickauth_suffix, "@kjxyyd");
        assert!(cfg.validate().is_empty(), "{:?}", cfg.validate());
    }

    #[test]
    fn parse_and_validate_sam_sso_variant() {
        let cfg = Config::parse(
            "config x 'main'\noption protocol 'ruijie_eportal'\noption auth_url 'http://10.0.0.1/portal/entry/pc/authenticate'\noption student_id '20240001'\noption password 'p'\noption ruijie_variant 'sam_sso'\n",
        );
        assert_eq!(cfg.ruijie_variant, "sam_sso");
        assert_eq!(cfg.account_value_for("ruijie_eportal"), "20240001");
        assert!(cfg.validate().is_empty(), "{:?}", cfg.validate());
        let no_password = Config {
            student_id: String::new(),
            password: String::new(),
            ..cfg.clone()
        };
        assert!(
            no_password.validate().is_empty(),
            "SAM 一期不应要求未提交的密码: {:?}",
            no_password.validate()
        );
        let bad = Config {
            ruijie_variant: "sso".into(),
            ..cfg
        };
        assert!(bad.validate().join(";").contains("ruijie_variant"));
        let identity = Config {
            protocol: "ruijie_eportal".into(),
            ruijie_variant: "sam_sso".into(),
            auth_url: "https://sso.example/sam-sso/login?flowSessionId=secret".into(),
            ..Config::default()
        };
        assert!(identity.validate().join(";").contains("独立身份域"));
    }

    #[test]
    fn validate_ruijie_modes() {
        let mut cfg = Config {
            protocol: "ruijie_eportal".into(),
            auth_url: "http://10.0.0.1/eportal/index.jsp?wlanuserip=1.2.3.4".into(),
            student_id: "20240001".into(),
            password: "p".into(),
            ..Config::default()
        };
        assert!(cfg.validate().is_empty(), "{:?}", cfg.validate());
        cfg.ruijie_password_mode = "bad".into();
        cfg.ruijie_encoding = "bad".into();
        let errors = cfg.validate().join(";");
        assert!(errors.contains("ruijie_password_mode"));
        assert!(errors.contains("ruijie_encoding"));
    }

    #[test]
    fn legacy_protocol_normalizes_independently_of_option_order() {
        let c = Config::parse("config x 'main'\noption auth_url '10.1.2.3'\noption protocol 'eportal_legacy'\noption legacy_mkkey 'actual-key'\n");
        assert_eq!(c.auth_url, "http://10.1.2.3/eportal/?c=ACSetting&a=Login");
        assert_eq!(c.login_page_url(), "http://10.1.2.3/");
        assert_eq!(c.legacy_mkkey, "actual-key");
        assert_eq!(
            Config::normalize_protocol_url("http://10.1.2.3:801/", "eportal_legacy"),
            "http://10.1.2.3:801/eportal/?c=ACSetting&a=Login"
        );
        assert_eq!(Config::default().protocol, "eportal_jsonp");
    }

    #[test]
    fn switching_away_from_jsonp_ignores_saved_school_preset() {
        let cfg = Config::parse(
            "config x 'main'\noption protocol 'srun'\noption portal_preset 'bistu'\n",
        );
        assert_eq!(cfg.portal_preset, "generic");
        assert_eq!(cfg.wlan_user_mac, Config::default().wlan_user_mac);
    }

    #[test]
    fn editable_bistu_request_fields_keep_the_school_account_and_endpoints() {
        let config = "config x 'main'\noption protocol 'eportal_jsonp'\noption portal_preset 'bistu_fields'\noption auth_url 'wlan.bistu.edu.cn'\noption student_id '123'\noption operator 'telecom'\noption account_prefix_mode 'custom'\noption account_prefix 'stu-'\noption jsonp_callback 'schoolcb'\n";
        let cfg = Config::parse(config);
        assert_eq!(cfg.jsonp_callback, "schoolcb");
        assert_eq!(cfg.jsonp_js_version, "4.2.1");
        assert_eq!(cfg.login_page_url(), "https://wlan.bistu.edu.cn/a79.htm");
        assert_eq!(cfg.account_value(), "stu-123@dx");
        let old = Config::parse(&config.replace("bistu_fields", "bistu"));
        assert_eq!(old.jsonp_callback, "dr1004");
    }

    #[test]
    fn infer_wenzhou_only_with_matching_endpoint_and_unmodified_defaults() {
        let packaged = include_str!("../../../openwrt/files/etc/config/campus-auth-router");
        let base = format!("{packaged}\noption auth_url '10.255.1.1'\n");
        let inferred = Config::parse(&base);
        assert_eq!(inferred.jsonp_callback, "dr1003");
        assert_eq!(inferred.jsonp_v_mode, "fixed");
        assert_eq!(inferred.jsonp_version, "4122");
        assert!(inferred.jsonp_extra.contains("business_type=0"));
        for line in [
            "option protocol 'srun'",
            "option operator 'unicom'",
            "option portal_preset 'manual'",
            "option jsonp_auto_profile '0'",
            "option account_prefix_mode 'none'",
            "option jsonp_v_mode 'timestamp'",
            "option jsonp_user_agent 'Custom'",
            "option auth_url 'http://10.255.1.1:802/'",
            "option auth_url '10.255.1.1?x=1'",
            "option auth_url 'http://10.255.1.1:801/other'",
        ] {
            assert_eq!(
                Config::parse(&format!("{base}{line}")).jsonp_callback,
                "dr1005",
                "{line}"
            );
        }
        assert_eq!(
            Config::parse(&format!("{base}option jsonp_callback 'custom'")).jsonp_callback,
            "custom"
        );
    }

    #[test]
    fn portal_presets_match_public_web_portal_projects() {
        let bistu = Config::parse("config x 'main'\noption portal_preset 'bistu'\n");
        assert_eq!(bistu.jsonp_callback, "dr1004");
        assert_eq!(bistu.jsonp_js_version, "4.2.1");
        assert_eq!(bistu.jsonp_version, "1907");
        assert_eq!(bistu.jsonp_v_mode, "random");
        assert_eq!(bistu.jsonp_extra, "wlan_vlan_id=0&authex_enable=undefined");

        let gdufe = Config::parse("config x 'main'\noption portal_preset 'gdufe'\n");
        assert_eq!(gdufe.jsonp_callback, "dr1003");
        assert_eq!(gdufe.jsonp_js_version, "4.1.3");
        assert_eq!(gdufe.jsonp_v_mode, "random");
        assert!(gdufe.jsonp_extra.is_empty());

        let generic = Config::parse("config x 'main'\noption portal_preset 'generic'\noption jsonp_callback 'custom_cb'\noption jsonp_v_mode 'timestamp'\noption jsonp_extra 'wlan_vlan_id=0'\n");
        assert_eq!(generic.jsonp_callback, "custom_cb");
        assert_eq!(generic.jsonp_v_mode, "timestamp");
        assert_eq!(generic.jsonp_extra, "wlan_vlan_id=0");
    }

    #[test]
    fn account_format_preserves_generic_rules_and_maps_bistu_by_operator() {
        let generic = Config {
            student_id: "user123".into(),
            operator: Operator::Unicom,
            ..Config::default()
        };
        assert_eq!(
            generic.account_value_for("eportal_jsonp"),
            ",0,user123@unicom"
        );
        assert_eq!(
            generic.account_value_for("eportal_legacy"),
            "user123@unicom"
        );
        assert_eq!(generic.account_value_for("srun"), "user123@unicom");
        assert_eq!(generic.account_value_for("feiyoung_hbct"), "user123");

        let bistu = Config {
            student_id: "user123".into(),
            portal_preset: "bistu".into(),
            operator: Operator::Unicom,
            ..Config::default()
        };
        assert_eq!(bistu.account_value_for("eportal_jsonp"), ",0,user123@lt");
        assert_eq!(
            Config {
                operator: Operator::Telecom,
                ..bistu.clone()
            }
            .account_value_for("eportal_jsonp"),
            ",0,user123@dx"
        );
        assert_eq!(
            Config {
                operator: Operator::Campus,
                ..bistu.clone()
            }
            .account_value_for("eportal_jsonp"),
            ",0,user123"
        );
        assert_eq!(
            Config {
                operator: Operator::Cmcc,
                ..bistu
            }
            .account_value_for("eportal_jsonp"),
            ",0,user123"
        );
    }

    #[test]
    fn account_format_modes_can_override_auto_prefix_and_suffix() {
        let cfg = Config::parse("config x 'main'\noption protocol 'eportal_jsonp'\noption portal_preset 'bistu'\noption operator 'unicom'\noption auth_url 'http://10.0.0.1:801/eportal/portal/login'\noption student_id 'user123'\noption password 'pass'\noption account_prefix_mode 'custom'\noption account_prefix ',b,'\noption account_suffix_mode 'custom'\noption account_suffix '@custom-domain'\n");
        assert_eq!(cfg.account_value(), ",b,user123@custom-domain");
        assert_eq!(cfg.validate(), Vec::<String>::new());

        let without_affixes = Config {
            account_prefix_mode: "none".into(),
            account_suffix_mode: "none".into(),
            ..cfg
        };
        assert_eq!(without_affixes.account_value(), "user123");
    }

    #[test]
    fn account_format_rejects_invalid_custom_modes_and_values() {
        let cfg = Config {
            student_id: "user123".into(),
            account_prefix_mode: "unknown".into(),
            account_suffix_mode: "custom".into(),
            account_suffix: "".into(),
            ..Config::default()
        };
        let errors = cfg.validate().join(";");
        assert!(errors.contains("account_prefix_mode"));
        assert!(errors.contains("account_suffix"));
        assert!(!valid_account_component("line\nbreak"));
        assert!(!valid_account_component(&"x".repeat(65)));
    }

    #[test]
    fn portal_base_and_login_page() {
        let mut cfg = Config {
            auth_url: "http://10.0.0.1:801/eportal/portal/login".into(),
            ..Config::default()
        };
        assert_eq!(cfg.portal_base(), "http://10.0.0.1:801");
        assert_eq!(cfg.login_page_url(), "http://10.0.0.1:801/");
        cfg.portal_preset = "bistu".into();
        assert_eq!(cfg.login_page_url(), "http://10.0.0.1/a79.htm");
    }

    #[test]
    fn validate_reports_bad_endpoint_options() {
        let cfg = Config {
            student_id: "user".into(),
            password: "pass".into(),
            auth_url: "https://portal.example/eportal/portal/login".into(),
            tls_ca_file: "/definitely/not/a/ca.pem".into(),
            portal_resolve_ip: Some("not-an-ip".into()),
            login_page_url: "not a url".into(),
            ..Config::default()
        };
        let errors = cfg.validate().join(";");
        assert!(errors.contains("TLS CA"));
        assert!(errors.contains("门户解析 IP"));
        assert!(errors.contains("登录页地址"));
    }

    #[test]
    fn validate_reports_missing_credentials() {
        let cfg = Config::default();
        let problems = cfg.validate();
        assert!(problems.iter().any(|p| p.contains("账号")));
        assert!(problems.iter().any(|p| p.contains("密码")));
    }

    #[test]
    fn empty_auth_url_stays_empty_and_is_reported() {
        // 回归：ipk 里装的是空模板，此时绝不能退回到某个占位地址去认证
        let cfg = Config::parse("config x 'main'\n\toption auth_url ''\n");
        assert_eq!(cfg.auth_url, "");
        assert!(cfg.validate().iter().any(|p| p.contains("认证服务器地址")));
    }

    #[test]
    fn default_auth_url_is_empty() {
        assert_eq!(Config::default().auth_url, "");
    }

    #[test]
    fn validate_accepts_complete_config() {
        let cfg = Config::parse(SAMPLE);
        assert_eq!(cfg.validate(), Vec::<String>::new());
    }

    #[test]
    fn validate_rejects_bad_fixed_ip() {
        let cfg = Config::parse(
            "config x 'main'\n\toption student_id '1'\n\toption password 'p'\n\toption fixed_ip '169.254.1.1'\n",
        );
        assert!(cfg.validate().iter().any(|p| p.contains("fixed_ip")));
    }

    #[test]
    fn operator_parse_and_display() {
        assert_eq!(Operator::parse("UNICOM"), Some(Operator::Unicom));
        assert_eq!(Operator::parse(" cmcc "), Some(Operator::Cmcc));
        assert_eq!(Operator::parse("bogus"), None);
        assert_eq!(Operator::Campus.display(), "校园网");
        assert_eq!(Operator::Telecom.as_str(), "telecom");
        assert_eq!(Operator::ALL.len(), 4);
    }
}
