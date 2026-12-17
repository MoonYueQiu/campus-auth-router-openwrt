//! 只读的 Portal 探测与配置引导。
//!
//! 探测只读取连通性地址的 HTTP 响应和门户登录页，返回带证据的候选配置。
//! 不尝试提交账号密码，也不猜测加密算法或成功判据。

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::config::Config;
use crate::{http, ipdetect, netcheck};

const TIMEOUT: Duration = Duration::from_secs(8);
const LOAD_CONFIG_TIMEOUT: Duration = Duration::from_secs(4);

/// 探测当前上联的 Portal，并返回 LuCI 可直接展示的 JSON。
pub fn run(cfg: &Config) -> Result<Value, String> {
    crate::egress::check_ipv4(cfg)?;
    if cfg.protocol == "feiyoung_hbct" {
        return crate::feiyoung::probe(cfg);
    }
    if cfg.protocol == "feiyoung_wispr" {
        return crate::feiyoung_wispr::probe(cfg);
    }
    let probe_url = cfg.check_url.trim();
    if http::parse_url(probe_url).is_none() {
        return Err("连通性检测地址无法解析".into());
    }

    let options = cfg.http_options();
    let first = http::get_with(probe_url, TIMEOUT, &options).map_err(|e| e.to_string())?;
    let mut redirect = if (300..400).contains(&first.status) {
        first.header("location").unwrap_or("")
    } else {
        ""
    }
    .to_string();
    if redirect.is_empty() && first.status == 200 {
        redirect = find_url_in_body(&first.body)
            .filter(|url| {
                accepts_body_redirect(probe_url, url) && crate::sam_sso::known_entry(url).is_none()
            })
            .unwrap_or_default();
    }

    let portal_url = if redirect.is_empty() {
        String::new()
    } else {
        crate::web::resolve_url(probe_url, &redirect).ok_or("门户重定向地址无效")?
    };

    let follow = !portal_url.is_empty() && portal_url != probe_url;
    let page = if follow {
        http::get_with(&portal_url, TIMEOUT, &options).ok()
    } else {
        None
    };
    let response = if follow { page.as_ref() } else { Some(&first) };
    let page_status = response.map(|r| r.status);
    let source = response.map_or("", |r| r.body.as_str());
    let location = response
        .filter(|r| (300..400).contains(&r.status))
        .and_then(|r| r.header("location"));
    // SRun 参数前置：即使页面没有 srun 关键字，只要 ac_id + enc 可解析，
    // 也判为 SRun 候选。probe_params 只读，不提交凭据。
    let page_url = if portal_url.is_empty() {
        probe_url
    } else {
        &portal_url
    };
    let mut analysis = analyze_page(source, page_url, location);
    let ac = if analysis.sam_sso.is_none() && !redirect.is_empty() {
        netcheck::extract_ac_params(&redirect)
    } else {
        (String::new(), String::new(), String::new())
    };
    let srun_probe = if analysis.sam_sso.is_none() {
        crate::srun::probe_params(cfg, page_url, source, &redirect)
    } else {
        Default::default()
    };
    if srun_probe.usable() {
        analysis.srun = true;
        analysis.jsonp_url = None;
        analysis.legacy_url = None;
        analysis
            .warnings
            .retain(|warning| !warning.contains("SRun"));
        analysis
            .warnings
            .push("已自动解析 SRun ac_id/enc；仍需核对 n、type、os、name 和 info 前缀".into());
    }
    if srun_probe.ac_id.is_some() || srun_probe.enc.is_some() {
        analysis.srun_ac_id = srun_probe.ac_id.clone();
        analysis.srun_enc = srun_probe.enc.clone();
        analysis.srun_source = srun_probe.source.clone();
    }
    let direct_portal = redirect.is_empty() && first.status == 200 && analysis.recognized();
    // HTTP 200 拦截页的请求主机可能仍是公网探测站。仅将已知门户用作认证目的地。
    let confirmed_host = !redirect.is_empty()
        || http::parse_url(&cfg.auth_url)
            .zip(http::parse_url(page_url))
            .is_some_and(|(auth, page)| auth.1.eq_ignore_ascii_case(&page.1));
    let base = analysis.base_url.clone();
    let load_config = if confirmed_host
        && !analysis.ruijie
        && !analysis.ruijie_quickauth
        && !analysis.ruijie_sso
        && analysis.sam_sso.is_none()
        && !analysis.srun
        && !analysis.wispr
        && (analysis.jsonp_url.is_some()
            || analysis.legacy_url.is_some()
            || source.to_ascii_lowercase().contains("eportal"))
    {
        probe_load_config(cfg, page_url, &redirect, &analysis)
    } else {
        None
    };

    let mut patch = serde_json::Map::new();
    if analysis.srun {
        patch.insert("protocol".into(), json!("srun"));
        if let Some(value) = analysis.srun_ac_id.clone() {
            patch.insert("srun_ac_id".into(), json!(value));
        }
        if let Some(value) = analysis.srun_enc.clone() {
            patch.insert("srun_enc".into(), json!(value));
        }
    }
    if analysis.feiyoung {
        patch.insert("protocol".into(), json!("feiyoung_hbct"));
        patch.insert("auth_url".into(), json!(""));
    }
    if analysis.wispr {
        patch.insert("protocol".into(), json!("feiyoung_wispr"));
        patch.insert("auth_url".into(), json!(""));
    }
    if let Some(url) = analysis
        .jsonp_url
        .clone()
        .or_else(|| analysis.legacy_url.clone())
        .or_else(|| analysis.srun.then(|| base.clone()).flatten())
    {
        patch.insert("auth_url".into(), json!(url));
    }
    if let Some(v) = analysis.callback.clone() {
        patch.insert("jsonp_callback".into(), json!(v));
    }
    if let Some(v) = analysis.js_version.clone() {
        patch.insert("jsonp_js_version".into(), json!(v));
    }
    if let Some(v) = analysis.version.clone() {
        patch.insert("jsonp_version".into(), json!(v));
    }
    if let Some(v) = analysis.v_mode.clone() {
        patch.insert("jsonp_v_mode".into(), json!(v));
    }
    if !analysis.extra.is_empty() {
        patch.insert("jsonp_extra".into(), json!(analysis.extra.join("&")));
    }
    if !ac.2.is_empty() {
        patch.insert("fixed_ip".into(), json!(ac.2));
    }
    if analysis.ruijie {
        patch.insert("protocol".into(), json!("ruijie_eportal"));
        if let Some(url) = base.clone() {
            patch.insert("auth_url".into(), json!(url));
        }
    }
    if analysis.ruijie_quickauth {
        patch.insert("protocol".into(), json!("ruijie_eportal"));
        patch.insert("ruijie_variant".into(), json!("quickauth"));
        patch.insert("ruijie_password_mode".into(), json!("plain"));
        if let Some(url) = base.clone() {
            patch.insert("auth_url".into(), json!(url));
        }
    }
    if let Some(clue) = &analysis.sam_sso {
        patch.insert("protocol".into(), json!("ruijie_eportal"));
        patch.insert("ruijie_variant".into(), json!("sam_sso"));
        // A confirmed portal entry remains usable even if its iframe is on an identity origin.
        let page_entry = crate::sam_sso::clue_for_url(page_url);
        let entry = page_entry
            .as_ref()
            .filter(|c| c.kind == crate::sam_sso::ClueKind::Entry)
            .or_else(|| (clue.kind == crate::sam_sso::ClueKind::Entry).then_some(clue));
        if let Some(entry) = entry {
            if confirmed_host || crate::web::origin(&entry.url) != crate::web::origin(probe_url) {
                patch.insert("auth_url".into(), json!(entry.url));
            }
        }
    }
    let mut warnings = std::mem::take(&mut analysis.warnings);
    if let Some(data) = load_config
        .as_ref()
        .and_then(|value| value.get("patch"))
        .and_then(Value::as_object)
    {
        for (key, value) in data {
            patch.insert(key.clone(), value.clone());
        }
    } else if analysis.jsonp_url.is_some() || analysis.legacy_url.is_some() {
        warnings.push("未能读取 loadConfig；端点按页面/重定向推导，请核对端口和路径，尤其是 HTTPS 802 与 443 的分工。".into());
    }

    if direct_portal
        && !confirmed_host
        && analysis.sam_sso.is_none()
        && !analysis.feiyoung
        && !analysis.wispr
    {
        if patch.get("protocol").and_then(Value::as_str) == Some(cfg.protocol.as_str())
            || (cfg.protocol == "eportal_jsonp" && analysis.jsonp_url.is_some())
            || (cfg.protocol == "eportal_legacy" && analysis.legacy_url.is_some())
        {
            patch.remove("auth_url");
        } else {
            patch.insert("auth_url".into(), json!(""));
        }
        warnings.push("检测地址直接返回登录页，请核对学校认证服务器地址后再保存。".into());
    }
    let result_kind = if !redirect.is_empty() || direct_portal || first.status == 511 {
        "portal"
    } else if (200..300).contains(&first.status) {
        "no_portal"
    } else {
        "unknown"
    };

    Ok(json!({
        "ok": true,
        "result_kind": result_kind,
        "probe_url": crate::web::public_url(probe_url),
        "probe_status": first.status,
        // 探测结果会直接进入 LuCI；所有协议统一去掉 query，避免把
        // wlanuserip、token、session 等门户私有参数展示或写入日志。
        "redirect": crate::web::public_url(&redirect),
        "portal_url": crate::web::public_url(if direct_portal { page_url } else { &portal_url }),
        "portal_status": page_status,
        "ac": { "ip": ac.0, "name": ac.1, "user_ip": ac.2 },
        "base_url": if direct_portal || !redirect.is_empty() { base } else { None },
        "detected": {
            "callback": analysis.callback,
            "js_version": analysis.js_version,
            "version": analysis.version,
            "v_mode": analysis.v_mode,
            "extra": analysis.extra,
            "jsonp_url": analysis.jsonp_url,
            "legacy_url": analysis.legacy_url,
            "ruijie": analysis.ruijie,
            "ruijie_quickauth": analysis.ruijie_quickauth,
            "ruijie_sso": analysis.ruijie_sso,
            "ruijie_sam_sso": analysis.sam_sso.is_some(),
            "sam_sso_kind": analysis.sam_sso.as_ref().map(|clue| clue.kind.path()),
            "sam_sso_url": analysis.sam_sso.as_ref().map(|clue| clue.url.clone()),
            "sam_sso_source": analysis.sam_sso.as_ref().map(|clue| clue.source.label()),
            "srun_params": {
                "ac_id": analysis.srun_ac_id,
                "enc": analysis.srun_enc,
                "source": analysis.srun_source,
            },
        },
        "protocols": protocols(&analysis),
        "templates": templates(&analysis),
        "endpoints": load_config.as_ref().and_then(|value| value.get("endpoints")).cloned().unwrap_or_else(|| json!([])),
        "load_config": load_config.as_ref().and_then(|value| value.get("data")).cloned(),
        "config_patch": Value::Object(patch),
        "warnings": warnings,
    }))
}

#[derive(Default)]
struct Analysis {
    base_url: Option<String>,
    callback: Option<String>,
    js_version: Option<String>,
    version: Option<String>,
    v_mode: Option<String>,
    extra: Vec<String>,
    jsonp_url: Option<String>,
    legacy_url: Option<String>,
    srun: bool,
    srun_ac_id: Option<String>,
    srun_enc: Option<String>,
    srun_source: Option<String>,
    ruijie: bool,
    ruijie_quickauth: bool,
    ruijie_sso: bool,
    sam_sso: Option<crate::sam_sso::Clue>,
    feiyoung: bool,
    wispr: bool,
    warnings: Vec<String>,
}

impl Analysis {
    fn recognized(&self) -> bool {
        self.jsonp_url.is_some()
            || self.legacy_url.is_some()
            || self.srun
            || self.ruijie
            || self.ruijie_quickauth
            || self.ruijie_sso
            || self.sam_sso.is_some()
            || self.feiyoung
            || self.wispr
    }
}

#[cfg(test)]
fn analyze_source(source: &str, portal_url: &str) -> Analysis {
    analyze_page(source, portal_url, None)
}

fn analyze_page(source: &str, portal_url: &str, location: Option<&str>) -> Analysis {
    let mut a = Analysis {
        base_url: base_url(portal_url),
        ..Analysis::default()
    };
    if let Some(clue) = crate::sam_sso::inspect_page(portal_url, location, source) {
        if clue.kind.is_identity() {
            a.warnings.push(format!(
                "识别到锐捷{}（{}）；一期只做识别和诊断，不下发账号密码，纯 HTTP 成功链尚缺公开样本",
                clue.kind.label(),
                clue.url
            ));
        } else {
            a.warnings.push(format!(
                "仅识别到锐捷门户入口候选（{}）；尚未确认统一身份流程，一期不提交凭据",
                clue.url
            ));
        }
        a.sam_sso = Some(clue);
        return a;
    }
    let lower = source.to_ascii_lowercase();
    a.srun = lower.contains("srun");
    a.ruijie_quickauth = lower.contains("quickauth");
    a.ruijie_sso =
        lower.contains("login_sso") || lower.contains("lyuapserver") || lower.contains("oauth2.0");
    a.ruijie = !a.srun
        && !a.ruijie_quickauth
        && !a.ruijie_sso
        && (lower.contains("interfacedo")
            || lower.contains("getservices")
            || (lower.contains("querystring") && lower.contains("validcode"))
            || (lower.contains("validcode") && lower.contains("passwordencrypt")));
    a.feiyoung = crate::feiyoung::new_portal(portal_url, source);
    a.wispr = lower.contains("wispaccessgatewayparam");

    // 锐捷和 SRun 页面也可能引用 Dr.COM 的字段。
    if !a.srun && !a.ruijie && !a.ruijie_quickauth && !a.ruijie_sso {
        let url = portal_url.to_ascii_lowercase();
        if lower.contains("eportal") || url.contains("eportal") {
            a.jsonp_url = a
                .base_url
                .as_ref()
                .map(|base| format!("{base}/eportal/portal/login"));
        }
        if lower.contains("acsetting") || lower.contains("drcom") || url.contains("acsetting") {
            a.legacy_url = a
                .base_url
                .as_ref()
                .map(|base| format!("{base}/eportal/?c=ACSetting&a=Login"));
        }
    }
    // 只有确认页面属于 ePortal/老通道后，才读取 JSONP 参数；普通首页
    // 经常包含 `random`、`v=` 等字符串，不能据此生成认证配置草稿。
    let eportal = a.jsonp_url.is_some() || a.legacy_url.is_some();
    if eportal {
        a.callback = find_value(source, &["callback", "jsonp_callback"])
            .or_else(|| find_callback_name(source));
        a.js_version = find_value(source, &["jsVersion", "js_version"]);
        a.version = find_value(source, &["&v", "?v", "version"]);
        if source.contains("Math.random") || lower.contains("random") && lower.contains("v=") {
            a.v_mode = Some("random".into());
            a.version = None;
        } else if a.version.is_some() {
            a.v_mode = Some("fixed".into());
        }
        for key in ["wlan_vlan_id", "authex_enable"] {
            if let Some(v) = find_value(source, &[key]) {
                a.extra.push(format!("{key}={v}"));
            }
        }
    }
    if !a.recognized() {
        a.warnings
            .push("未识别标准 ePortal/SRun 特征，请根据浏览器抓包选择协议并手动填写端点".into());
    }
    if a.srun {
        a.warnings.push("检测到 SRun 页面；请选择 SRun Web，并从浏览器 /srun_portal 请求核对 n、type、acid、enc 和 info 前缀".into());
    }
    if a.feiyoung {
        a.warnings.push("检测到湖北飞Young新门户；选择该协议后将绑定校园出口并动态获取参数，公开源码适配待当前校园实测".into());
    }
    if a.wispr {
        a.warnings.push("检测到飞Young旧版 WISPr/XML；请选择 WISPr 协议并核对密码模式、账号前缀和 AidcAuthAttr 字段".into());
    }
    if a.ruijie {
        a.warnings
            .push("检测到锐捷经典 InterFace.do；SAM/SSO 使用独立的 sam_sso 变种".into());
    }
    if a.ruijie_quickauth {
        a.warnings
            .push("检测到锐捷 QuickAuth quickauth.do；使用明文 GET，密码会出现在 URL 中".into());
    }
    if a.ruijie_sso {
        a.warnings
            .push("检测到锐捷旧版 SSO/CAS；当前未支持该流程".into());
    }
    a
}

fn protocols(a: &Analysis) -> Value {
    json!([
        { "id":"feiyoung_hbct", "available":a.feiyoung, "state":"public_source",
          "label":"飞Young 湖北新门户", "reason":if a.feiyoung { "匹配 school_hbct 新门户；待当前校园实测" } else { "未识别新门户，可手动选择后绑定校园出口探测" } },
        { "id":"feiyoung_wispr", "available":a.wispr, "state":if a.wispr { "detected" } else { "manual" },
          "label":"飞Young 旧版 WISPr", "reason":if a.wispr { "检测到 WISPr/XML；密码模式与额外字段需按当前抓包核对" } else { "未检测到，可手动选择并填写门户地址" } },
        {
            "id": "eportal_jsonp",
            "available": a.jsonp_url.is_some(),
            "state": if a.jsonp_url.is_some() { "detected" } else { "manual" },
            "label": "Dr.COM 新版 JSONP",
            "reason": if a.jsonp_url.is_some() { "已从门户页面识别 ePortal 登录端点" } else { "未识别端点，可手动选择并填写" }
        },
        {
            "id": "eportal_legacy",
            "available": a.legacy_url.is_some(),
            "state": if a.legacy_url.is_some() { "detected_experimental" } else { "manual_unverified" },
            "label": "Dr.COM 老通道 POST",
            "reason": if a.legacy_url.is_some() { "检测到老通道特征；仍需当前网络实测 0MKKey" } else { "当前页面未检测到，仍可手动选择但本版本未实网验证" }
        },
        {
            "id": "srun_web",
            "available": a.srun,
            "state": if a.srun { "detected" } else { "manual" },
            "label": "SRun Web",
            "reason": if a.srun_ac_id.is_some() && a.srun_enc.is_some() {
                "已解析 ac_id/enc；仍需按当前门户核对 n、type、os、name 和 info 前缀"
            } else if a.srun {
                "检测到 SRun 页面；请从浏览器 /srun_portal 请求核对参数"
            } else {
                "未检测到，可手动选择并填写"
            }
        },
        {
            "id": "ruijie_quickauth",
            "available": a.ruijie_quickauth,
            "state": if a.ruijie_quickauth { "detected_basic" } else { "manual_unverified" },
            "label": "锐捷 QuickAuth",
            "reason": if a.ruijie_quickauth { "检测到 quickauth.do；明文 GET，需核对账号后缀和网络参数" } else { "未检测到，可手动选择并填写" }
        },
        {
            "id": "ruijie_sam_sso",
            "available": a.sam_sso.is_some(),
            "state": match &a.sam_sso {
                Some(clue) if clue.kind.is_identity() => "identity_unsupported",
                Some(_) => "entry_candidate",
                None => "manual_unverified",
            },
            "label": "锐捷 SAM / SSO（一期仅识别）",
            "reason": match &a.sam_sso {
                Some(clue) if clue.kind.is_identity() => format!("{} {}；登录流程尚未验证，不下发凭据", clue.kind.label(), clue.url),
                Some(clue) => format!("{}；仅入口线索，需确认后续身份流程", clue.url),
                None => "未检测到 SAM/SSO 入口，可手动选择并填写固定门户地址".into(),
            }
        },
        {
            "id": "ruijie_sso",
            "available": a.ruijie_sso,
            "state": "not_implemented",
            "label": "锐捷旧版 SSO/CAS（尚未实现）",
            "reason": if a.ruijie_sso { "检测到 login_sso/lyuapServer；需独立 SSO 流程" } else { "本版未实现旧版 SSO/CAS" }
        },
        {
            "id": "ruijie_eportal",
            "available": a.ruijie,
            "state": if a.ruijie { "detected_basic" } else { "manual_unverified" },
            "label": "锐捷 ePortal（经典 InterFace.do）",
            "reason": if a.ruijie { "检测到 InterFace.do/getServices 特征；SSO 尚未实现" } else { "未检测到，可手动选择并填写" }
        }
    ])
}

fn templates(a: &Analysis) -> Value {
    let callback = a.callback.as_deref().unwrap_or("");
    let bistu = callback == "dr1004" && a.js_version.as_deref() == Some("4.2.1");
    json!([
        { "id": "generic", "available": true, "state": "manual", "label": "通用", "reason": "始终可选；需要用户确认抓包参数" },
        { "id": "bistu", "available": bistu, "state": if bistu { "matched_reference" } else { "reference_only" }, "label": "北京信息科技大学 · 无线校园网", "reason": if bistu { "callback/jsVersion 与公开 BISTU 样本一致" } else { "公开参数模板，当前页面未匹配" } }
    ])
}

/// 读取 ePortal 的 `loadConfig`，提取端点字段。只读，不提交凭据。
fn probe_load_config(
    cfg: &Config,
    portal_url: &str,
    redirect: &str,
    analysis: &Analysis,
) -> Option<Value> {
    let urls = [
        portal_url,
        redirect,
        analysis.base_url.as_deref().unwrap_or(""),
        cfg.auth_url.as_str(),
    ];
    let host = urls
        .iter()
        .find_map(|url| http::parse_url(url).map(|(_, host, _, _)| host))?;

    let mut origins = Vec::new();
    for url in urls {
        if let Some(origin) = crate::web::origin(url) {
            push_unique_origin(&mut origins, origin);
        }
    }
    for (scheme, port) in [("https", 802u16), ("http", 801), ("https", 443)] {
        push_unique_origin(&mut origins, format!("{scheme}://{host}:{port}"));
    }

    let options = cfg.http_options();
    let mut endpoints = Vec::new();
    for origin in origins {
        let Some((_, host, port, _)) = http::parse_url(&origin) else {
            continue;
        };
        let route_host = options.resolve_ip_for(&host).map(|ip| ip.to_string());
        let client_ip = cfg
            .fixed_ip
            .clone()
            .or_else(|| ipdetect::source_ipv4_for(route_host.as_deref().unwrap_or(&host), port))
            .or_else(|| ipdetect::detect_local_ip(cfg.wan_iface.as_deref()))
            .unwrap_or_default();
        let url = load_config_url(&origin, &client_ip);
        let response = http::get_with(&url, LOAD_CONFIG_TIMEOUT, &options);
        let (reachable, reason) = match &response {
            Ok(response) => (
                (200..300).contains(&response.status),
                format!("HTTP {}", response.status),
            ),
            Err(error) => (false, error.to_string()),
        };
        endpoints.push(json!({
            "origin": origin,
            "url": crate::web::public_url(&url),
            "reachable": reachable,
            "reason": reason,
        }));

        let Ok(response) = response else {
            continue;
        };
        if !(200..300).contains(&response.status) {
            continue;
        }
        let Some(data) = parse_load_config(&response.body) else {
            continue;
        };
        let domain = data
            .get("domain_name")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .unwrap_or(&host)
            .to_string();
        let https = data.get("enable_https").is_some_and(value_is_one);
        let http_port = data
            .get("ep_http_port")
            .and_then(Value::as_str)
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or(801);
        let https_port = data
            .get("ep_https_port")
            .and_then(Value::as_str)
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or(802);
        let port = if https { https_port } else { http_port };
        let scheme = if https { "https" } else { "http" };
        let auth_url = format!("{scheme}://{domain}:{port}/eportal/portal/login");
        let bistu_like =
            portal_url.contains("a79") || analysis.callback.as_deref() == Some("dr1004");
        let page_url = if bistu_like {
            format!("https://{domain}/a79.htm")
        } else {
            String::new()
        };
        let status_url = if bistu_like {
            format!("https://{domain}/drcom/chkstatus")
        } else {
            String::new()
        };

        let mut patch = serde_json::Map::new();
        patch.insert("auth_url".into(), json!(auth_url));
        // 重定向常给出可直接连接的 IPv4 门户；BISTU 的 802 登录使用域名
        // 做 SNI/证书，但开机后校园 DNS 可能尚未可用。把该 IP 作为
        // portal_resolve_ip，既避免 DNS 依赖，又不改变 URL 的证书校验。
        if cfg.portal_resolve_ip.is_none() {
            if let Some(ip) = ipv4_host(portal_url).or_else(|| ipv4_host(redirect)) {
                if ip != domain {
                    patch.insert("portal_resolve_ip".into(), json!(ip));
                }
            }
        }
        if !page_url.is_empty() {
            patch.insert("login_page_url".into(), json!(page_url));
        }
        if !status_url.is_empty() {
            patch.insert("status_url".into(), json!(status_url));
        }
        if data.get("ipv6_state").is_some_and(value_is_one) {
            patch.insert("wlan_user_ipv6".into(), json!("auto"));
        }
        return Some(json!({
            "source_url": crate::web::public_url(&url),
            "data": data,
            "patch": patch,
            "endpoints": endpoints,
        }));
    }

    Some(json!({
        "data": Value::Null,
        "endpoints": endpoints,
    }))
}

fn ipv4_host(url: &str) -> Option<String> {
    let (_, host, _, _) = http::parse_url(url)?;
    host.parse::<std::net::Ipv4Addr>()
        .ok()
        .map(|ip| ip.to_string())
}

fn load_config_url(origin: &str, ip: &str) -> String {
    let v = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        % 10000;
    let ip = crate::auth::urlencode(&base64(ip.as_bytes()));
    format!(
        "{}/eportal/portal/page/loadConfig?callback=dr1001&program_index=&wlan_vlan_id=0&wlan_user_ip={ip}&wlan_user_ipv6=&wlan_user_ssid=&wlan_user_areaid=&wlan_ac_ip=&wlan_ap_mac=000000000000&gw_id=000000000000&jsVersion=4.X&v={v}&lang=zh",
        origin.trim_end_matches('/')
    )
}

fn parse_load_config(body: &str) -> Option<Value> {
    let start = body.find('(')?;
    let end = body.rfind(')')?;
    if start >= end {
        return None;
    }
    let value: Value = serde_json::from_str(&body[start + 1..end]).ok()?;
    let data = value.get("data")?;
    let keys = [
        "enable_https",
        "ep_http_port",
        "ep_https_port",
        "domain_name",
        "login_method",
        "account_prefix",
        "account_suffix",
        "ipv6_state",
        "online_monitor",
        "register_mode",
        "ac_logout",
        "redirect_logout",
        "check_online_method",
    ];
    let mut out = serde_json::Map::new();
    for key in keys {
        if let Some(value) = data.get(key) {
            out.insert(key.into(), value.clone());
        }
    }
    Some(Value::Object(out))
}

fn push_unique_origin(origins: &mut Vec<String>, origin: String) {
    if !origins
        .iter()
        .any(|value| value.eq_ignore_ascii_case(&origin))
    {
        origins.push(origin);
    }
}

fn value_is_one(value: &Value) -> bool {
    value.as_str() == Some("1") || value.as_i64() == Some(1) || value.as_bool() == Some(true)
}

fn base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(n >> 18) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn base_url(url: &str) -> Option<String> {
    let (scheme, host, port, _) = http::parse_url(url)?;
    let default = matches!(
        (scheme, port),
        (http::Scheme::Http, 80) | (http::Scheme::Https, 443)
    );
    Some(if default {
        format!(
            "{}://{}",
            if scheme == http::Scheme::Https {
                "https"
            } else {
                "http"
            },
            host
        )
    } else {
        format!(
            "{}://{}:{}",
            if scheme == http::Scheme::Https {
                "https"
            } else {
                "http"
            },
            host,
            port
        )
    })
}

pub(crate) fn find_url_in_body(body: &str) -> Option<String> {
    // 页面中的绝对 URL 很多只是脚本、图片或样式表资源；只有出现在
    // location/redirect/url= 等导航语境中时，才把它当作门户跳转。
    let lower = body.to_ascii_lowercase();
    let mut best = None;
    for scheme in ["http://", "https://"] {
        let mut from = 0;
        while let Some(offset) = lower[from..].find(scheme) {
            let start = from + offset;
            let tail = &body[start..];
            let end = tail
                .find(|c: char| {
                    c.is_whitespace()
                        || matches!(c, '\"' | '\'' | '<' | '>' | ')' | ']' | ',' | ';')
                })
                .unwrap_or(tail.len());
            let url = tail[..end].trim_end_matches(['.', ':']);
            let context_start = start.saturating_sub(96);
            let context = &lower.as_bytes()[context_start..start];
            let navigation = ["location", "redirect", "url=", "url:"]
                .iter()
                .any(|marker| {
                    context
                        .windows(marker.len())
                        .any(|w| w == marker.as_bytes())
                });
            let static_asset = [
                ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
            ]
            .iter()
            .any(|suffix| url.to_ascii_lowercase().contains(suffix));
            if navigation && !static_asset && http::parse_url(url).is_some() {
                best = Some(url.to_string());
                break;
            }
            from = start + scheme.len();
            if from >= lower.len() {
                break;
            }
        }
        if best.is_some() {
            break;
        }
    }
    best
}

fn accepts_body_redirect(reference: &str, candidate: &str) -> bool {
    let Some((_, reference_host, reference_port, _)) = http::parse_url(reference) else {
        return false;
    };
    let Some((_, candidate_host, candidate_port, path)) = http::parse_url(candidate) else {
        return false;
    };
    if !reference_host.eq_ignore_ascii_case(&candidate_host) || reference_port != candidate_port {
        return true;
    }
    let path = path.to_ascii_lowercase();
    ["eportal", "srun", "portal", "login", "auth", "wlan"]
        .iter()
        .any(|marker| path.contains(marker))
}

fn find_callback_name(source: &str) -> Option<String> {
    let bytes = source.as_bytes();
    for i in 0..bytes.len().saturating_sub(4) {
        if bytes[i] == b'd' && bytes[i + 1..].iter().take(6).all(|b| b.is_ascii_digit()) {
            let end = i
                + 1
                + bytes[i + 1..]
                    .iter()
                    .take(6)
                    .take_while(|b| b.is_ascii_digit())
                    .count();
            if end < bytes.len() && bytes[end] == b'(' {
                return Some(source[i..end].to_string());
            }
        }
    }
    None
}

fn find_value(source: &str, keys: &[&str]) -> Option<String> {
    for key in keys {
        let mut from = 0;
        while let Some(pos) = source[from..].find(key) {
            let start = from + pos + key.len();
            let rest = &source[start..];
            let rest = rest.trim_start_matches([' ', '\t', '\r', '\n', '=', ':', '"', '\'']);
            let end = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '&' | '"' | '\'' | ',' | ';' | ')' | '}')
                })
                .unwrap_or(rest.len());
            if end > 0 {
                let value = rest[..end].trim();
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
            from = start;
            if from >= source.len() {
                break;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feiyoung_and_old_wispr_have_distinct_capabilities() {
        let a = analyze_source(
            "<form action='/page_auth.jsp'><input name='paramStr'></form>",
            "http://campus/style/school_hbct/pc/index.jsp",
        );
        assert!(a.feiyoung && !a.wispr);
        assert!(protocols(&a)
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == "feiyoung_hbct" && p["available"] == true));
        let a = analyze_source("<WISPAccessGatewayParam><Redirect><LoginURL>old</LoginURL></Redirect></WISPAccessGatewayParam>", "http://campus/");
        assert!(a.wispr && !a.feiyoung);
        assert!(protocols(&a)
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == "feiyoung_wispr" && p["available"] == true));
    }

    #[test]
    fn body_url_fallback_ignores_static_assets() {
        let body = r#"<link href="https://cdn.example.test/site.css"><img src="https://cdn.example.test/logo.png">"#;
        assert!(find_url_in_body(body).is_none());
        let body = r#"<script>window.location.href = 'http://portal.example.test/login'</script>"#;
        assert_eq!(
            find_url_in_body(body).as_deref(),
            Some("http://portal.example.test/login")
        );
        assert!(!accepts_body_redirect(
            "http://www.baidu.com",
            "http://www.baidu.com/baidu.html"
        ));
        assert!(accepts_body_redirect(
            "http://campus.test",
            "http://campus.test/eportal/index.jsp"
        ));
        assert!(accepts_body_redirect(
            "http://www.baidu.com",
            "http://portal.campus.test/login"
        ));
    }

    #[test]
    fn generic_page_does_not_emit_eportal_parameters() {
        let a = analyze_source(
            "<script>var random = true; var v = 3015;</script>",
            "http://www.example.test/",
        );
        assert!(a.callback.is_none());
        assert!(a.v_mode.is_none());
        assert!(a.extra.is_empty());
    }

    #[test]
    fn detects_jsonp_fields_and_endpoint() {
        let a = analyze_source(
            "<script>var x='callback=dr1004&jsVersion=4.2.1&v=1907&wlan_vlan_id=0';</script>",
            "http://10.0.0.1:801/eportal/index.jsp",
        );
        assert_eq!(a.callback.as_deref(), Some("dr1004"));
        assert_eq!(a.js_version.as_deref(), Some("4.2.1"));
        assert_eq!(a.version.as_deref(), Some("1907"));
        assert_eq!(
            a.jsonp_url.as_deref(),
            Some("http://10.0.0.1:801/eportal/portal/login")
        );
    }

    #[test]
    fn detects_quickauth_and_sso_variants() {
        let a = analyze_source(
            "<script>url='/quickauth.do?wlanuserip=1&wlanacname=AC'</script>",
            "http://10.0.0.1/",
        );
        assert!(a.ruijie_quickauth);
        assert!(!a.ruijie);
        assert!(a.jsonp_url.is_none());
        let p = protocols(&a).to_string();
        assert!(p.contains("ruijie_quickauth"));

        let a = analyze_source(
            "<script>location.href='/login_sso.jsp'</script>",
            "http://10.0.0.1/",
        );
        assert!(a.ruijie_sso);
        assert!(!a.ruijie);
        assert!(protocols(&a).to_string().contains("ruijie_sso"));
    }

    #[test]
    fn detects_ruijie_without_misclassifying_drcom_jsonp() {
        let a = analyze_source(
            "<script>var queryString='wlanuserip=1'; var validcode=''; InterFace.do?method=login</script>",
            "http://10.0.0.1/eportal/index.jsp?wlanuserip=1",
        );
        assert!(a.ruijie);
        assert!(a.jsonp_url.is_none());
        let protocols = protocols(&a).to_string();
        assert!(protocols.contains("ruijie_eportal"));
        assert!(protocols.contains("锐捷 ePortal"));
    }

    #[test]
    fn srun_hit_clears_eportal_candidate() {
        let a = analyze_source(
            "<script>var srun = 1; var eportal = true;</script>",
            "http://10.0.0.1/eportal/index.jsp",
        );
        assert!(a.srun);
        assert!(a.jsonp_url.is_none());
        assert!(a.legacy_url.is_none());
    }

    #[test]
    fn detects_srun_keywords_including_bare_name() {
        let a = analyze_source("<script>var srun = true;</script>", "http://10.0.0.1/");
        assert!(a.srun);
        let a = analyze_source("<form action='/srun_portal_pc'>", "http://10.0.0.1/");
        assert!(a.srun);
    }

    #[test]
    fn detects_srun_as_supported_candidate() {
        let a = analyze_source("<form action='/srun_portal_pc.php'>", "http://10.0.0.1/");
        assert!(a.srun);
        assert!(a.jsonp_url.is_none());
        let protocols = protocols(&a).to_string();
        assert!(protocols.contains("SRun Web"));
        assert!(protocols.contains("\"available\":true"));
    }

    #[test]
    fn srun_detection_selects_protocol() {
        let a = analyze_source("<form action='/srun_portal_pc.php'>", "http://10.0.0.1/");
        assert!(a.srun);
    }

    #[test]
    fn parses_load_config_endpoint_fields_and_drops_unrelated_secrets() {
        let body = r#"dr1001({"code":1,"data":{"enable_https":"1","ep_http_port":"801","ep_https_port":"802","domain_name":"wlan.bistu.edu.cn","ipv6_state":"1","online_monitor":"1","login_method":"1","dingtalk_password":"should-not-appear"}})"#;
        let data = parse_load_config(body).unwrap();
        assert_eq!(data["enable_https"], "1");
        assert_eq!(data["ep_http_port"], "801");
        assert_eq!(data["ep_https_port"], "802");
        assert_eq!(data["domain_name"], "wlan.bistu.edu.cn");
        assert_eq!(data["ipv6_state"], "1");
        assert!(data.get("dingtalk_password").is_none());
    }

    #[test]
    fn ipv4_host_only_accepts_literal_ipv4() {
        assert_eq!(ipv4_host("http://10.144.49.2/"), Some("10.144.49.2".into()));
        assert_eq!(ipv4_host("https://wlan.bistu.edu.cn:802/"), None);
        assert_eq!(ipv4_host("http://[::1]/"), None);
    }

    #[test]
    fn load_config_url_base64_encodes_client_ip() {
        let url = load_config_url("https://wlan.bistu.edu.cn:802", "10.153.223.76");
        assert!(url.starts_with("https://wlan.bistu.edu.cn:802/eportal/portal/page/loadConfig?"));
        assert!(url.contains("wlan_user_ip=MTAuMTUzLjIyMy43Ng%3D%3D"));
        assert!(url.contains("callback=dr1001"));
    }

    #[test]
    fn origin_with_port_keeps_explicit_port() {
        assert_eq!(
            crate::web::origin("https://wlan.bistu.edu.cn:802/eportal/portal/login").as_deref(),
            Some("https://wlan.bistu.edu.cn:802")
        );
        assert_eq!(
            crate::web::origin("https://wlan.bistu.edu.cn/a79.htm").as_deref(),
            Some("https://wlan.bistu.edu.cn:443")
        );
    }

    #[test]
    fn base64_matches_known_ip() {
        assert_eq!(base64(b"10.153.223.76"), "MTAuMTUzLjIyMy43Ng==");
    }
}
