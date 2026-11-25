//! LuCI 的协议参数模板库。只有管理命令读取此文件，认证进程只读普通 UCI 配置。
use guardian::{auth, feiyoung_wispr, http};
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const MAX_BYTES: usize = 4096;
const MAX_ITEMS: usize = 16;
const ACCOUNT_FIELDS: &str =
    "account_prefix_mode account_prefix account_suffix_mode account_suffix";

fn auto_discovery(protocol: &str) -> bool {
    matches!(protocol, "feiyoung_hbct" | "feiyoung_wispr")
}

// 模板只携带固定入口。动态用户 IP、MAC、Cookie 和令牌由各协议在本机获取。
fn shared_url(url: &str, protocol: &str) -> bool {
    let Some((_, _, _, path)) = http::parse_url(url) else {
        return false;
    };
    !url.contains('#')
        && url.len() <= 1024
        && (protocol != "feiyoung_hbct" || url.starts_with("http://"))
        && path.split_once('?').is_none_or(|(_, query)| {
            query.split('&').all(|pair| {
                pair.split_once('=').is_some_and(|(k, v)| match k {
                    "c" => v == "ACSetting",
                    "a" => v == "Login",
                    "ac_id" => !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()),
                    _ => false,
                })
            })
        })
}

fn library_id(doc: &Value) -> String {
    // 固定的 FNV-1a，与标准库 HashMap 的随机种子无关。
    let mut hash = 0xcbf29ce484222325u64;
    for key in ["protocol", "name"] {
        for byte in doc[key].as_str().unwrap_or_default().bytes().chain([0]) {
            hash = (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3);
        }
    }
    format!("tpl-{hash:016x}")
}

fn valid_id(id: &str) -> bool {
    (1..=40).contains(&id.len())
        && id.as_bytes()[0].is_ascii_lowercase()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.starts_with("builtin-")
}

fn validate(doc: &Value) -> Result<(), String> {
    let obj = doc.as_object().ok_or("模板须为 JSON 对象")?;
    if doc["version"].as_u64() != Some(2)
        || obj.keys().any(|k| {
            !matches!(
                k.as_str(),
                "version" | "name" | "protocol" | "auth_url" | "options"
            )
        })
    {
        return Err("请使用版本 2 的名称、协议、认证服务器地址和可选 options 字段".into());
    }
    let name = doc["name"].as_str().ok_or("缺少模板名称")?;
    if name.trim() != name
        || name.is_empty()
        || name.len() > 96
        || name.chars().any(char::is_control)
    {
        return Err("名称须为 1–96 字节文本，且无首尾空白和控制字符".into());
    }
    let protocol = doc["protocol"].as_str().unwrap_or_default();
    let fields = match protocol {
        "eportal_jsonp" => "portal_preset login_page_url status_url wlan_user_mac wlan_user_ipv6 wlan_user_ssid jsonp_callback jsonp_js_version jsonp_version jsonp_v_mode jsonp_extra",
        "eportal_legacy" => "legacy_mkkey legacy_params",
        "srun" => "srun_ac_id srun_n srun_type srun_enc srun_os srun_name srun_info_prefix srun_double_stack srun_auto_acid srun_auto_enc",
        "ruijie_eportal" => "ruijie_variant ruijie_password_mode ruijie_encoding ruijie_quickauth_suffix",
        "feiyoung_hbct" => "feiyoung_client_type feiyoung_pwd_type feiyoung_keepalive feiyoung_keepalive_interval",
        "feiyoung_wispr" => "feiyoung_wispr_prefix feiyoung_wispr_password_mode feiyoung_wispr_extra",
        _ => return Err("不支持的模板协议".into()),
    };
    let url = doc["auth_url"]
        .as_str()
        .ok_or("缺少认证服务器地址 auth_url")?;
    if !(shared_url(url, protocol) || url.is_empty() && auto_discovery(protocol)) {
        return Err("请填写可分享的固定 HTTP(S) 认证服务器地址，去除个人或会话参数；仅飞Young可留空自动发现".into());
    }
    if protocol == "eportal_legacy"
        && doc["options"]["legacy_mkkey"]
            .as_str()
            .is_none_or(str::is_empty)
    {
        return Err("Dr.COM 老通道需要填写学校登录表单的 legacy_mkkey".into());
    }
    let Some(options) = obj.get("options") else {
        return Ok(());
    };
    let options = options.as_object().ok_or("options 须为对象")?;
    let supports_affixes = matches!(protocol, "eportal_jsonp" | "eportal_legacy" | "srun");
    for (key, value) in options {
        let allowed = key == "check_url"
            || fields.split_whitespace().any(|k| k == key)
            || supports_affixes && ACCOUNT_FIELDS.split_whitespace().any(|k| k == key);
        if !allowed {
            return Err(format!("{protocol} 分享模板不接受字段 {key}"));
        }
        let Some(v) = value.as_str() else {
            return Err(format!("{key} 必须使用字符串"));
        };
        if v.len() > 1024 || v.trim() != v || v.chars().any(char::is_control) {
            return Err(format!("{key} 过长或含控制字符、首尾空白"));
        }
        let valid = match key.as_str() {
            "check_url" | "login_page_url" | "status_url" => {
                (v.is_empty() && key != "check_url") || shared_url(v, protocol)
            }
            "account_prefix_mode" | "account_suffix_mode" => {
                matches!(v, "auto" | "none" | "custom")
            }
            "account_prefix" | "account_suffix" => guardian::config::valid_account_component(v),
            "ruijie_quickauth_suffix" => v.len() <= 64 && !v.chars().any(char::is_whitespace),
            "feiyoung_wispr_prefix" => v.len() <= 32 && !v.chars().any(char::is_whitespace),
            "portal_preset" => matches!(v, "generic" | "bistu"),
            "jsonp_callback" => {
                !v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            }
            "jsonp_v_mode" => matches!(v, "fixed" | "random" | "timestamp"),
            "jsonp_extra" => auth::jsonp_params(v).is_ok(),
            "wlan_user_mac" => matches!(v, "auto" | "000000000000"),
            "wlan_user_ipv6" => matches!(v, "auto" | ""),
            "legacy_params" => auth::legacy_params(v).is_ok(),
            "srun_double_stack" | "srun_auto_acid" | "srun_auto_enc" | "feiyoung_keepalive" => {
                matches!(v, "0" | "1")
            }
            "srun_n" | "srun_type" | "srun_enc" => !v.is_empty(),
            "srun_info_prefix" => !v.contains(['{', '}']),
            "ruijie_variant" => matches!(v, "auto" | "classic" | "quickauth"),
            "ruijie_password_mode" => matches!(
                v,
                "auto" | "plain" | "rsa" | "rsa_mac" | "rsa_js" | "rsa_js_mac"
            ),
            "ruijie_encoding" => matches!(v, "single" | "double"),
            "feiyoung_client_type" => matches!(v, "pc" | "mobile"),
            "feiyoung_pwd_type" => {
                (1..=2).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit())
            }
            "feiyoung_keepalive_interval" => {
                v.parse::<u16>().is_ok_and(|n| (30..=3600).contains(&n))
            }
            "feiyoung_wispr_password_mode" => matches!(v, "daily" | "static"),
            "feiyoung_wispr_extra" => feiyoung_wispr::parse_extra(v).is_ok(),
            _ => true,
        };
        if !valid {
            return Err(format!("字段 {key} 的值不符合模板规范"));
        }
    }
    for (mode, text) in [
        ("account_prefix_mode", "account_prefix"),
        ("account_suffix_mode", "account_suffix"),
    ] {
        match options.get(mode).and_then(Value::as_str) {
            Some("custom") if !options.contains_key(text) => {
                return Err(format!("{mode}=custom 需要同时填写 {text}"))
            }
            Some("auto" | "none") if options.contains_key(text) => {
                return Err(format!("{text} 仅适用于 custom 模式"))
            }
            _ => {}
        }
    }
    Ok(())
}

// 仅转换旧格式。个人选项不会进入预览、应用或分享文件，原始库仍可按旧 ID 删除。
fn from_v1(old: &Value) -> Result<Value, String> {
    let protocol = old["protocol"].as_str().ok_or("旧模板缺少协议")?;
    let mut opts = old["options"]
        .as_object()
        .ok_or("旧模板缺少 options")?
        .clone();
    let url = opts.remove("auth_url").unwrap_or(Value::Null);
    opts.retain(|k, v| match k.as_str() {
        "operator"
        | "account_prefix"
        | "account_prefix_mode"
        | "account_suffix"
        | "account_suffix_mode"
        | "ruijie_service"
        | "ruijie_quickauth_suffix"
        | "feiyoung_wispr_prefix" => false,
        "wlan_user_mac" => matches!(v.as_str(), Some("auto" | "000000000000")),
        "wlan_user_ipv6" => matches!(v.as_str(), Some("auto" | "")),
        "check_url" | "login_page_url" | "status_url" => v
            .as_str()
            .is_some_and(|s| s.is_empty() && k != "check_url" || shared_url(s, protocol)),
        _ => true,
    });
    Ok(json!({"version":2,"name":old["name"],"protocol":protocol,
        "auth_url":url.as_str().filter(|s| shared_url(s,protocol)).unwrap_or(""),"options":opts}))
}

fn normalize_legacy_options(doc: &mut Value) {
    if doc["protocol"] == "ruijie_eportal" && doc["options"]["ruijie_encoding"] == "auto" {
        doc["options"]["ruijie_encoding"] = json!("single");
    }
    if doc["protocol"] == "eportal_jsonp" && doc["options"]["portal_preset"] == "gdufe" {
        let options = doc["options"].as_object_mut().unwrap();
        options.remove("portal_preset");
        options.extend(preset_jsonp_options("gdufe"));
    }
}

fn preset_jsonp_options(preset: &str) -> serde_json::Map<String, Value> {
    let mut cfg = guardian::Config {
        portal_preset: preset.into(),
        ..Default::default()
    };
    cfg.apply_portal_preset();
    [
        ("jsonp_callback", cfg.jsonp_callback),
        ("jsonp_js_version", cfg.jsonp_js_version),
        ("jsonp_version", cfg.jsonp_version),
        ("jsonp_v_mode", cfg.jsonp_v_mode),
        ("jsonp_extra", cfg.jsonp_extra),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), Value::String(value)))
    .collect()
}

fn bistu_template() -> Value {
    let mut options = preset_jsonp_options("bistu");
    for (key, value) in [
        ("portal_preset", "bistu"),
        ("account_prefix_mode", "auto"),
        ("account_suffix_mode", "auto"),
        ("login_page_url", ""),
        ("status_url", ""),
        ("wlan_user_ipv6", "auto"),
        ("wlan_user_mac", "auto"),
    ] {
        options.insert(key.into(), value.into());
    }
    json!({
        "version":2, "id":"builtin-bistu", "builtin":true,
        "name":"北京信息科技大学", "protocol":"eportal_jsonp",
        "auth_url":"https://wlan.bistu.edu.cn:802/eportal/portal/login", "options":options
    })
}

fn list_library(docs: Vec<Value>) -> Result<Value, String> {
    let mut luoyang: Value =
        serde_json::from_str(include_str!("../assets/luoyang-polytechnic.json"))
            .map_err(|e| format!("内置洛阳模板格式错误：{e}"))?;
    luoyang["id"] = json!("builtin-luoyang-srun");
    luoyang["builtin"] = json!(true);
    let mut ready = vec![bistu_template(), luoyang];
    let mut drafts = Vec::new();
    for mut stored in docs {
        let id = stored
            .as_object_mut()
            .and_then(|obj| obj.remove("id"))
            .ok_or("模板库缺少 ID")?;
        let legacy = stored["version"] == 1;
        let stored_url_invalid = stored["options"]["auth_url"]
            .as_str()
            .is_some_and(|s| !s.is_empty());
        let mut doc = if legacy { from_v1(&stored)? } else { stored };
        // 飞Young 仅在旧配置确实指定空地址时自动发现；异常地址不可默默转成自动模式。
        let missing = legacy
            && doc["auth_url"] == ""
            && (!auto_discovery(doc["protocol"].as_str().unwrap_or("")) || stored_url_invalid);
        normalize_legacy_options(&mut doc);
        let valid = validate(&doc);
        if legacy && (missing || valid.is_err()) {
            doc["id"] = id;
            drafts.push(doc);
        } else {
            valid?;
            doc["id"] = id;
            ready.push(doc);
        }
    }
    Ok(json!({"templates":ready,"drafts":drafts}))
}

fn read_library(dir: &Path) -> io::Result<Vec<Value>> {
    let file = match File::open(dir.join("templates.json")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        other => other?,
    };
    let mut bytes = Vec::new();
    file.take((MAX_ITEMS * (MAX_BYTES + 96) + 32) as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_ITEMS * (MAX_BYTES + 96) + 32 {
        return Err(io::Error::other("模板库超出大小限制"));
    }
    let docs: Vec<Value> = serde_json::from_slice(&bytes)?;
    Ok(docs)
}

fn manage(dir: &Path, method: &str, args: &Value) -> Result<Value, String> {
    let io_err = |e: io::Error| e.to_string();
    if method == "template_list" {
        return list_library(read_library(dir).map_err(io_err)?);
    }
    let (id, incoming) = match method {
        "template_import" => {
            let raw = args["content"].as_str().ok_or("缺少模板内容")?;
            if raw.len() > MAX_BYTES {
                return Err("模板超过 4 KiB".into());
            }
            let raw_doc: Value =
                serde_json::from_str(raw).map_err(|e| format!("JSON 格式错误：{e}"))?;
            let mut doc = if raw_doc["version"] == 1 {
                if raw_doc["options"]["auth_url"].as_str().is_some_and(|s| {
                    !s.is_empty() && !shared_url(s, raw_doc["protocol"].as_str().unwrap_or(""))
                }) {
                    return Err("请在旧模板中填写固定认证地址并清除会话参数".into());
                }
                from_v1(&raw_doc)?
            } else {
                raw_doc
            };
            normalize_legacy_options(&mut doc);
            validate(&doc)?;
            let id = library_id(&doc);
            doc["id"] = json!(id);
            (id, Some(doc))
        }
        "template_delete" => (
            args["id"]
                .as_str()
                .filter(|id| valid_id(id))
                .ok_or("自定义模板 ID 无效")?
                .to_owned(),
            None,
        ),
        _ => return Err("未知模板操作".into()),
    };
    fs::create_dir_all(dir).map_err(io_err)?;
    let directory = File::open(dir).map_err(io_err)?;
    // 同一目录锁保护整个读改写过程，关闭 fd 或进程退出时由内核解锁。
    if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let mut docs = read_library(dir).map_err(io_err)?;
    let existing = docs.iter().position(|item| item["id"] == id);
    if let Some(doc) = incoming {
        if existing.is_some()
            || docs
                .iter()
                .any(|item| item["name"] == doc["name"] && item["protocol"] == doc["protocol"])
        {
            return Err("同协议的同名模板已存在，请更改名称或先删除旧模板".into());
        }
        if docs.len() >= MAX_ITEMS {
            return Err("最多可保存 16 个自定义模板".into());
        }
        docs.push(doc);
    } else {
        docs.remove(existing.ok_or("模板已删除或不存在")?);
    }
    let tmp = dir.join("templates.tmp");
    let file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(io_err)?;
    let mut writer = BufWriter::new(&file);
    serde_json::to_writer(&mut writer, &docs).map_err(|e| e.to_string())?;
    writer.flush().map_err(io_err)?;
    file.sync_all().map_err(io_err)?;
    fs::rename(tmp, dir.join("templates.json")).map_err(io_err)?;
    directory.sync_all().map_err(io_err)?;
    Ok(json!({"ok":true,"id":id}))
}

pub fn command(method: &str) -> u8 {
    let reply = (|| {
        let mut bytes = Vec::new();
        // 外层 rpcd 参数是 JSON 字符串，可能使用六字节 Unicode 转义。
        io::stdin()
            .take(32 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() > 32 * 1024 {
            return Err("模板请求过大".to_string());
        }
        let args = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        manage(Path::new("/etc/campus-auth-router"), method, &args)
    })();
    match reply {
        Ok(value) => {
            println!("{value}");
            0
        }
        Err(error) => {
            println!("{}", json!({"error":error}));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(id: &str, protocol: &str, options: Value) -> Value {
        json!({"version":2,"name":id,"protocol":protocol,"auth_url":"http://portal.local","options":options})
    }

    #[test]
    fn rejects_private_unknown_and_out_of_protocol_options() {
        for opts in [
            json!({"password":"x"}),
            json!({"enabled":"1"}),
            json!({"ruijie_service":"x"}),
            json!({"srun_auto_enc":true}),
            json!({"auth_url":"https://user:pw@portal.example"}),
        ] {
            assert!(validate(&sample("school", "srun", opts)).is_err());
        }
        assert!(validate(&sample("school", "srun", json!({"operator":"unicom"}))).is_err());
        assert!(validate(&sample(
            "school",
            "eportal_jsonp",
            json!({"portal_preset":"bistu","jsonp_callback":"abc"})
        ))
        .is_ok());
        assert!(validate(&sample(
            "school",
            "feiyoung_hbct",
            json!({"feiyoung_keepalive_interval":"2"})
        ))
        .is_err());
    }

    #[test]
    fn builtins_are_exportable_and_protected() {
        let library = list_library(Vec::new()).unwrap();
        let items = library["templates"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        for (item, id) in items.iter().zip(["builtin-bistu", "builtin-luoyang-srun"]) {
            let mut exported = item.clone();
            let obj = exported.as_object_mut().unwrap();
            assert_eq!(obj.remove("builtin"), Some(json!(true)));
            assert_eq!(obj.remove("id"), Some(json!(id)));
            assert!(!valid_id(id));
            assert!(validate(&exported).is_ok());
        }
        assert_eq!(items[0]["options"]["portal_preset"], "bistu");
        assert_eq!(items[1]["protocol"], "srun");
        assert_eq!(items[1]["options"]["account_suffix_mode"], "none");
        assert_eq!(items[1]["options"]["srun_ac_id"], "1");
    }

    #[test]
    fn old_school_templates_preserve_jsonp_parameters() {
        let mut old = sample(
            "已有用户模板",
            "eportal_jsonp",
            json!({"portal_preset":"gdufe"}),
        );
        old["id"] = json!("old-school");
        let reply = list_library(vec![old]).unwrap();
        let migrated = reply["templates"].as_array().unwrap().last().unwrap();
        assert_eq!(migrated["id"], "old-school");
        assert!(migrated["options"].get("portal_preset").is_none());
        assert_eq!(migrated["options"]["jsonp_callback"], "dr1003");
        assert_eq!(migrated["options"]["jsonp_v_mode"], "random");
    }

    #[test]
    fn template_account_fields_follow_the_selected_protocol() {
        for protocol in ["srun", "eportal_jsonp", "eportal_legacy"] {
            let mut opts = json!({"account_prefix":"stu-","account_suffix_mode":"custom","account_suffix":"@school"});
            if protocol == "eportal_legacy" {
                opts["legacy_mkkey"] = json!("fixture");
            }
            assert!(validate(&sample("school", protocol, opts)).is_ok());
        }
        for opts in [
            json!({"account_prefix_mode":"custom"}),
            json!({"account_suffix_mode":"custom","account_suffix":""}),
            json!({"account_prefix_mode":"other"}),
            json!({"account_prefix":"学".repeat(22)}),
            json!({"account_suffix_mode":"auto","account_suffix":"@school"}),
        ] {
            assert!(validate(&sample("school", "srun", opts)).is_err());
        }
        assert!(validate(&sample(
            "school",
            "feiyoung_hbct",
            json!({"account_prefix":"stu-"})
        ))
        .is_err());
        assert!(validate(&sample(
            "school",
            "feiyoung_wispr",
            json!({"feiyoung_wispr_prefix":"!^Campus0"})
        ))
        .is_ok());
        assert!(validate(&sample(
            "school",
            "ruijie_eportal",
            json!({"ruijie_variant":"quickauth","ruijie_quickauth_suffix":"@school"})
        ))
        .is_ok());
        let sample_file = include_str!(
            "../../../openwrt/files/www/luci-static/resources/campus-auth-router/template.json"
        );
        assert!(validate(&serde_json::from_str(sample_file).unwrap()).is_ok());
    }

    #[test]
    fn fixed_endpoints_and_personal_fields_are_checked_before_import() {
        let base =
            json!({"version":2,"name":"本校","protocol":"srun","auth_url":"https://school.local"});
        assert!(validate(&base).is_ok());
        for url in [
            "",
            "https://host/index?token=test",
            "https://host/?ac_id=5&mac=personal",
        ] {
            let mut doc = base.clone();
            doc["auth_url"] = json!(url);
            assert!(validate(&doc).is_err());
        }
        for (protocol, key, val) in [
            ("eportal_jsonp", "wlan_user_mac", "001122334455"),
            ("eportal_jsonp", "wlan_user_ipv6", "2001:db8::1"),
            ("ruijie_eportal", "ruijie_service", "cmcc"),
            ("feiyoung_hbct", "ruijie_quickauth_suffix", "@mobile"),
            ("ruijie_eportal", "feiyoung_wispr_prefix", "!^example"),
        ] {
            let mut doc = base.clone();
            doc["protocol"] = json!(protocol);
            doc["options"] = json!({key:val});
            assert!(validate(&doc).is_err());
        }
        let mut auto = base;
        auto["protocol"] = json!("feiyoung_wispr");
        auto["auth_url"] = json!("");
        assert!(validate(&auto).is_ok());
        auto.as_object_mut().unwrap().remove("auth_url");
        assert!(validate(&auto).is_err());
    }

    #[test]
    fn old_templates_remain_manageable_without_exporting_private_fields() {
        let old = |id, protocol, options| json!({"version":1,"id":id,"name":"旧配置","protocol":protocol,"options":options});
        let reply=list_library(vec![
            old("working","eportal_jsonp",json!({"auth_url":"https://school.local","operator":"cmcc","wlan_user_mac":"001122334455","account_suffix":"@private"})),
            old("draft","srun",json!({"srun_n":"200"})),
            old("session","ruijie_eportal",json!({"auth_url":"http://host/?mac=private","ruijie_service":"private"})),
            old("fy","feiyoung_hbct",json!({"auth_url":"","feiyoung_keepalive":"1"}))
        ]).unwrap();
        let custom: Vec<_> = reply["templates"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["builtin"] != true)
            .collect();
        assert_eq!(custom.len(), 2);
        assert_eq!(reply["drafts"].as_array().unwrap().len(), 2);
        assert_eq!(custom[0]["id"], "working");
        assert_eq!(custom[0]["options"], json!({}));
        assert!(!reply.to_string().contains("private"));
    }

    #[test]
    fn stored_ruijie_auto_encoding_reads_as_single() {
        let mut doc = sample(
            "legacy",
            "ruijie_eportal",
            json!({"ruijie_variant":"auto","ruijie_password_mode":"auto","ruijie_encoding":"auto"}),
        );
        doc["id"] = json!("old");
        let library = list_library(vec![doc]).unwrap();
        let entry = library["templates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == "old")
            .unwrap();
        assert_eq!(
            entry["options"],
            json!({"ruijie_variant":"auto","ruijie_password_mode":"auto","ruijie_encoding":"single"})
        );
    }

    #[test]
    fn library_preserves_concurrent_imports_and_protects_existing_items() {
        let dir = std::env::temp_dir().join(format!(
            "campus-template-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let import = |id: &str| {
            manage(
                &dir,
                "template_import",
                &json!({"content":sample(id,"ruijie_eportal",json!({"ruijie_variant":"classic", "ruijie_encoding":"auto"})).to_string()}),
            )
        };
        std::thread::scope(|scope| {
            for n in 0..MAX_ITEMS {
                let import = &import;
                scope.spawn(move || import(&format!("tpl-{n}")).unwrap());
            }
        });
        assert!(import("another").is_err());
        assert!(import("tpl-1").is_err());
        assert!(manage(&dir, "template_delete", &json!({"id":"builtin-classic"})).is_err());
        assert!(manage(
            &dir,
            "template_delete",
            &json!({"id":library_id(&sample("tpl-0","ruijie_eportal",json!({})))})
        )
        .is_ok());
        assert!(import("another").is_ok());
        let list = manage(&dir, "template_list", &Value::Null).unwrap();
        assert_eq!(
            list["templates"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|item| item["builtin"] != true)
                .count(),
            MAX_ITEMS
        );
        assert!(list["templates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["name"] == "another"
                && d["options"]["ruijie_variant"] == "classic"
                && d["options"]["ruijie_encoding"] == "single"));
        fs::remove_dir_all(&dir).unwrap();
    }
}
