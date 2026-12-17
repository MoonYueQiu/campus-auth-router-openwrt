//! 根据 netifd 的逻辑接口状态诊断上联，并为飞Young选择绑定设备。
use crate::{config::Config, http::Binding, ipdetect};
use std::net::Ipv4Addr;
use std::process::Command;

/// 仅在能确认上联缺少 IPv4 时拦截。ubus 故障或未知拓扑仍由原联网检测判断。
pub fn check_ipv4(cfg: &Config) -> Result<(), String> {
    let name = cfg.wan_iface.as_deref().unwrap_or("auto");
    if !valid_name(name) {
        return Ok(());
    }
    let dump = ubus("network.interface", "dump");
    let interfaces = dump.as_ref().and_then(|v| v["interface"].as_array());
    let missing = if name.eq_ignore_ascii_case("auto") {
        interfaces.and_then(|items| missing_auto_uplink(items))
    } else if let Some(iface) =
        interfaces.and_then(|items| items.iter().find(|v| v["interface"] == name))
    {
        (has_ipv4(iface) == Some(false)).then(|| name.to_owned())
    } else if std::path::Path::new("/sys/class/net").join(name).is_dir() {
        device_binding(name).is_err().then(|| name.to_owned())
    } else if interfaces.is_some() {
        return Err(format!(
            "未找到上联接口 {name}，请在「网络与守护」核对上联接口名。"
        ));
    } else {
        None
    };
    if let Some(label) = missing {
        return Err(format!("上联接口 {label} 尚未获取可用 IPv4 地址，请检查网线或无线中继连接，以及 DHCP 或静态地址配置。"));
    }
    Ok(())
}

fn has_ipv4(iface: &serde_json::Value) -> Option<bool> {
    if iface["up"] == false {
        return Some(false);
    }
    if let Some(addresses) = iface["ipv4-address"].as_array() {
        return Some(addresses.iter().any(|entry| {
            entry["address"]
                .as_str()
                .is_some_and(ipdetect::is_usable_ipv4)
        }));
    }
    let device = iface["l3_device"]
        .as_str()
        .or_else(|| iface["device"].as_str())?;
    valid_name(device).then(|| device_binding(device).is_ok())
}

fn missing_auto_uplink(items: &[serde_json::Value]) -> Option<String> {
    let mut missing = Vec::new();
    for iface in items {
        let Some(name) = iface["interface"].as_str() else {
            continue;
        };
        if matches!(name, "wan" | "wwan") {
            if has_ipv4(iface) != Some(false) {
                return None;
            }
            missing.push(name);
        } else if iface["route"].as_array().is_some_and(|routes| {
            routes
                .iter()
                .any(|route| route["target"] == "0.0.0.0" && route["mask"] == 0)
        }) && has_ipv4(iface) == Some(true)
        {
            // 自定义逻辑接口可能承担默认出口，不能因未使用的 wan 断开而阻止认证。
            return None;
        }
    }
    (!missing.is_empty()).then(|| missing.join(" / "))
}

pub fn resolve(cfg: &Config) -> Result<Binding, String> {
    let name = cfg.wan_iface.as_deref().unwrap_or("auto");
    if name.eq_ignore_ascii_case("auto") {
        let candidates: Vec<_> = ["wwan", "wan"]
            .into_iter()
            .filter_map(logical_device)
            .filter_map(|device| device_binding(&device).ok())
            .collect();
        if candidates.len() > 1 && candidates[0].device != candidates[1].device {
            return Err("检测到多个校园上联候选，请明确选择 wan 或 wwan".into());
        }
        if let Some(binding) = candidates.into_iter().next() {
            return Ok(binding);
        }
        if std::path::Path::new("/etc/openwrt_release").exists() {
            return Err("wan/wwan 尚未获得可用校园 IPv4 地址，请检查上联".into());
        }
        // Linux 主机测试/非 OpenWrt 也能按内核路由确定唯一出口；不枚举 LAN 评分。
        let url = if cfg.auth_url.is_empty() {
            &cfg.check_url
        } else {
            &cfg.auth_url
        };
        let (_, host, port, _) = crate::http::parse_url(url).ok_or("无法解析出口探测地址")?;
        let ip = ipdetect::source_ipv4_for(&host, port).ok_or("校园上联尚未获得 IPv4 地址")?;
        let device = ipdetect::list_adapters()
            .into_iter()
            .find(|a| a.ip == ip)
            .ok_or("未找到内核出口设备")?
            .name;
        return device_binding(&device);
    }
    if !valid_name(name) {
        return Err("上联接口名称不合法".into());
    }
    let device = logical_device(name).unwrap_or_else(|| name.to_string());
    device_binding(&device)
}

fn valid_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && name.len() < 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.:".contains(&b))
}

fn ubus(object: &str, method: &str) -> Option<serde_json::Value> {
    let output = Command::new("ubus")
        .args(["-t", "2", "call", object, method])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    serde_json::from_slice(&output.stdout).ok()
}

fn logical_device(name: &str) -> Option<String> {
    if !valid_name(name) {
        return None;
    }
    let value = ubus(&format!("network.interface.{name}"), "status")?;
    if value["up"] != true {
        return None;
    }
    let device = value["l3_device"]
        .as_str()
        .or_else(|| value["device"].as_str())?;
    valid_name(device).then(|| device.into())
}

fn device_binding(device: &str) -> Result<Binding, String> {
    if !valid_name(device) {
        return Err("上联设备名称不合法".into());
    }
    let adapter = ipdetect::list_adapters()
        .into_iter()
        .find(|a| a.name == device && ipdetect::is_usable_ipv4(&a.ip))
        .ok_or_else(|| format!("上联 {device} 尚未获得可用 IPv4；不回退到其他设备"))?;
    Ok(Binding {
        device: device.into(),
        ip: adapter.ip.parse::<Ipv4Addr>().unwrap(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_missing_device_does_not_fallback() {
        let cfg = Config {
            wan_iface: Some("missing-campus".into()),
            ..Config::default()
        };
        assert!(resolve(&cfg).is_err());
        assert!(!valid_name("wan;reboot"));
    }
}
