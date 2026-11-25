//! 飞Young出口选择：逻辑接口通过 ubus 解析，指定设备失败时绝不回退其他网卡。
use crate::{config::Config, http::Binding, ipdetect};
use std::net::Ipv4Addr;
use std::process::Command;

pub fn resolve(cfg: &Config) -> Result<Binding, String> {
    let name = cfg.wan_iface.as_deref().unwrap_or("auto");
    if name == "auto" {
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
    !name.is_empty()
        && name.len() < 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.:".contains(&b))
}

fn logical_device(name: &str) -> Option<String> {
    if !valid_name(name) {
        return None;
    }
    let output = Command::new("ubus")
        .args([
            "-t",
            "2",
            "call",
            &format!("network.interface.{name}"),
            "status",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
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
