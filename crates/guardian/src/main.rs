//! 命令行入口。
//!
//! 命令行参数保持轻量手动解析，提供 run、auth、status、check、detect-ip、discover 和 validate。
//!
//! 退出码（供脚本与 LuCI 后端判断）：
//!
//! | 码 | 含义 |
//! |---|---|
//! | 0 | 成功 / 已在线 / 校验通过 |
//! | 1 | 认证失败，或配置有问题 |
//! | 2 | 用法错误，或网络层失败 |

mod templates;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use guardian::auth::AuthOutcome;
use guardian::config::Config;
use guardian::guardian::{Guardian, STATUS_FILE};
use guardian::netcheck::{self, NetStatus};
use guardian::{http, ipdetect};
use serde_json::json;

const EXIT_OK: u8 = 0;
const EXIT_FAIL: u8 = 1;
const EXIT_USAGE: u8 = 2;

fn main() -> ExitCode {
    ExitCode::from(run())
}

fn run() -> u8 {
    let args = match Args::parse(std::env::args().skip(1)) {
        Ok(Some(args)) => args,
        Ok(None) => return EXIT_OK, // --help / --version 已输出
        Err(msg) => {
            eprintln!("campus-auth-router: {msg}");
            eprintln!("用 --help 查看用法。");
            return EXIT_USAGE;
        }
    };

    match args.cmd.as_str() {
        "template_list" | "template_import" | "template_delete" => templates::command(&args.cmd),
        "run" => cmd_run(&args),
        "auth" => cmd_auth(&args),
        "status" => cmd_status(&args),
        "check" => cmd_check(&args),
        "detect-ip" => cmd_detect_ip(&args),
        "discover" => cmd_discover(&args),
        "ruijie-services" => match load_config(&args) {
            Ok(cfg) => {
                println!("{}", guardian::ruijie::read_services(&cfg));
                EXIT_OK
            }
            Err(code) => code,
        },
        "validate" => cmd_validate(&args),
        other => {
            eprintln!("campus-auth-router: 未知命令 '{other}'");
            eprintln!("用 --help 查看用法。");
            EXIT_USAGE
        }
    }
}

// ---------------------------------------------------------------------------
// 子命令
// ---------------------------------------------------------------------------

/// 前台运行守护进程。procd 会以这个模式拉起它。
fn cmd_run(args: &Args) -> u8 {
    let cfg = match load_config(args) {
        Ok(c) => c,
        Err(code) => return code,
    };

    for p in cfg.validate() {
        guardian::log_warn!("配置有问题: {p}");
    }
    guardian::log_info!(
        "启动守护进程 v{}，配置 {}，守护{}",
        env!("CARGO_PKG_VERSION"),
        args.config.display(),
        if cfg.enabled { "开启" } else { "关闭" }
    );

    match Guardian::run(cfg, args.config.clone()) {
        Ok(()) => EXIT_OK,
        Err(e) => {
            guardian::log_error!("启动失败: {e}");
            EXIT_FAIL
        }
    }
}

/// 立刻认证一次。
fn cmd_auth(args: &Args) -> u8 {
    let cfg = match load_config(args) {
        Ok(c) => c,
        Err(code) => return code,
    };

    let (outcome, _) =
        guardian::session::Session::default().checked_login(&cfg, None, Duration::from_secs(8));

    if args.json {
        println!("{}", outcome.to_json());
    } else {
        match &outcome {
            AuthOutcome::Success => println!("认证成功"),
            AuthOutcome::AlreadyOnline => println!("已在线，无需认证"),
            AuthOutcome::Failed { msg } => println!("认证失败: {msg}"),
            AuthOutcome::NetworkError { msg } => println!("网络错误: {msg}"),
        }
    }

    match outcome {
        AuthOutcome::Success | AuthOutcome::AlreadyOnline => EXIT_OK,
        AuthOutcome::Failed { .. } => EXIT_FAIL,
        AuthOutcome::NetworkError { .. } => EXIT_USAGE,
    }
}

/// 打印守护进程写下的状态快照。
fn cmd_status(args: &Args) -> u8 {
    let text = match std::fs::read_to_string(STATUS_FILE) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if args.json {
                println!("{}", json!({"running": false}));
            } else {
                println!("守护进程未在运行（{STATUS_FILE} 不存在）");
            }
            return EXIT_FAIL;
        }
        Err(e) => {
            eprintln!("读取 {STATUS_FILE} 失败: {e}");
            return EXIT_USAGE;
        }
    };

    let mut v: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{STATUS_FILE} 内容不是合法 JSON: {e}");
            return EXIT_USAGE;
        }
    };

    if let Some(now) = guardian::guardian::uptime_secs() {
        if let Some(at) = v["next_check_uptime"].as_u64() {
            let secs = at.saturating_sub(now);
            v["next_check_secs"] = secs.into();
            v["service"]["next_check_secs"] = secs.into();
        }
        if let Some(at) = v["next_keepalive_uptime"].as_u64() {
            v["session"]["next_keepalive_secs"] = at.saturating_sub(now).into();
        }
    }
    if args.json {
        println!("{v}");
        return EXIT_OK;
    }

    println!("版本:     {}", v["version"].as_str().unwrap_or("?"));
    println!(
        "守护:     {}",
        if v["enabled"].as_bool().unwrap_or(false) {
            "开启"
        } else {
            "关闭"
        }
    );
    println!("状态:     {}", v["state"].as_str().unwrap_or("?"));
    println!("网络:     {}", describe_net(&v["net"]));
    println!("上次认证: {}", describe_auth(&v["last_auth"]));
    if let Some(ts) = v["last_auth_ts"].as_u64() {
        println!("认证时间: {ts}");
    }
    println!("连续失败: {}", v["consecutive_failures"]);
    println!("下次检测: {} 秒后", v["next_check_secs"]);

    if let Some(problems) = v["config_problems"].as_array() {
        if !problems.is_empty() {
            println!("配置问题:");
            for p in problems {
                println!("  - {}", p.as_str().unwrap_or("?"));
            }
        }
    }
    EXIT_OK
}

/// 做一次连通性检测。
fn cmd_check(args: &Args) -> u8 {
    let cfg = match load_config(args) {
        Ok(c) => c,
        Err(code) => return code,
    };

    let status = guardian::session::Session::default().check(&cfg, Duration::from_secs(8));

    if args.json {
        println!("{}", net_json(&status));
    } else {
        println!("检测地址: {}", cfg.check_url);
        match &status {
            NetStatus::Connected => println!("结果: 已连通"),
            NetStatus::CaptivePortal { redirect } if redirect.is_empty() => {
                println!("结果: 被劫持到认证门户（无重定向地址，疑似 200 拦截）");
            }
            NetStatus::CaptivePortal { redirect } => {
                println!("结果: 被劫持到认证门户");
                println!("重定向: {redirect}");
                let (ac_ip, ac_name, user_ip) = netcheck::extract_ac_params(redirect);
                println!("AC IP:   {ac_ip}");
                println!("AC 名称: {ac_name}");
                println!("会话 IP: {user_ip}");
            }
            NetStatus::NoIpv4 { reason } => println!("结果: {reason}"),
            NetStatus::DnsPending => println!("结果: DNS 暂不可用（认证刚生效时常见）"),
            NetStatus::Disconnected { reason } => println!("结果: 无法联网 —— {reason}"),
        }
    }

    match status {
        NetStatus::Connected => EXIT_OK,
        NetStatus::NoIpv4 { .. } | NetStatus::DnsPending => EXIT_FAIL,
        NetStatus::CaptivePortal { .. } => EXIT_FAIL,
        NetStatus::Disconnected { .. } => EXIT_USAGE,
    }
}

/// IP 探测诊断。认证出问题时第一个该跑的命令。
fn cmd_detect_ip(args: &Args) -> u8 {
    let cfg = match load_config(args) {
        Ok(c) => c,
        Err(code) => return code,
    };

    let portal = http::parse_url(&cfg.auth_url);
    let public_auth_url = if cfg.protocol == "feiyoung_hbct" {
        if portal.is_some() {
            guardian::web::public_url(&cfg.auth_url)
        } else {
            String::new()
        }
    } else {
        cfg.auth_url.clone()
    };
    let public_portal_base = if cfg.protocol == "feiyoung_hbct" {
        guardian::web::origin(&cfg.auth_url).unwrap_or_default()
    } else {
        cfg.portal_base().to_string()
    };
    let uplink_error = guardian::egress::check_ipv4(&cfg).err();
    let kernel_ip =
        portal
            .as_ref()
            .filter(|_| uplink_error.is_none())
            .and_then(|(_, host, port, _)| {
                let route_host = cfg.portal_resolve_ip.as_deref().unwrap_or(host);
                ipdetect::source_ipv4_for(route_host, *port)
            });
    let adapters = ipdetect::list_adapters();
    let fallback = if uplink_error.is_none() {
        ipdetect::detect_local_ip(cfg.wan_iface.as_deref())
    } else {
        None
    };
    let binding = if uplink_error.is_none()
        && matches!(cfg.protocol.as_str(), "feiyoung_hbct" | "feiyoung_wispr")
    {
        Some(
            guardian::egress::resolve(&cfg)
                .map(|b| json!({"device":b.device,"source_ip":b.ip.to_string()}))
                .unwrap_or_else(|error| json!({"error":error})),
        )
    } else {
        None
    };

    if args.json {
        println!(
            "{}",
            json!({
                "auth_url": public_auth_url,
                "portal_base": public_portal_base,
                "login_page_url": cfg.login_page_url(),
                "status_url": cfg.status_url(),
                "tls_ca_file": if cfg.tls_ca_file.trim().is_empty() { json!(null) } else { json!(cfg.tls_ca_file.trim()) },
                "portal_resolve_ip": cfg.portal_resolve_ip.clone(),
                "allow_http_fallback": cfg.allow_http_fallback,
                "kernel_source_ip": kernel_ip,
                "wan_iface": cfg.wan_iface,
                "uplink_error": uplink_error,
                "fallback_ip": fallback,
                "binding": binding,
                "adapters": adapters.iter().map(|a| json!({
                    "name": a.name,
                    "ip": a.ip,
                    "mac": a.mac,
                    "usable": ipdetect::is_usable_ipv4(&a.ip),
                    "score": ipdetect::ip_score(&a.ip),
                })).collect::<Vec<_>>(),
            })
        );
        return EXIT_OK;
    }

    println!("配置文件:   {}", args.config.display());
    if let Some(reason) = uplink_error {
        println!("上联诊断: {reason}");
        return EXIT_FAIL;
    }
    println!("认证地址:   {}", public_auth_url);
    println!("门户根地址: {}", public_portal_base);
    println!("登录页:     {}", cfg.login_page_url());
    println!(
        "状态查询:   {}",
        cfg.status_url().unwrap_or_else(|| "未启用".into())
    );
    println!(
        "TLS CA:     {}",
        if cfg.tls_ca_file.trim().is_empty() {
            "系统根证书"
        } else {
            cfg.tls_ca_file.trim()
        }
    );
    println!(
        "门户解析:   {}",
        cfg.portal_resolve_ip.as_deref().unwrap_or("系统 DNS")
    );
    println!();
    println!(
        "内核选定的源 IP（通往门户）: {}",
        kernel_ip.as_deref().unwrap_or("（探测失败）")
    );
    println!(
        "兜底探测结果:               {}",
        fallback.as_deref().unwrap_or("（无）")
    );
    println!();
    println!("全部 IPv4 地址:");
    if adapters.is_empty() {
        println!("  （一个都没枚举到）");
    }
    for a in &adapters {
        println!(
            "  {:<16} {:<16} {:<8} 评分={}{}",
            a.name,
            a.ip,
            a.mac.as_deref().unwrap_or("-"),
            ipdetect::ip_score(&a.ip),
            if ipdetect::is_usable_ipv4(&a.ip) {
                ""
            } else {
                "  [不可用于认证]"
            }
        );
    }
    println!();
    if let Some(binding) = binding {
        if let Some(error) = binding["error"].as_str() {
            println!("飞Young出口解析失败: {error}");
            return EXIT_FAIL;
        }
        println!(
            "飞Young实际绑定出口: {} / {}",
            binding["device"].as_str().unwrap_or("—"),
            binding["source_ip"].as_str().unwrap_or("—")
        );
        return EXIT_OK;
    }
    println!(
        "认证时实际使用的候选 IP 依次为：fixed_ip → 上面的「源 IP」→ 门户报告的会话 IP → 兜底结果"
    );

    if kernel_ip.is_none() && fallback.is_none() && cfg.fixed_ip.is_none() {
        return EXIT_FAIL;
    }
    EXIT_OK
}

/// 只读探测 Portal，输出协议/模板候选和可审查的配置草稿。
fn cmd_discover(args: &Args) -> u8 {
    let cfg = match load_config(args) {
        Ok(c) => c,
        Err(code) => return code,
    };
    match guardian::discover::run(&cfg) {
        Ok(result) => {
            if args.json {
                println!("{}", result);
            } else {
                println!("探测地址: {}", result["probe_url"].as_str().unwrap_or("—"));
                println!(
                    "重定向:   {}",
                    result["redirect"].as_str().unwrap_or("（无）")
                );
                println!(
                    "门户页:   {}",
                    result["portal_url"].as_str().unwrap_or("（未发现）")
                );
                println!(
                    "候选协议: {}",
                    result["protocols"]
                        .as_array()
                        .map(|v| v
                            .iter()
                            .filter(|p| p["available"].as_bool().unwrap_or(false))
                            .filter_map(|p| p["label"].as_str())
                            .collect::<Vec<_>>()
                            .join("、"))
                        .unwrap_or_else(|| "请手动选择".into())
                );
                println!("配置草稿: {}", result["config_patch"]);
            }
            EXIT_OK
        }
        Err(e) => {
            if args.json {
                println!("{}", json!({"ok": false, "error": e}));
            } else {
                eprintln!("门户探测失败：{e}");
            }
            EXIT_USAGE
        }
    }
}

/// 校验配置。
fn cmd_validate(args: &Args) -> u8 {
    let cfg = match load_config(args) {
        Ok(c) => c,
        Err(code) => return code,
    };

    let problems = cfg.validate();

    if args.json {
        println!(
            "{}",
            json!({"ok": problems.is_empty(), "problems": problems})
        );
    } else if problems.is_empty() {
        println!("配置正常。");
    } else {
        println!("发现 {} 个问题：", problems.len());
        for p in &problems {
            println!("  - {p}");
        }
    }

    if problems.is_empty() {
        EXIT_OK
    } else {
        EXIT_FAIL
    }
}

// ---------------------------------------------------------------------------
// 辅助
// ---------------------------------------------------------------------------

fn load_config(args: &Args) -> Result<Config, u8> {
    match Config::load(&args.config) {
        Ok(c) => Ok(c),
        Err(e) => {
            eprintln!("读取配置 {} 失败: {e}", args.config.display());
            Err(EXIT_USAGE)
        }
    }
}

fn net_json(s: &NetStatus) -> serde_json::Value {
    match s {
        NetStatus::Connected => json!({"kind": "connected"}),
        NetStatus::CaptivePortal { redirect } => {
            json!({"kind": "captive_portal", "redirect": redirect})
        }
        NetStatus::NoIpv4 { reason } => json!({"kind":"no_ipv4","reason":reason}),
        NetStatus::DnsPending => json!({"kind": "dns_pending"}),
        NetStatus::Disconnected { reason } => json!({"kind": "disconnected", "reason": reason}),
    }
}

fn describe_net(v: &serde_json::Value) -> String {
    match v["kind"].as_str() {
        Some("connected") => "已连通".into(),
        Some("captive_portal") => match v["redirect"].as_str() {
            Some(r) if !r.is_empty() => format!("被劫持到认证门户（{r}）"),
            _ => "被劫持到认证门户".into(),
        },
        Some("no_ipv4") => v["reason"]
            .as_str()
            .unwrap_or("上联未获取 IPv4 地址")
            .into(),
        Some("dns_pending") => "DNS 暂不可用".into(),
        Some("disconnected") => format!("无法联网 —— {}", v["reason"].as_str().unwrap_or("?")),
        _ => "未知".into(),
    }
}

fn describe_auth(v: &serde_json::Value) -> String {
    match v["kind"].as_str() {
        Some("success") => "成功".into(),
        Some("already_online") => "已在线".into(),
        Some("failed") => format!("失败 —— {}", v["msg"].as_str().unwrap_or("?")),
        Some("network_error") => format!("网络错误 —— {}", v["msg"].as_str().unwrap_or("?")),
        _ => "（本次启动后尚未认证）".into(),
    }
}

// ---------------------------------------------------------------------------
// 参数解析
// ---------------------------------------------------------------------------

struct Args {
    cmd: String,
    config: PathBuf,
    json: bool,
}

impl Args {
    /// `Ok(None)` 表示已经处理完（`--help` / `--version`），调用方应直接退出。
    fn parse(argv: impl Iterator<Item = String>) -> Result<Option<Self>, String> {
        let mut cmd: Option<String> = None;
        let mut config = Config::default_path();
        let mut json = false;
        let mut argv = argv;

        while let Some(a) = argv.next() {
            match a.as_str() {
                "-h" | "--help" => {
                    print_help();
                    return Ok(None);
                }
                "-V" | "--version" => {
                    println!("campus-auth-router {}", env!("CARGO_PKG_VERSION"));
                    return Ok(None);
                }
                "--json" => json = true,
                "-c" | "--config" => {
                    let p = argv.next().ok_or("--config 需要一个路径参数")?;
                    config = PathBuf::from(p);
                }
                s if s.starts_with("--config=") => {
                    config = PathBuf::from(&s["--config=".len()..]);
                }
                s if s.starts_with('-') && s.len() > 1 => {
                    return Err(format!("未知选项 '{s}'"));
                }
                s => {
                    if cmd.is_some() {
                        return Err(format!("多余的命令 '{s}'"));
                    }
                    cmd = Some(s.to_string());
                }
            }
        }

        Ok(Some(Self {
            cmd: cmd.unwrap_or_else(|| "run".into()),
            config,
            json,
        }))
    }
}

fn print_help() {
    println!(
        "\
campus-auth-router {ver} —— 校园网 ePortal 认证守护进程（OpenWrt）

用法: campus-auth-router [命令] [选项]

命令:
  run           前台运行守护进程（默认；由 procd 拉起）
  auth          立刻认证一次
  status        打印守护进程的当前状态
  check         做一次连通性检测，识别是否被劫持到门户
  detect-ip     打印 IP 探测结果（认证排错先跑这个）
  ruijie-services 读取已保存的锐捷 Classic 门户静态认证服务列表（JSON）
  discover      只读探测门户，生成协议/模板候选和配置草稿
  validate      校验配置文件

选项:
  -c, --config <路径>   配置文件路径（默认 {path}）
      --json            以 JSON 输出，便于脚本处理
  -h, --help            显示本帮助
  -V, --version         显示版本

示例:
  campus-auth-router detect-ip          # 看内核认为的源 IP 对不对
  campus-auth-router auth               # 手动认证一次
  campus-auth-router discover --json    # 给 LuCI 读取门户探测结果
  campus-auth-router status --json      # 给脚本读的状态

守护进程的信号:
  SIGHUP    重新读取配置
  SIGUSR1   立刻认证一次
  SIGTERM   退出",
        ver = env!("CARGO_PKG_VERSION"),
        path = guardian::config::UCI_PATH,
    );
}
