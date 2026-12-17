//! 守护循环：周期检测网络，断网时指数退避重试认证。
//!
//! # 相对上游的结构改动
//!
//! 上游把事件通过 `crossbeam_channel` 推给 C# 壳。C# 壳已经没了，唯一的消费者是
//! LuCI —— 而 LuCI 跑在另一个进程里，没法接收 channel。所以改成**状态快照 + 文件**：
//! 循环每轮把当前状态写进 `status.json`，rpcd 后端直接读文件。channel 依赖因此去掉。
//!
//! 外部控制走标准 Unix 信号（由 procd / rpcd 发）：
//!
//! | 信号 | 含义 |
//! |---|---|
//! | `SIGHUP` | 重新读取 UCI 配置 |
//! | `SIGUSR1` | 立刻认证一次（不看退避计时） |
//! | `SIGTERM` / `SIGINT` | 退出 |

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::auth::AuthOutcome;
use crate::config::Config;
use crate::netcheck::NetStatus;
use crate::{log_error, log_info, log_warn};

/// 状态文件所在目录。`/var/run` 是 tmpfs，重启即清空，正合适。
pub const RUN_DIR: &str = "/var/run/campus-auth-router";
/// 状态文件路径。内容不含凭据（只有状态、IP、门户消息），故 0644 可读。
pub const STATUS_FILE: &str = "/var/run/campus-auth-router/status.json";
/// 状态快照的公开结构版本。新增字段保持向后兼容，前端可据此选择解析策略。
pub const STATUS_SCHEMA_VERSION: u64 = 2;

const IP_RECHECK: Duration = Duration::from_secs(5);
/// 单次连通性检测的超时。
const CHECK_TIMEOUT: Duration = Duration::from_secs(8);

/// 守护循环运行状态（对 UI 展示）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardianState {
    Stopped,
    Monitoring,
    Authenticating,
}

impl GuardianState {
    pub fn as_str(self) -> &'static str {
        match self {
            GuardianState::Stopped => "stopped",
            GuardianState::Monitoring => "monitoring",
            GuardianState::Authenticating => "authenticating",
        }
    }
}

/// 循环产生的运行时快照。与配置一起构成 `status.json`。
#[derive(Clone, Default)]
struct Snapshot {
    net: Option<NetStatus>,
    wan_ip: Option<String>,
    last_auth: Option<AuthOutcome>,
    last_auth_ts: Option<u64>,
    manual_result: Option<(String, AuthOutcome)>,
    last_failure: Option<(u64, AuthOutcome)>,
    last_net_ts: Option<u64>,
    consecutive_failures: u32,
    next_check_secs: u64,
}

struct Inner {
    /// 守护是否生效。跟随配置里的 `enabled`。非信号驱动，无需 Arc。
    running: AtomicBool,
    /// 以下三个由信号处理函数写入，因此必须是 `Arc<AtomicBool>`
    /// （`signal_hook::flag::register` 的签名要求）。
    manual_kick: Arc<AtomicBool>,
    reload: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    state: Mutex<GuardianState>,
    cfg: Mutex<Arc<Config>>,
    cfg_path: Mutex<PathBuf>,
    snapshot: Mutex<Snapshot>,
    session: Mutex<crate::session::Session>,
}

impl Inner {
    fn cfg(&self) -> Arc<Config> {
        self.cfg.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn set_state(&self, s: GuardianState) {
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = s;
    }

    fn snapshot(&self) -> Snapshot {
        self.snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn record_net(&self, cfg: &Config, status: NetStatus) {
        // 缺地址时避免域名查询阻塞状态更新，也不能显示上一次租约的地址。
        let missing_ip = matches!(status, NetStatus::NoIpv4 { .. });
        let wan_ip = if missing_ip {
            None
        } else {
            crate::http::parse_url(&cfg.auth_url).and_then(|(_, host, port, _)| {
                let route_host = cfg.portal_resolve_ip.as_deref().unwrap_or(&host);
                crate::ipdetect::source_ipv4_for(route_host, port)
            })
        };
        let mut snapshot = self.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        if let NetStatus::NoIpv4 { reason } = &status {
            if snapshot.net.as_ref() != Some(&status) {
                log_warn!("{reason} 暂停认证，5 秒后重新检测上联。");
            }
        }
        snapshot.wan_ip = wan_ip;
        snapshot.net = Some(status);
        snapshot.last_net_ts = Some(now_secs());
    }

    fn waiting_for_ip(&self) -> bool {
        let snapshot = self.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        matches!(snapshot.net, Some(NetStatus::NoIpv4 { .. }))
    }

    fn next_interval(&self, cfg: &Config, failures: u32) -> Duration {
        if self.waiting_for_ip() {
            IP_RECHECK
        } else {
            backoff_delay(cfg, failures)
        }
    }

    /// 组装 `status.json` 的内容。
    fn status_json(&self) -> Value {
        let cfg = self.cfg();
        let snap = self.snapshot();
        let state = *self.state.lock().unwrap_or_else(|e| e.into_inner());
        let session = self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .status(&cfg);
        let config_problems = cfg.validate();
        let updated_at = now_secs();

        let endpoint = crate::http::parse_url(&cfg.auth_url)
            .map(|(scheme, host, port, _)| {
                json!({
                    "login": crate::web::public_url(&cfg.auth_url),
                    "page": crate::web::public_url(&cfg.login_page_url()),
                    "status": cfg.status_url().map(|url| crate::web::public_url(&url)),
                    "scheme": if scheme == crate::http::Scheme::Https { "https" } else { "http" },
                    "host": host,
                    "port": port,
                    "tls_ca": !cfg.tls_ca_file.trim().is_empty(),
                    "resolve_ip": cfg.portal_resolve_ip.clone(),
                    "http_fallback": cfg.allow_http_fallback,
                })
            })
            .unwrap_or_else(|| {
                json!({
                    "login": crate::web::public_url(&cfg.auth_url),
                    "page": crate::web::public_url(&cfg.login_page_url()),
                    "status": cfg.status_url().map(|url| crate::web::public_url(&url)),
                    "tls_ca": !cfg.tls_ca_file.trim().is_empty(),
                    "resolve_ip": cfg.portal_resolve_ip.clone(),
                    "http_fallback": cfg.allow_http_fallback,
                })
            });

        let network = snap.net.as_ref().map(net_status_json);
        let auth = snap.last_auth.as_ref().map(AuthOutcome::to_json);
        let service_running = self.running.load(Ordering::SeqCst);
        let network_ok = network.as_ref().is_some_and(|v| v["kind"] == "connected");
        let auth_ok = auth
            .as_ref()
            .is_some_and(|v| matches!(v["kind"].as_str(), Some("success" | "already_online")));
        let health_level = if !config_problems.is_empty() {
            "danger"
        } else if !service_running {
            "warning"
        } else if network
            .as_ref()
            .is_some_and(|v| v["kind"] == "disconnected")
        {
            "danger"
        } else if (network.is_some() && !network_ok) || (auth.is_some() && !auth_ok) {
            "warning"
        } else {
            "success"
        };
        let mut health_issues = config_problems.clone();
        if !service_running {
            health_issues.push("守护进程未运行".into());
        }
        match &snap.net {
            Some(NetStatus::NoIpv4 { reason }) => health_issues.push(reason.clone()),
            Some(NetStatus::Disconnected { .. }) => health_issues.push("上联网络不可用".into()),
            _ => (),
        }

        json!({
            "schema_version": STATUS_SCHEMA_VERSION,
            "updated_at": updated_at,
            "version": env!("CARGO_PKG_VERSION"),
            "protocol": cfg.protocol,
            "ruijie_variant": cfg.ruijie_variant,
            "ruijie_sam_recognition": cfg.ruijie_sam_recognition(),
            "portal_preset": cfg.portal_preset,
            "state": state.as_str(),
            "enabled": service_running,
            "service": {
                "running": service_running,
                "enabled": service_running,
                "state": state.as_str(),
                "next_check_secs": snap.next_check_secs
            },
            "wan_ip": session["source_ip"].as_str().map(str::to_string).or(snap.wan_ip),
            "endpoint": endpoint,
            "session": session,
            "net": network.clone(),
            "network": network,
            "last_auth": auth.clone(),
            "auth": auth,
            "last_failure": snap.last_failure.as_ref().map(|(time, outcome)| json!({
                "time": time, "outcome": outcome.to_json()
            })),
            "manual_result": snap.manual_result.as_ref().map(|(id, outcome)| json!({
                "id": id, "outcome": outcome.to_json()
            })),
            "last_auth_ts": snap.last_auth_ts,
            "last_net_ts": snap.last_net_ts,
            "consecutive_failures": snap.consecutive_failures,
            "next_check_secs": snap.next_check_secs,
            "config_problems": config_problems,
            "health": {
                "level": health_level,
                "ok": health_level == "success",
                "issues": health_issues,
                "updated_at": updated_at
            }
        })
    }

    fn write_status(&self, next_check: Instant) {
        let path = Path::new(STATUS_FILE);
        let mut status = self.status_json();
        let remaining = next_check
            .saturating_duration_since(Instant::now())
            .as_secs();
        status["next_check_secs"] = remaining.into();
        status["service"]["next_check_secs"] = remaining.into();
        if let Some(now) = uptime_secs() {
            status["next_check_uptime"] = (now + remaining).into();
            if let Some(secs) = status["session"]["next_keepalive_secs"].as_u64() {
                status["next_keepalive_uptime"] = (now + secs).into();
            }
        }
        let body = status.to_string();
        if let Err(e) = write_atomic(path, &body) {
            log_warn!("写状态文件失败: {e}");
        }
    }
}

fn net_status_json(s: &NetStatus) -> Value {
    match s {
        NetStatus::Connected => json!({"kind": "connected"}),
        NetStatus::CaptivePortal { redirect } => {
            json!({"kind": "captive_portal", "redirect": crate::web::public_url(redirect)})
        }
        NetStatus::NoIpv4 { reason } => json!({"kind":"no_ipv4", "reason":reason}),
        NetStatus::DnsPending => json!({"kind": "dns_pending"}),
        NetStatus::Disconnected { reason } => {
            json!({"kind": "disconnected", "reason": reason})
        }
    }
}

/// 先写临时文件再 rename，避免 rpcd 读到写了一半的 JSON。
fn write_atomic(path: &Path, data: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

pub fn uptime_secs() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/uptime").ok()?;
    text.split_once('.')?.0.parse().ok()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Guardian
// ---------------------------------------------------------------------------

pub struct Guardian {
    inner: Arc<Inner>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl Guardian {
    fn init(cfg: Config, cfg_path: PathBuf) -> std::io::Result<Arc<Inner>> {
        let inner = Arc::new(Inner {
            running: AtomicBool::new(cfg.enabled),
            manual_kick: Arc::new(AtomicBool::new(false)),
            reload: Arc::new(AtomicBool::new(false)),
            shutdown: Arc::new(AtomicBool::new(false)),
            state: Mutex::new(GuardianState::Monitoring),
            cfg: Mutex::new(Arc::new(cfg)),
            cfg_path: Mutex::new(cfg_path),
            snapshot: Mutex::new(Snapshot::default()),
            session: Mutex::new(crate::session::Session::default()),
        });

        // A preceding daemon may have exited with a pending request and the same PID.
        let _ = std::fs::remove_file(manual_slot());
        register_signals(&inner)?;
        Ok(inner)
    }

    /// 在当前线程执行守护循环，直到收到退出信号。
    pub fn run(cfg: Config, cfg_path: PathBuf) -> std::io::Result<()> {
        run_loop(Self::init(cfg, cfg_path)?);
        Ok(())
    }

    /// 创建守护器并启动工作线程。
    pub fn start(cfg: Config, cfg_path: PathBuf) -> std::io::Result<Self> {
        let inner = Self::init(cfg, cfg_path)?;

        let handle = {
            let inner = Arc::clone(&inner);
            std::thread::Builder::new()
                .name("guardian-loop".into())
                .spawn(move || run_loop(inner))?
        };

        Ok(Self {
            inner,
            handle: Mutex::new(Some(handle)),
        })
    }

    /// 立刻认证一次（等价于 `kill -USR1`）。
    pub fn kick(&self) {
        self.inner.manual_kick.store(true, Ordering::SeqCst);
    }

    /// 请求重新读取配置（等价于 `kill -HUP`）。实际重载发生在循环下一轮。
    pub fn request_reload(&self) {
        self.inner.reload.store(true, Ordering::SeqCst);
    }

    pub fn is_running(&self) -> bool {
        self.inner.running.load(Ordering::SeqCst)
    }

    pub fn state(&self) -> GuardianState {
        *self.inner.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn config(&self) -> Config {
        self.inner.cfg().as_ref().clone()
    }

    /// 当前状态快照（与写进 `status.json` 的内容一致）。
    pub fn status_json(&self) -> Value {
        self.inner.status_json()
    }

    /// 阻塞直到循环退出（收到 `SIGTERM` / `SIGINT`）。
    pub fn wait(&self) {
        if let Some(h) = self.handle.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = h.join();
        }
    }

    /// 请求退出并等待线程结束。
    pub fn stop(&self) {
        self.inner.shutdown.store(true, Ordering::SeqCst);
        self.wait();
    }
}

impl Drop for Guardian {
    fn drop(&mut self) {
        self.stop();
    }
}

fn register_signals(inner: &Arc<Inner>) -> std::io::Result<()> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM, SIGUSR1};
    use signal_hook::flag;

    // 用旗标而不是回调：回调里做重活（读文件、认证）会违反信号安全约束
    flag::register(SIGHUP, Arc::clone(&inner.reload))?;
    flag::register(SIGUSR1, Arc::clone(&inner.manual_kick))?;
    flag::register(SIGTERM, Arc::clone(&inner.shutdown))?;
    flag::register(SIGINT, Arc::clone(&inner.shutdown))?;
    Ok(())
}

/// 从磁盘重读配置并应用。`enabled` 的变化会立刻生效（不必重启进程）。
fn reload_from_disk(inner: &Arc<Inner>) -> std::io::Result<()> {
    let path = inner
        .cfg_path
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let cfg = Config::load(&path)?;

    let enabled = cfg.enabled;
    *inner.cfg.lock().unwrap_or_else(|e| e.into_inner()) = Arc::new(cfg);
    inner.running.store(enabled, Ordering::SeqCst);
    inner.set_state(GuardianState::Monitoring);

    log_info!(
        "配置已重载（守护{}）",
        if enabled { "开启" } else { "关闭" }
    );
    Ok(())
}

fn manual_slot() -> PathBuf {
    Path::new(RUN_DIR).join(format!("manual-{}", std::process::id()))
}

fn run_loop(inner: Arc<Inner>) {
    let slot = manual_slot();
    // 以 500ms 粒度轮询旗标，避免长 sleep 期间无法响应退出 / 手动触发
    let mut next_check = Instant::now();
    let mut failures: u32 = 0;
    let mut dns_grace = true;
    let mut has_keepalive = inner.cfg().protocol == "feiyoung_hbct";

    while !inner.shutdown.load(Ordering::SeqCst) {
        // --- 重载 ---
        if inner.reload.swap(false, Ordering::SeqCst) {
            if let Err(e) = reload_from_disk(&inner) {
                log_error!("重载配置失败: {e}");
            }
            failures = 0;
            *inner.session.lock().unwrap_or_else(|e| e.into_inner()) =
                crate::session::Session::default();
            dns_grace = true;
            has_keepalive = inner.cfg().protocol == "feiyoung_hbct";
            next_check = Instant::now(); // 配置可能改了检测地址，立刻复检
        }

        // --- 手动触发 ---
        if inner.manual_kick.swap(false, Ordering::SeqCst) {
            // rpcd reserves one slot per daemon. Capture its ID before network I/O.
            let request_id = std::fs::read_to_string(&slot).ok();
            log_info!("收到手动认证请求");
            let outcome = do_auth(&inner, None);
            let missing_ip = inner.waiting_for_ip();
            failures = if outcome.is_ok() || missing_ip {
                0
            } else {
                failures.saturating_add(1)
            };
            let interval = inner.next_interval(&inner.cfg(), failures);
            {
                let mut s = inner.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(id) = &request_id {
                    s.manual_result = Some((id.trim().to_owned(), outcome.clone()));
                }
                // 上联缺地址时仅返回此次请求的诊断，保留上一次门户认证记录。
                if !missing_ip {
                    apply_auth_outcome(&mut s, outcome);
                }
                s.consecutive_failures = failures;
                s.next_check_secs = interval.as_secs();
            }
            next_check = Instant::now() + interval;
            if !inner.running.load(Ordering::SeqCst) {
                *inner.session.lock().unwrap_or_else(|e| e.into_inner()) =
                    crate::session::Session::default();
                inner.set_state(GuardianState::Stopped);
            }
            inner.write_status(next_check);
            if request_id.is_some() {
                let _ = std::fs::remove_file(&slot);
            }
        }

        // --- 周期检测 ---
        // 会话保活独立于网络检测及失败退避，check_interval=86400 时仍按协议计时。
        if has_keepalive && inner.running.load(Ordering::SeqCst) {
            let cfg = inner.cfg();
            let tick = inner
                .session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .tick(&cfg);
            match tick {
                Ok(true) => {
                    log_info!("门户会话保活及连通性确认成功");
                    {
                        let mut s = inner.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                        s.net = Some(NetStatus::Connected);
                        s.last_net_ts = Some(now_secs());
                    }
                    inner.write_status(next_check);
                }
                Err(error) => {
                    log_warn!("门户会话保活失败: {error}");
                    {
                        let mut s = inner.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                        s.net = Some(NetStatus::Disconnected {
                            reason: error.clone(),
                        });
                        s.last_net_ts = Some(now_secs());
                    }
                    failures = run_retry_burst(&inner, None, failures);
                    next_check = Instant::now() + inner.next_interval(&cfg, failures);
                    {
                        let mut s = inner.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                        s.consecutive_failures = failures;
                    }
                    inner.write_status(next_check);
                }
                _ => (),
            }
        }

        // --- 周期检测 ---
        if Instant::now() >= next_check {
            let cfg = inner.cfg();
            let status = inner
                .session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check(&cfg, CHECK_TIMEOUT);
            inner.record_net(&cfg, status.clone());

            if !inner.running.load(Ordering::SeqCst) {
                inner.set_state(GuardianState::Stopped);
                inner
                    .snapshot
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .next_check_secs = cfg.check_interval.as_secs();
                next_check = Instant::now() + cfg.check_interval;
                inner.write_status(next_check);
                sleep_interruptible(&inner, Duration::from_millis(500));
                continue;
            }

            if status != NetStatus::DnsPending {
                dns_grace = true;
            }
            let backoff;
            match &status {
                NetStatus::Connected => {
                    failures = 0;
                    backoff = cfg.check_interval;
                }
                NetStatus::NoIpv4 { .. } => {
                    failures = 0;
                    backoff = IP_RECHECK;
                }
                NetStatus::DnsPending if dns_grace => {
                    dns_grace = false;
                    // 认证刚生效时 DNS 可能还没推下来，短延迟快速复检，不计失败
                    log_info!("DNS 暂未就绪，5s 后复检");
                    backoff = Duration::from_secs(5);
                }
                NetStatus::CaptivePortal { .. }
                | NetStatus::Disconnected { .. }
                | NetStatus::DnsPending => {
                    log_warn!("校园出口未联网，尝试认证");
                    failures = run_retry_burst(&inner, Some(&status), failures);
                    backoff = inner.next_interval(&cfg, failures);
                }
            }

            {
                let mut s = inner.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                s.consecutive_failures = failures;
                s.next_check_secs = backoff.as_secs();
            }
            next_check = Instant::now() + backoff;
            inner.write_status(next_check);
        }

        sleep_interruptible(&inner, Duration::from_millis(500));
    }

    inner.running.store(false, Ordering::SeqCst);
    inner.set_state(GuardianState::Stopped);
    *inner.session.lock().unwrap_or_else(|e| e.into_inner()) = crate::session::Session::default();
    inner.write_status(Instant::now());
    let _ = std::fs::remove_file(slot);
    log_info!("守护进程退出");
}

/// 分片睡眠，好让信号旗标能被及时看到。返回时若已收到退出信号则立即返回。
fn sleep_interruptible(inner: &Arc<Inner>, total: Duration) {
    const SLICE: Duration = Duration::from_millis(100);
    let deadline = Instant::now() + total;
    while Instant::now() < deadline {
        if inner.shutdown.load(Ordering::SeqCst)
            || inner.reload.load(Ordering::SeqCst)
            || inner.manual_kick.load(Ordering::SeqCst)
        {
            return;
        }
        std::thread::sleep(SLICE.min(deadline.saturating_duration_since(Instant::now())));
    }
}

/// 指数退避：`retry_interval * 2^(failures-1)`，封顶 600s。
fn backoff_delay(cfg: &Config, failures: u32) -> Duration {
    if failures == 0 {
        return cfg.check_interval;
    }
    let exp = failures.saturating_sub(1).min(10);
    let secs = cfg
        .retry_interval
        .as_secs()
        .saturating_mul(1u64 << exp)
        .min(600);
    Duration::from_secs(secs)
}

/// 更新快照里的认证结果。`AlreadyOnline` 不覆盖 `Success` ——
/// 成功认证（刚登录）比"已在线"更有价值，不应被后续探测的 AlreadyOnline 降级。
fn apply_auth_outcome(s: &mut Snapshot, outcome: AuthOutcome) {
    if matches!(outcome, AuthOutcome::AlreadyOnline)
        && matches!(s.last_auth, Some(AuthOutcome::Success))
    {
        return;
    }
    let time = now_secs();
    if matches!(
        outcome,
        AuthOutcome::Failed { .. } | AuthOutcome::NetworkError { .. }
    ) {
        s.last_failure = Some((time, outcome.clone()));
    }
    s.last_auth = Some(outcome);
    s.last_auth_ts = Some(time);
}

/// 一轮认证爆发：最多 `cfg.max_retries` 次，每次间隔 `retry_interval`。
/// 返回跨周期累计的连续失败数（0 = 成功）。
///
/// 单轮内部重试次数和跨周期失败次数是两个不同概念。后者必须保留，
/// 否则每次门户认证失败都会把指数退避重置到同一个间隔。
fn run_retry_burst(
    inner: &Arc<Inner>,
    observed: Option<&NetStatus>,
    previous_failures: u32,
) -> u32 {
    let cfg = inner.cfg();
    let mut last_outcome = None;
    for attempt in 1..=cfg.max_retries {
        if !inner.running.load(Ordering::SeqCst)
            || inner.shutdown.load(Ordering::SeqCst)
            || inner.reload.load(Ordering::SeqCst)
            || inner.manual_kick.load(Ordering::SeqCst)
        {
            return previous_failures;
        }
        // A previous submission can take effect during retry_interval. Probe before
        // sending it again, and use the controller from the latest redirect.
        let probe = (attempt > 1).then(|| {
            inner
                .session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check(&cfg, CHECK_TIMEOUT)
        });
        if let Some(pending @ NetStatus::NoIpv4 { .. }) = probe {
            inner.record_net(&cfg, pending);
            return 0;
        }
        if probe == Some(NetStatus::Connected) {
            let mut s = inner.snapshot.lock().unwrap_or_else(|e| e.into_inner());
            s.net = probe;
            s.last_net_ts = Some(now_secs());
            // The link recovered independently. Keep any explicit portal rejection in history.
            if let Some(rejected @ AuthOutcome::Failed { .. }) = last_outcome {
                apply_auth_outcome(&mut s, rejected);
            } else {
                apply_auth_outcome(&mut s, AuthOutcome::AlreadyOnline);
            }
            return 0;
        }
        let outcome = do_auth(inner, probe.as_ref().or(observed));
        if inner.waiting_for_ip() {
            return 0;
        }
        if outcome.is_ok() {
            let mut s = inner.snapshot.lock().unwrap_or_else(|e| e.into_inner());
            apply_auth_outcome(&mut s, outcome);
            return 0;
        }
        last_outcome = Some(outcome);
        log_warn!("第 {attempt}/{} 次认证失败", cfg.max_retries);
        if attempt < cfg.max_retries {
            sleep_interruptible(inner, cfg.retry_interval);
        }
    }
    if let Some(outcome) = last_outcome {
        let mut s = inner.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        apply_auth_outcome(&mut s, outcome);
    }
    log_error!("连续 {} 次认证失败，进入退避等待", cfg.max_retries);
    previous_failures.saturating_add(1)
}

fn do_auth(inner: &Arc<Inner>, observed: Option<&NetStatus>) -> AuthOutcome {
    inner.set_state(GuardianState::Authenticating);
    let (outcome, net) = inner
        .session
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .checked_login(&inner.cfg(), observed, CHECK_TIMEOUT);
    if let Some(net) = net {
        if observed == Some(&net) {
            let mut snapshot = inner.snapshot.lock().unwrap_or_else(|e| e.into_inner());
            snapshot.net = Some(net);
            snapshot.last_net_ts = Some(now_secs());
        } else {
            inner.record_net(&inner.cfg(), net);
        }
    }
    inner.set_state(GuardianState::Monitoring);
    match &outcome {
        AuthOutcome::Success => log_info!("认证成功"),
        AuthOutcome::AlreadyOnline => log_info!("已在线，无需认证"),
        AuthOutcome::Failed { msg } => log_error!("认证失败: {msg}"),
        AuthOutcome::NetworkError { msg } => log_error!("认证网络错误: {msg}"),
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Operator;

    #[test]
    fn backoff_grows_and_caps() {
        let cfg = Config {
            retry_interval: Duration::from_secs(10),
            ..Config::default()
        };
        assert_eq!(backoff_delay(&cfg, 0), Duration::from_secs(30)); // = check_interval
        assert_eq!(backoff_delay(&cfg, 1), Duration::from_secs(10));
        assert_eq!(backoff_delay(&cfg, 2), Duration::from_secs(20));
        assert_eq!(backoff_delay(&cfg, 3), Duration::from_secs(40));
        assert_eq!(backoff_delay(&cfg, 8), Duration::from_secs(600)); // 封顶
    }

    #[test]
    fn backoff_does_not_overflow() {
        let cfg = Config {
            retry_interval: Duration::from_secs(3600),
            ..Config::default()
        };
        // 极大失败数不应 panic（饱和运算 + 指数封顶）
        assert_eq!(backoff_delay(&cfg, u32::MAX), Duration::from_secs(600));
    }

    #[test]
    fn state_strings_are_stable() {
        // LuCI 前端按这些字符串判断，改动即为破坏性变更
        assert_eq!(GuardianState::Stopped.as_str(), "stopped");
        assert_eq!(GuardianState::Monitoring.as_str(), "monitoring");
        assert_eq!(GuardianState::Authenticating.as_str(), "authenticating");
    }

    fn test_inner(cfg: Config) -> Inner {
        Inner {
            running: AtomicBool::new(cfg.enabled),
            manual_kick: Arc::new(AtomicBool::new(false)),
            reload: Arc::new(AtomicBool::new(false)),
            shutdown: Arc::new(AtomicBool::new(false)),
            state: Mutex::new(GuardianState::Monitoring),
            cfg: Mutex::new(Arc::new(cfg)),
            cfg_path: Mutex::new(PathBuf::from("/nonexistent")),
            snapshot: Mutex::new(Snapshot::default()),
            session: Mutex::new(crate::session::Session::default()),
        }
    }

    #[test]
    fn no_ipv4_clears_previous_address_and_bypasses_auth_backoff() {
        let inner = test_inner(Config::default());
        inner.snapshot.lock().unwrap().wan_ip = Some("192.0.2.10".into());
        let reason = "上联接口 wwan 尚未获取可用 IPv4 地址".to_owned();
        inner.record_net(
            &inner.cfg(),
            NetStatus::NoIpv4 {
                reason: reason.clone(),
            },
        );
        let status = inner.status_json();
        assert_eq!(status["net"]["kind"], "no_ipv4");
        assert_eq!(status["network"]["reason"], reason);
        assert!(status["health"]["issues"]
            .as_array()
            .unwrap()
            .contains(&json!(reason)));
        assert!(status["wan_ip"].is_null());
        assert_eq!(inner.next_interval(&inner.cfg(), 9), IP_RECHECK);
        inner.record_net(&inner.cfg(), NetStatus::Connected);
        assert!(!inner.waiting_for_ip());
        assert_eq!(
            inner.next_interval(&inner.cfg(), 0),
            inner.cfg().check_interval
        );
    }

    #[test]
    fn status_json_shape() {
        let cfg = Config {
            auth_url: "http://10.0.0.1:801/eportal/portal/login".into(),
            student_id: "12345678".into(),
            password: "TestPass123".into(),
            operator: Operator::Unicom,
            ..Config::default()
        };
        let inner = test_inner(cfg);

        let v = inner.status_json();
        assert_eq!(v["schema_version"], STATUS_SCHEMA_VERSION);
        assert!(v["updated_at"].is_u64());
        assert_eq!(v["state"], "monitoring");
        assert_eq!(v["enabled"], true);
        assert_eq!(v["service"]["running"], true);
        assert_eq!(v["health"]["ok"], true);
        assert_eq!(v["consecutive_failures"], 0);
        assert!(v["net"].is_null());
        assert!(v["last_auth"].is_null());
        assert_eq!(v["config_problems"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn status_json_reports_unconfigured_auth_url() {
        // 装完是空模板，首页应当提示去填认证地址，而不是默默拿默认值去认证
        let cfg = Config {
            student_id: "12345678".into(),
            password: "TestPass123".into(),
            ..Config::default()
        };
        let problems = test_inner(cfg).status_json()["config_problems"]
            .as_array()
            .unwrap()
            .len();
        assert_eq!(problems, 1, "只差认证地址一项");
    }

    #[test]
    fn status_json_never_contains_password() {
        // 回归：状态文件是给 rpcd / LuCI 读的，绝不能把凭据带出去
        let cfg = Config {
            student_id: "12345678".into(),
            password: "SuperSecret123".into(),
            ..Config::default()
        };
        let inner = test_inner(cfg);
        let text = inner.status_json().to_string();
        assert!(
            !text.contains("SuperSecret123"),
            "状态文件泄漏了密码: {text}"
        );
        assert!(!text.contains("12345678"), "状态文件泄漏了学号: {text}");
    }

    #[test]
    fn status_json_reports_config_problems() {
        // 默认配置没有学号密码 → 应报告出来，供 LuCI 首页提示
        let inner = test_inner(Config::default());
        let problems = inner.status_json()["config_problems"]
            .as_array()
            .unwrap()
            .len();
        assert!(problems >= 2, "默认配置应报出学号/密码缺失");
    }

    #[test]
    fn portal_rejection_uses_normal_retry_and_failure_reporting() {
        check_rejected_retry(false);
    }

    #[test]
    fn recovered_link_prevents_a_second_submission_and_preserves_rejection() {
        check_rejected_retry(true);
    }

    fn check_rejected_retry(recovers: bool) {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let done = Arc::new(AtomicBool::new(false));
        let logins = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let worker = {
            let done = Arc::clone(&done);
            let logins = Arc::clone(&logins);
            std::thread::spawn(move || {
                let mut released = false;
                while !done.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            stream
                                .set_read_timeout(Some(Duration::from_secs(2)))
                                .unwrap();
                            let mut request = Vec::new();
                            let mut buffer = [0u8; 1024];
                            while request.len() < 4096 {
                                let Ok(n) = stream.read(&mut buffer) else {
                                    break;
                                };
                                if n == 0 {
                                    break;
                                }
                                request.extend_from_slice(&buffer[..n]);
                                if request.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                            let path = String::from_utf8_lossy(&request);
                            if path.starts_with("GET /eportal/portal/login?") {
                                assert!(!released, "出口已恢复却再次提交认证");
                                logins.fetch_add(1, Ordering::SeqCst);
                            }
                            let body = if path.starts_with("GET /check ") {
                                released = recovers && logins.load(Ordering::SeqCst) > 0;
                                if released {
                                    "online"
                                } else {
                                    "<form action='/eportal'>"
                                }
                            } else {
                                "dr1005({\"result\":0,\"msg\":\"请输入短信验证码\"})"
                            };
                            write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5))
                        }
                        Err(_) => break,
                    }
                }
            })
        };
        let cfg = Config {
            auth_url: format!("http://127.0.0.1:{port}/eportal/portal/login"),
            check_url: format!("http://127.0.0.1:{port}/check"),
            fixed_ip: Some("198.18.0.1".into()),
            student_id: "student".into(),
            password: "secret".into(),
            max_retries: 2,
            retry_interval: Duration::from_millis(5),
            ..Config::default()
        };
        let inner = Arc::new(test_inner(cfg));
        let failures = run_retry_burst(&inner, None, 0);
        done.store(true, Ordering::SeqCst);
        worker.join().unwrap();
        assert_eq!(failures, u32::from(!recovers));
        assert!(logins.load(Ordering::SeqCst) >= if recovers { 1 } else { 2 });
        if recovers {
            assert_eq!(inner.snapshot().net, Some(NetStatus::Connected));
        }
        assert_eq!(inner.status_json()["last_auth"]["kind"], "failed");
    }

    #[test]
    fn status_json_serializes_net_and_auth() {
        let inner = test_inner(Config::default());
        {
            let mut s = inner.snapshot.lock().unwrap();
            s.net = Some(NetStatus::CaptivePortal {
                redirect: "http://x/a79.htm?wlanuserip=10.20.30.41&token=private-secret".into(),
            });
            s.last_auth = Some(AuthOutcome::Failed {
                msg: "AC认证失败".into(),
            });
            s.last_auth_ts = Some(1788220800);
            s.consecutive_failures = 3;
            s.next_check_secs = 40;
        }
        let v = inner.status_json();
        assert_eq!(v["net"]["kind"], "captive_portal");
        assert_eq!(v["net"]["redirect"], "http://x/a79.htm");
        assert!(!v.to_string().contains("private-secret"));
        assert_eq!(v["last_auth"]["kind"], "failed");
        assert_eq!(v["last_auth"]["msg"], "AC认证失败");
        assert_eq!(v["last_auth_ts"], 1788220800);
        assert_eq!(v["consecutive_failures"], 3);
        assert_eq!(v["next_check_secs"], 40);
    }

    #[test]
    fn atomic_write_creates_dirs_and_replaces() {
        let dir = std::env::temp_dir().join(format!("cag-test-{}", std::process::id()));
        let path = dir.join("nested").join("status.json");
        let _ = std::fs::remove_dir_all(&dir);

        write_atomic(&path, r#"{"a":1}"#).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), r#"{"a":1}"#);

        // 覆盖写：不应残留临时文件，也不应读到半截内容
        write_atomic(&path, r#"{"a":2}"#).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), r#"{"a":2}"#);
        assert!(!path.with_extension("json.tmp").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reload_from_disk_missing_file_keeps_defaults() {
        let inner = Arc::new(test_inner(Config::default()));
        // 路径不存在时 Config::load 返回默认配置而非报错
        reload_from_disk(&inner).unwrap();
        assert!(inner.running.load(Ordering::SeqCst));
    }

    #[test]
    fn apply_auth_outcome_already_online_does_not_overwrite_success() {
        let mut s = Snapshot::default();
        apply_auth_outcome(&mut s, AuthOutcome::Success);
        let ts1 = s.last_auth_ts;
        assert!(matches!(s.last_auth, Some(AuthOutcome::Success)));

        // AlreadyOnline 不应降级 Success
        apply_auth_outcome(&mut s, AuthOutcome::AlreadyOnline);
        assert!(matches!(s.last_auth, Some(AuthOutcome::Success)));
        assert_eq!(s.last_auth_ts, ts1, "时间戳不应被 AlreadyOnline 覆盖");
    }

    #[test]
    fn apply_auth_outcome_already_online_updates_when_not_success() {
        let mut s = Snapshot::default();
        apply_auth_outcome(&mut s, AuthOutcome::Failed { msg: "x".into() });
        apply_auth_outcome(&mut s, AuthOutcome::AlreadyOnline);
        assert!(matches!(s.last_auth, Some(AuthOutcome::AlreadyOnline)));
    }

    #[test]
    fn apply_auth_outcome_success_overwrites_already_online() {
        let mut s = Snapshot::default();
        apply_auth_outcome(&mut s, AuthOutcome::AlreadyOnline);
        apply_auth_outcome(&mut s, AuthOutcome::Success);
        assert!(matches!(s.last_auth, Some(AuthOutcome::Success)));
    }

    #[test]
    fn reload_applies_enabled_flag() {
        let dir = std::env::temp_dir().join(format!("cag-reload-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cfg");
        let write = |v: &str| {
            std::fs::write(
                &path,
                format!("config campus-auth-router 'main'\n\toption enabled '{v}'\n"),
            )
            .unwrap()
        };

        write("0");
        let cfg = Config {
            enabled: true,
            ..Config::default()
        };
        let mut inner = test_inner(cfg);
        inner.cfg_path = Mutex::new(path.clone());
        let inner = Arc::new(inner);

        assert!(inner.running.load(Ordering::SeqCst));

        // enabled=0 → 守护关闭，但进程继续跑（仍检测网络）
        reload_from_disk(&inner).unwrap();
        assert!(
            !inner.running.load(Ordering::SeqCst),
            "enabled=0 应关闭守护"
        );
        assert!(!inner.cfg().enabled);

        // 改回 1 → 重新开启，无需重启进程
        write("1");
        reload_from_disk(&inner).unwrap();
        assert!(inner.running.load(Ordering::SeqCst), "enabled=1 应重新开启");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
