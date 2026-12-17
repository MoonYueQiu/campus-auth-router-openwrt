//! 守护层协议生命周期。原有适配器保持一次性认证；会话型适配器可独立保活。
use crate::{
    auth::{self, AuthOutcome},
    config::Config,
    feiyoung,
    netcheck::{self, NetStatus},
};
use serde_json::{json, Value};
use std::time::Duration;

#[derive(Default)]
pub struct Session {
    cfg: Option<Box<Config>>,
    feiyoung: Option<feiyoung::Adapter>,
    keepalive_error: Option<String>,
    last_ac: Option<(String, String, String)>,
}

impl Session {
    fn prepare(&mut self, cfg: &Config) {
        let session_cfg = (cfg.protocol == "feiyoung_hbct").then_some(cfg);
        if self.cfg.as_deref() != session_cfg {
            self.feiyoung = None;
            self.keepalive_error = None;
            self.cfg = session_cfg.map(|cfg| Box::new(cfg.clone()));
        }
    }
    fn missing_ipv4(&mut self, cfg: &Config) -> Option<NetStatus> {
        let reason = crate::egress::check_ipv4(cfg).err()?;
        self.feiyoung = None;
        self.last_ac = None;
        Some(NetStatus::NoIpv4 { reason })
    }

    /// Manual, daemon and standalone CLI operations use the same release criteria.
    pub fn checked_login(
        &mut self,
        cfg: &Config,
        observed: Option<&NetStatus>,
        timeout: Duration,
    ) -> (AuthOutcome, Option<NetStatus>) {
        let issues = cfg.validate();
        if !issues.is_empty() {
            return (
                AuthOutcome::Failed {
                    msg: issues.join("；"),
                },
                observed.cloned(),
            );
        }
        let needs_ac = matches!(cfg.protocol.as_str(), "eportal_jsonp" | "srun");
        let before = observed.cloned().or_else(|| {
            if needs_ac {
                Some(self.check(cfg, timeout))
            } else {
                self.missing_ipv4(cfg)
            }
        });
        if let Some(NetStatus::NoIpv4 { reason }) = &before {
            return (
                AuthOutcome::NetworkError {
                    msg: reason.clone(),
                },
                before,
            );
        }
        if let Some(NetStatus::CaptivePortal { redirect }) = &before {
            let ac = netcheck::extract_ac_params(redirect);
            // A new interception may belong to a different controller.
            self.last_ac = Some(ac);
        }
        let ac = self.last_ac.clone();
        let outcome = self.authenticate(
            cfg,
            ac.as_ref()
                .map(|(i, n, u)| (i.as_str(), n.as_str(), u.as_str())),
        );
        if !outcome.is_ok() {
            if matches!(outcome, AuthOutcome::NetworkError { .. }) {
                if let Some(NetStatus::NoIpv4 { reason }) = self.missing_ipv4(cfg) {
                    return (
                        AuthOutcome::NetworkError {
                            msg: reason.clone(),
                        },
                        Some(NetStatus::NoIpv4 { reason }),
                    );
                }
            }
            return (outcome, before);
        }
        // These adapters already confirm network release as part of their own exchange.
        if matches!(cfg.protocol.as_str(), "feiyoung_hbct" | "feiyoung_wispr")
            || cfg.protocol == "ruijie_eportal" && cfg.ruijie_variant == "cuit_cas"
        {
            return (outcome, Some(NetStatus::Connected));
        }
        let mut net = self.check(cfg, timeout);
        if !matches!(net, NetStatus::Connected | NetStatus::NoIpv4 { .. }) {
            // Allow firewall/DNS propagation without submitting credentials again.
            std::thread::sleep(Duration::from_secs(1));
            net = self.check(cfg, timeout);
        }
        let reason = match &net {
            NetStatus::Connected => return (outcome, Some(net)),
            NetStatus::CaptivePortal { .. } => "出口仍被认证门户拦截",
            NetStatus::DnsPending => "出口 DNS 尚未就绪",
            NetStatus::NoIpv4 { reason } | NetStatus::Disconnected { reason } => reason.as_str(),
        };
        (
            AuthOutcome::NetworkError {
                msg: format!("门户已接受认证，联网复检未通过：{}", reason),
            },
            Some(net),
        )
    }
    pub fn authenticate(&mut self, cfg: &Config, ac: Option<(&str, &str, &str)>) -> AuthOutcome {
        self.prepare(cfg);
        if cfg.protocol != "feiyoung_hbct" {
            return auth::authenticate_with_ac(cfg, ac);
        }
        let problems = cfg.validate();
        if !problems.is_empty() {
            return AuthOutcome::Failed {
                msg: problems.join("；"),
            };
        }
        // 手动点击已在线的同一会话时保留Cookie和保活计时，不把它降为无会话。
        if let Some(adapter) = self.feiyoung.as_mut() {
            if adapter.is_active()
                && crate::egress::resolve(cfg).is_ok_and(|binding| &binding == adapter.binding())
                && matches!(adapter.check(cfg), NetStatus::Connected)
            {
                return AuthOutcome::AlreadyOnline;
            }
        }
        self.feiyoung = None;
        let mut adapter = match feiyoung::Adapter::new(cfg) {
            Ok(adapter) => adapter,
            Err(msg) => return AuthOutcome::NetworkError { msg },
        };
        let outcome = adapter.authenticate(cfg);
        if outcome.is_ok() {
            self.feiyoung = Some(adapter);
            self.keepalive_error = None;
        }
        outcome
    }
    pub fn check(&mut self, cfg: &Config, timeout: Duration) -> NetStatus {
        self.prepare(cfg);
        if let Some(status) = self.missing_ipv4(cfg) {
            return status;
        }
        if cfg.protocol != "feiyoung_hbct" {
            return netcheck::check_portal(
                &cfg.check_url,
                timeout,
                cfg.protocol == "ruijie_eportal" && cfg.ruijie_variant == "cuit_cas",
            );
        }
        match feiyoung::Adapter::new(cfg) {
            Ok(mut adapter) => {
                if self
                    .feiyoung
                    .as_ref()
                    .is_some_and(|old| old.binding() != adapter.binding())
                {
                    self.feiyoung = None;
                    return NetStatus::CaptivePortal {
                        redirect: String::new(),
                    };
                }
                adapter.check(cfg)
            }
            Err(reason) => NetStatus::Disconnected { reason },
        }
    }
    pub fn tick(&mut self, cfg: &Config) -> Result<bool, String> {
        self.prepare(cfg);
        let Some(adapter) = self.feiyoung.as_mut() else {
            return Ok(false);
        };
        match adapter.tick(cfg) {
            Ok(result) => Ok(result),
            Err(error) => {
                self.feiyoung = None;
                self.keepalive_error = Some(error.clone());
                Err(error)
            }
        }
    }
    pub fn status(&self, cfg: &Config) -> Value {
        if cfg.protocol != "feiyoung_hbct" {
            return Value::Null;
        }
        let mut value = self.feiyoung.as_ref().map(|a| a.status(cfg)).unwrap_or_else(|| json!({
            "active":false,"implementation":"public_source","campus_verified":false,
            "client_type":cfg.feiyoung_client_type,"keepalive_enabled":cfg.feiyoung_keepalive
        }));
        value["last_keepalive_error"] = json!(self.keepalive_error);
        value
    }
}
