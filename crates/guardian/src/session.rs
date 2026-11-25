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
        if cfg.protocol != "feiyoung_hbct" {
            return netcheck::check(&cfg.check_url, timeout);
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
