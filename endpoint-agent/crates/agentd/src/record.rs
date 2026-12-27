//! Cửa duy nhất để ghi event: gắn thời gian, chấm điểm, đi qua bộ che, xuống spool.

use std::sync::{Arc, Mutex, MutexGuard};

use dlp_core::{
    rules::{LockLevel, Scorer, State, Verdict},
    spool::{Draft, Spool, Stamp},
};
use anyhow::Result;
use dlp_platform::sys;
use serde_json::{Value, json};
use tokio::sync::Notify;
use uuid::Uuid;

use crate::policy::Policy;

fn now_ms() -> i64 {
    (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}

/// Đủ điều kiện tự khóa. Gửi đi sau khi event làm căn cứ đã nằm trên đĩa.
#[derive(Clone, Debug)]
pub struct AutoOrder {
    pub level: LockLevel,
    pub verdict: Verdict,
}

pub struct Recorder {
    spool: Mutex<Spool>,
    scorer: Mutex<Scorer>,
    auto: std::sync::mpsc::Sender<AutoOrder>,
    boot_id: Uuid,
    /// Đánh thức luồng gửi.
    pub wake: Notify,
}

impl Recorder {
    #[cfg(test)]
    pub fn quiet(spool: Spool) -> Arc<Recorder> {
        Recorder::new(spool, &Policy::load(std::path::Path::new("khong-co")).unwrap(), std::sync::mpsc::channel().0).unwrap()
    }

    pub fn new(mut spool: Spool, policy: &Policy, auto: std::sync::mpsc::Sender<AutoOrder>) -> Result<Arc<Recorder>> {
        let state: State = spool.get("risk")?.and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
        spool.policy_version = policy.version;
        let scorer = Scorer::new(policy.rules.clone(), policy.lists.clone(), policy.auto_lock, state)?;
        Ok(Arc::new(Recorder { spool: Mutex::new(spool), scorer: Mutex::new(scorer), auto, boot_id: sys::boot_id(), wake: Notify::new() }))
    }

    pub fn use_policy(&self, p: &Policy) -> Result<()> {
        self.scorer.lock().unwrap().replace(p.rules.clone(), p.lists.clone(), p.auto_lock)?;
        self.spool().policy_version = p.version;
        Ok(())
    }

    pub fn risk(&self) -> u32 {
        self.scorer.lock().unwrap().score(now_ms())
    }

    pub fn network(&self, up: bool) {
        self.scorer.lock().unwrap().network(up, now_ms());
    }

    pub fn boot_id(&self) -> Uuid {
        self.boot_id
    }

    pub fn stamp(&self) -> Stamp {
        Stamp { at: time::OffsetDateTime::now_utc(), boot_id: self.boot_id, mono_ms: sys::uptime_ms() }
    }

    pub fn spool(&self) -> MutexGuard<'_, Spool> {
        self.spool.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn write(&self, mut drafts: Vec<Draft>) -> Vec<u64> {
        if drafts.is_empty() {
            return Vec::new();
        }
        let mut order = None;
        let mut state = None;
        {
            let mut scorer = self.scorer.lock().unwrap();
            for d in &mut drafts {
                if d.category == "WEB_ACCESS" {
                    continue;
                }
                d.verdict = scorer.judge(&d.event_type, &d.category, &d.details, now_ms());
                let Some(v) = &d.verdict else { continue };
                state = Some(json!(scorer.state()));
                if v.would_lock {
                    d.details["would_auto_lock"] = json!(true);
                }
                if let Some(level) = v.lock {
                    order = Some(AutoOrder { level, verdict: v.clone() });
                }
            }
        }
        let written = self.spool().append_all(drafts, self.stamp());
        match written {
            Ok(seqs) => {
                self.wake.notify_one();
                if let Some(s) = state
                    && let Err(e) = self.spool().put("risk", &s)
                {
                    log::error!("không lưu được điểm rủi ro: {e:#}");
                }
                if let Some(o) = order {
                    let _ = self.auto.send(o);
                }
                seqs
            }
            Err(e) => {
                log::error!("không ghi được spool: {e:#}");
                Vec::new()
            }
        }
    }

    pub fn event(&self, event_type: &str, category: &str, details: Value) -> Option<u64> {
        self.write(vec![Draft::new(event_type, category, details)]).first().copied()
    }
}
