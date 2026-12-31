//! 统一异步任务注册表：所有后台任务均可被「全部停止」与退出清理取消。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::util::now_millis;

#[derive(Clone)]
struct Entry {
    id: u64,
    module: String,
    label: String,
    started_at: i64,
    token: CancellationToken,
}

#[derive(Default)]
struct Inner {
    seq: u64,
    tasks: HashMap<u64, Entry>,
}

/// 任务注册表（可克隆，内部共享）。
#[derive(Clone, Default)]
pub struct TaskRegistry {
    inner: Arc<Mutex<Inner>>,
}

/// 任务守卫：丢弃时自动注销。
pub struct TaskGuard {
    registry: TaskRegistry,
    id: u64,
    token: CancellationToken,
}

impl TaskGuard {
    /// 该任务的取消令牌。
    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        let mut inner = self
            .registry
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        inner.tasks.remove(&self.id);
    }
}

impl TaskRegistry {
    /// 新建注册表。
    pub fn new() -> Self {
        Self::default()
    }

    /// 注册任务并返回守卫与取消令牌。
    pub fn register(&self, module: &str, label: &str) -> (TaskGuard, CancellationToken) {
        let token = CancellationToken::new();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.seq += 1;
        let id = inner.seq;
        inner.tasks.insert(
            id,
            Entry {
                id,
                module: module.to_string(),
                label: label.to_string(),
                started_at: now_millis(),
                token: token.clone(),
            },
        );
        (
            TaskGuard {
                registry: self.clone(),
                id,
                token: token.clone(),
            },
            token,
        )
    }

    /// 取消全部任务，返回取消数量。
    pub fn cancel_all(&self) -> usize {
        let entries: Vec<Entry> = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.tasks.drain().map(|(_, e)| e).collect()
        };
        let count = entries.len();
        for entry in entries {
            entry.token.cancel();
        }
        count
    }

    /// 列出活动任务。
    pub fn list_active(&self) -> Vec<Value> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .tasks
            .values()
            .map(|t| {
                json!({
                    "id": t.id,
                    "module": t.module,
                    "label": t.label,
                    "startedAt": t.started_at,
                })
            })
            .collect()
    }
}
