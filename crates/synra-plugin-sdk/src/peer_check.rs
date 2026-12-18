//! Optional, page-local check of a paired computer's installation and permissions.
//! A positive response is configuration information only. The host still owns
//! all approvals, including the single-use offer to send a missing package.
use crate::{
    Outcome, host,
    views::{ViewEffect, ViewError, ViewNode as Node},
};
use serde_json::Value;

#[cfg(test)]
mod tests;

type Permission = (&'static str, &'static str);

#[derive(PartialEq, Eq)]
enum State {
    Waiting,
    Missing,
    Notice(&'static str),
}

/// One outstanding check per page. Drop on target change, disconnection or close.
///
/// Reserve node 25 (`back`), 120 (`checkSetup`), 121–123 (including
/// `syncPlugin`) and IDs from 124 for each permission (`checkAccess`).
/// Route only press events here. Handle 25 by dropping this component.
pub struct PeerCheck {
    title: &'static str,
    permissions: &'static [Permission],
    peer: String,
    ticket: String,
    deadline: u64,
    expires: u64,
    operation: Option<&'static str>,
    state: State,
}

impl PeerCheck {
    /// Add to the plugin's normal page after the user selects a computer.
    pub fn entry() -> Node {
        Node::button(120, "检查对端安装与权限…", "checkSetup", true)
    }

    /// Start on an explicit press of the entry. Pass (short label, exact
    /// declared capability) pairs. A single permission is checked directly.
    /// With several choices the user first sees the installation state.
    pub fn begin(
        peer: &str,
        title: &'static str,
        permissions: &'static [Permission],
    ) -> (Self, ViewEffect) {
        Self::request(peer, title, permissions, Self::initial(permissions))
    }

    const fn initial(permissions: &[Permission]) -> Option<Permission> {
        match permissions {
            [one] => Some(*one),
            _ => None,
        }
    }

    fn request(
        peer: &str,
        title: &'static str,
        permissions: &'static [Permission],
        permission: Option<Permission>,
    ) -> (Self, ViewEffect) {
        let now = host::env_monotonic_ms();
        let mut check = Self {
            title,
            permissions,
            peer: peer.into(),
            ticket: String::new(),
            deadline: now.saturating_add(6_000),
            // Use one scheduled refresh to retire stale suggestions even
            // when the panel is left open. The host checks its own lease.
            expires: now.saturating_add(59_000),
            operation: permission.map(|(title, _)| title),
            state: State::Waiting,
        };
        match host::device_plugin_status(peer, permission.map(|(_, cap)| cap)) {
            Outcome::Ok(id) if !id.is_empty() => {
                check.ticket = id;
                let effect = ViewEffect::RefreshSchedule(vec![check.deadline, check.expires]);
                (check, effect)
            }
            other => {
                check.state = State::Notice(match other {
                    Outcome::Err(e) if e.code == "device_offline" => "设备离线，请重新扫描",
                    Outcome::Err(e) if e.code == "capability_denied" => {
                        "请核对本机设备列表和发送权限"
                    }
                    _ => "无法发起检查，请稍后重试",
                });
                (check, ViewEffect::Refresh)
            }
        }
    }

    fn expire(&mut self, now: u64) {
        if self.state == State::Waiting && now >= self.deadline {
            self.state = State::Notice("检查超时，无法确定对端状态");
        } else if self.state == State::Missing && now >= self.expires {
            self.state = State::Notice("检查结果已过期，请重新检查");
        }
    }

    /// Advance time on page reads, including scheduled refreshes.
    pub fn refresh(&mut self, now: u64) {
        self.expire(now);
    }

    /// Route a lifecycle event here before processing business messages.
    /// Only the current private host reply can update the page.
    pub fn receive(&mut self, event: &Value, now: u64) -> bool {
        self.expire(now);
        if self.state != State::Waiting
            || event.get("event").and_then(Value::as_str) != Some("_synra.plugin.status.checked")
            || event.get("senderPluginId").is_some()
            || event.get("from").and_then(Value::as_str) != Some(self.peer.as_str())
            || event.get("requestId").and_then(Value::as_str) != Some(self.ticket.as_str())
        {
            return false;
        }
        let Some(payload) = event
            .get("payload")
            .and_then(Value::as_object)
            .filter(|p| p.len() == 1)
        else {
            return false;
        };
        self.state = match payload.get("status").and_then(Value::as_str) {
            Some("missing") => State::Missing,
            Some("awaitingConsent") => State::Notice("对端已安装，等待对方授权运行"),
            Some("disabled") => State::Notice("对端已停用，请对方在插件管理中启用"),
            Some("permissionRequired") => {
                State::Notice("对端未授予此权限，请对方检查插件权限和系统支持")
            }
            Some("enabled") if self.operation.is_some() => {
                State::Notice("对端已授予此权限。实际操作仍需系统支持和对方确认。")
            }
            Some("enabled") if self.permissions.is_empty() => State::Notice("对端已启用。"),
            Some("enabled") => State::Notice("对端已启用。可继续检查具体操作的权限。"),
            None if payload.get("error").is_some_and(Value::is_string) => {
                State::Notice("检查失败，无法确定对端状态")
            }
            _ => return false,
        };
        true
    }

    /// Append the result, return action and any available follow-up actions.
    pub fn render(&self, nodes: &mut Vec<Node>) {
        let message = match self.state {
            State::Waiting => "正在检查…",
            State::Missing => "对端未安装此插件。可以请求发送插件包，由对方决定是否安装和授权。",
            State::Notice(text) => text,
        };
        nodes.push(Node::text(
            121,
            format!("{} · {message}", self.operation.unwrap_or("插件状态")),
        ));
        nodes.push(Node::button(25, "返回操作列表", "back", true));
        if self.state == State::Waiting {
            return;
        }
        if self.state == State::Missing {
            nodes.push(Node::button(
                122,
                format!("同步 {}…", self.title),
                "syncPlugin",
                true,
            ));
        }
        nodes.push(Node::button(120, "重新检查", "checkSetup", true));
        if self.state != State::Missing && self.permissions.len() > 1 {
            nodes.push(Node::text(123, "仅查询下列权限，不会执行操作。"));
            for (id, (name, _)) in (124..).zip(self.permissions) {
                nodes.push(Node::button(
                    id,
                    format!("检查{name}权限"),
                    "checkAccess",
                    true,
                ));
            }
        }
    }

    /// Process an action from this component for the still-selected peer.
    ///
    /// # Errors
    /// Rejects other targets, unknown controls and requests while waiting.
    pub fn interact(
        &mut self,
        peer: &str,
        node: u32,
        binding: &str,
    ) -> Result<ViewEffect, ViewError> {
        if self.peer != peer || self.state == State::Waiting {
            return Err(ViewError::Stale);
        }
        let permission = match (node, binding) {
            (120, "checkSetup") => Self::initial(self.permissions),
            (124.., "checkAccess")
                if self.state != State::Missing && self.permissions.len() > 1 =>
            {
                Some(
                    *self
                        .permissions
                        .get((node - 124) as usize)
                        .ok_or(ViewError::Rejected)?,
                )
            }
            (122, "syncPlugin") if self.state == State::Missing => {
                return Ok(self.sync(host::env_monotonic_ms()));
            }
            _ => return Err(ViewError::Rejected),
        };
        let (next, effect) = Self::request(peer, self.title, self.permissions, permission);
        *self = next;
        Ok(effect)
    }

    fn sync(&mut self, now: u64) -> ViewEffect {
        self.expire(now);
        if self.state != State::Missing {
            return ViewEffect::Refresh;
        }
        self.state = State::Notice("请重新检查对端安装状态。同步插件包后仍需对方安装并授权。");
        ViewEffect::request_sync(std::mem::take(&mut self.ticket))
    }
}
