use super::Fixture;
use std::cell::Cell;
use synra_plugin_sdk::views::{
    Guest, Interaction, ViewContext, ViewControl, ViewEffect, ViewError, ViewNode, ViewTree,
};
use synra_plugin_sdk::{Outcome, host};

thread_local! {
    static COUNT: Cell<Option<u32>> = const { Cell::new(None) };
}

fn effect_denied() -> bool {
    matches!(
        host::platform_open_url("https://example.invalid/"),
        Outcome::Err(_)
    )
}

impl Guest for Fixture {
    fn open(ctx: ViewContext) -> Result<ViewTree, ViewError> {
        if ctx.entry != "counter" || ctx.language != "zh-CN" || !ctx.dark || !effect_denied() {
            return Err(ViewError::Unavailable);
        }
        COUNT.set(Some(0));
        Self::read(ctx.id)
    }

    fn read(id: u64) -> Result<ViewTree, ViewError> {
        match id {
            14 => loop {
                std::hint::spin_loop();
            },
            15 => core::arch::wasm32::unreachable(),
            _ => {}
        }
        let count = COUNT.get().ok_or(ViewError::Stale)?;
        let nodes = match id {
            1 if effect_denied() => vec![
                ViewNode::column(0, [1, 2, 3]),
                ViewNode::text(1, "计数器"),
                ViewNode::status(2, format!("已点击 {count} 次")),
                ViewNode::button(3, "加一", "increment", true),
            ],
            2 => (0..513).map(|n| ViewNode::text(n, "x")).collect(),
            3 => vec![ViewNode::text(0, "x".repeat(4097))],
            4 => vec![ViewNode {
                id: 0,
                control: ViewControl::Text(vec![0xff]),
            }],
            5 => vec![ViewNode::button(0, "x", "x".repeat(65), true)],
            6 => vec![ViewNode::column(0, [1, 2]), ViewNode::text(1, "x")],
            7 => (0..17)
                .map(|n| ViewNode::text(n, "x".repeat(4096)))
                .collect(),
            8 => vec![ViewNode::status(0, "x".repeat(129))],
            9 => vec![ViewNode::text(0, "x".repeat(4096))],
            10 => vec![ViewNode::column(0, vec![1; 65])],
            11 => vec![ViewNode::select_file(0, "bad", "send")],
            12 => vec![ViewNode::select_file(0, "X".repeat(36), "send")],
            13 => vec![ViewNode::select_file(
                0,
                "00000000-0000-4000-8000-000000000001",
                "send",
            )],
            16 => vec![ViewNode::edit_text(0, "内容", "submit", 80)],
            17 => vec![ViewNode::edit_text(0, "内容", "submit", 0)],
            18 => vec![ViewNode::edit_text(0, "内容", "submit", 4097)],
            19 => vec![ViewNode::edit_text(0, "a".repeat(129), "submit", 80)],
            23 => vec![ViewNode::gesture_surface(
                0,
                "00000000-0000-4000-8000-000000000003",
                2,
            )],
            24 => vec![ViewNode::gesture_surface(0, "x".repeat(4096), 2)],
            25 => vec![ViewNode::gesture_surface(0, "X".repeat(36), 2)],
            20..=22 => vec![
                ViewNode::grid(
                    0,
                    if id == 21 { 6 } else { 3 },
                    if id == 22 { vec![1; 65] } else { vec![1] },
                ),
                ViewNode::button(1, "Send", "send", true),
            ],
            _ => return Err(ViewError::Rejected),
        };
        Ok(ViewTree { root: 0, nodes })
    }

    fn interact(event: Interaction) -> Result<ViewEffect, ViewError> {
        if event.binding == "schedule" {
            return Ok(ViewEffect::RefreshSchedule((0..event.request).collect()));
        }
        if event.binding == "wait" {
            if synra_plugin_sdk::host::env_request_id() == synra_plugin_sdk::host::env_request_id()
            {
                return Err(ViewError::Rejected);
            }
            let now = synra_plugin_sdk::host::env_monotonic_ms();
            return Ok(ViewEffect::RefreshAt(now.saturating_add(5000)));
        }
        if event.binding == "submit" {
            return match event.input {
                synra_plugin_sdk::views::ViewInput::Submitted(value) if value == "输入🙂" => {
                    Ok(ViewEffect::Refresh)
                }
                _ => Err(ViewError::Rejected),
            };
        }
        if event.binding == "sync" {
            return Ok(ViewEffect::request_sync(match event.request {
                1 => "x".repeat(4096),
                2 => "X".repeat(36),
                _ => "00000000-0000-4000-8000-000000000007".into(),
            }));
        }
        if event.id != 1 || event.node != 3 || event.binding != "increment" || event.request != 42 {
            return Err(ViewError::Rejected);
        }
        let count = COUNT.get().ok_or(ViewError::Stale)?;
        if effect_denied() {
            return Err(ViewError::Rejected);
        }
        COUNT.set(Some(count + 1));
        Ok(ViewEffect::Refresh)
    }

    fn close(id: u64) {
        if id == 1 && effect_denied() {
            COUNT.set(None);
        }
    }
}
