//! One native page. The host renders the tree and dispatches declared bindings.
use std::cell::RefCell;

use synra_plugin_sdk::host;
use synra_plugin_sdk::views::{
    Guest, Interaction, ViewContext, ViewEffect, ViewError, ViewNode, ViewTree,
};

struct Page {
    context: ViewContext,
    count: u32,
    last_request: u64,
}

thread_local! {
    static PAGE: RefCell<Option<Page>> = const { RefCell::new(None) };
}

impl Guest for super::Plugin {
    fn open(context: ViewContext) -> Result<ViewTree, ViewError> {
        if context.entry != "overview" || PAGE.with_borrow(Option::is_some) {
            return Err(ViewError::Unavailable);
        }
        let id = context.id;
        PAGE.set(Some(Page {
            context,
            count: 0,
            last_request: 0,
        }));
        Self::read(id)
    }

    fn read(id: u64) -> Result<ViewTree, ViewError> {
        PAGE.with_borrow(|slot| {
            let page = slot
                .as_ref()
                .filter(|page| page.context.id == id)
                .ok_or(ViewError::Stale)?;
            Ok(page.tree())
        })
    }

    fn interact(event: Interaction) -> Result<ViewEffect, ViewError> {
        if event.node != 4
            || event.binding != "increment"
            || !matches!(event.input, synra_plugin_sdk::views::ViewInput::Press)
        {
            return Err(ViewError::Rejected);
        }
        PAGE.with_borrow_mut(|slot| {
            let page = slot
                .as_mut()
                .filter(|page| page.context.id == event.id && event.request > page.last_request)
                .ok_or(ViewError::Stale)?;
            page.last_request = event.request;
            page.count = page.count.saturating_add(1);
            Ok(ViewEffect::Refresh)
        })
    }

    fn close(id: u64) {
        PAGE.with_borrow_mut(|slot| {
            if slot.as_ref().is_some_and(|page| page.context.id == id) {
                *slot = None;
            }
        });
    }
}

impl Page {
    fn tree(&self) -> ViewTree {
        let zh = self.context.language.split('-').next() == Some("zh");
        let theme = match (zh, self.context.dark) {
            (true, true) => "深色",
            (true, false) => "浅色",
            (false, true) => "Dark",
            (false, false) => "Light",
        };
        let environment = format!(
            "{} · {theme} · {}",
            host::env_host_kind(),
            self.context.language
        );
        let counter = if zh { "已点击" } else { "Count" };
        let button = if zh { "增加一次" } else { "Increment" };
        let mut nodes = vec![
            ViewNode::text(2, environment),
            ViewNode::status(3, format!("{counter} · {}", self.count)),
            ViewNode::button(4, button, "increment", true),
        ];
        if host::env_can("device:list") {
            let granted = if zh { "已授权" } else { "Granted" };
            nodes.push(ViewNode::status(5, format!("{granted} · device:list")));
            devices(&mut nodes, zh, host::device_list());
        } else {
            let missing = if zh { "未授权" } else { "Missing" };
            nodes.push(ViewNode::status(5, format!("{missing} · device:list")));
        }
        let children = nodes.iter().map(|node| node.id).collect::<Vec<_>>();
        nodes.push(ViewNode::column(1, children));
        ViewTree { root: 1, nodes }
    }
}

fn devices(
    nodes: &mut Vec<ViewNode>,
    zh: bool,
    result: Result<Vec<synra_plugin_sdk::DeviceTarget>, synra_plugin_sdk::Error>,
) {
    let label = |cn, en| if zh { cn } else { en };
    match result {
        Err(_) => nodes.push(ViewNode::text(
            6,
            label("设备读取失败，请刷新", "Unable to read paired devices"),
        )),
        Ok(list) if list.is_empty() => {
            nodes.push(ViewNode::text(
                6,
                label("暂无配对设备", "No paired devices"),
            ));
        }
        Ok(list) => {
            let heading = label("已配对设备", "Paired devices");
            nodes.push(ViewNode::text(6, format!("{heading} · {}", list.len())));
            // Bound the preview even if the host knows hundreds of devices.
            for (id, peer) in (7..15).zip(list) {
                let state = if peer.online {
                    label("在线", "Online")
                } else {
                    label("离线", "Offline")
                };
                nodes.push(ViewNode::text(id, format!("{} · {state}", peer.name)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use synra_plugin_sdk::views::ViewControl;

    #[test]
    fn empty_and_unavailable_are_different_states() {
        let failure = synra_plugin_sdk::Error {
            code: "unavailable".into(),
            message: "private diagnostic".into(),
            details: None,
        };
        for (result, expected) in [
            (Ok(Vec::new()), "暂无配对设备"),
            (Err(failure), "设备读取失败，请刷新"),
        ] {
            let mut nodes = Vec::new();
            devices(&mut nodes, true, result);
            let [node] = nodes.as_slice() else {
                panic!("expected one status line")
            };
            assert_eq!(node.id, 6);
            assert!(
                matches!(&node.control, ViewControl::Text(text) if text == expected.as_bytes())
            );
        }
    }
}
