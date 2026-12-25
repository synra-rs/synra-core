use std::collections::{HashMap, HashSet};

use synra_plugin_api::manifest::{MAX_NAME_LEN, ViewComponents, ViewFeature, validate_action_name};

use super::{
    Component, InvalidView, MAX_CHILDREN, MAX_DEPTH, MAX_LABEL_BYTES, MAX_NODES,
    MAX_PARAGRAPH_BYTES, MAX_TEXT_BYTES, Tree, View,
};

impl Tree {
    /// Validate a host-owned preview. For installed plugins use [Self::validate_for].
    /// A button names a plugin-local event, never a system command.
    ///
    /// # Errors
    /// Returns the first structural, budget or binding refusal. No partial view escapes.
    pub fn validate(self, bindings: &[&str]) -> Result<View, InvalidView> {
        self.validate_with(bindings, None)
    }

    /// Validate every guest frame using the bindings and components negotiated at open.
    /// This borrows the stored names directly, without a new binding list per frame.
    ///
    /// # Errors
    /// Rejects undeclared controls as well as invalid structures, budgets or bindings.
    pub fn validate_for(
        self,
        bindings: &[String],
        components: ViewComponents,
    ) -> Result<View, InvalidView> {
        self.validate_with(bindings, Some(components))
    }

    fn validate_with(
        self,
        bindings: &[impl AsRef<str>],
        components: Option<ViewComponents>,
    ) -> Result<View, InvalidView> {
        let count = self.nodes.len();
        if !(1..=MAX_NODES).contains(&count) {
            return Err(InvalidView::Size);
        }
        let mut nodes = HashMap::with_capacity(count);
        let mut remaining = MAX_TEXT_BYTES;
        let mut editors = 0;
        let mut has_surface = false;
        for node in self.nodes {
            if let Some(allowed) = components
                && let Some(required) = feature(&node.component)
                && !allowed.contains(required)
            {
                return Err(InvalidView::Undeclared(required));
            }
            if let Component::GestureSurface { limit, .. } = &node.component {
                let max = synra_plugin_api::gestures::MAX_CONTACTS;
                if has_surface || !(1..=max).contains(&usize::from(*limit)) {
                    return Err(InvalidView::GestureSurface);
                }
                has_surface = true;
            }
            if let Component::EditText { max_bytes, .. } = &node.component {
                editors += 1;
                if editors > super::MAX_EDITORS
                    || !(1..=super::MAX_SUBMISSION_BYTES).contains(max_bytes)
                {
                    return Err(InvalidView::EditorBudget);
                }
            }
            let size = validate_component(&node.component, bindings)?;
            remaining = remaining.checked_sub(size).ok_or(InvalidView::TextBudget)?;
            if nodes.insert(node.id, node.component).is_some() {
                return Err(InvalidView::DuplicateId);
            }
        }
        let view = View {
            root: self.root,
            nodes,
        };
        view.check_links()?;
        Ok(view)
    }
}

impl View {
    fn check_links(&self) -> Result<(), InvalidView> {
        let count = self.nodes.len();
        let mut visited = HashSet::with_capacity(count);
        let mut navigation = HashSet::new();
        if matches!(
            self.component(self.root),
            Some(Component::Navigation { .. })
        ) {
            return Err(InvalidView::Navigation);
        }
        let mut pending = vec![(self.root, 1)];
        visited.insert(self.root);
        while let Some((id, depth)) = pending.pop() {
            let component = self.component(id).ok_or(InvalidView::MissingNode)?;
            let children = match component {
                Component::Column(children)
                | Component::Group { children, .. }
                | Component::Grid { children, .. } => children,
                _ => continue,
            };
            if depth >= MAX_DEPTH {
                return Err(InvalidView::Depth);
            }
            for &child in children {
                // Mark before scheduling, so repeated edges cannot inflate the work list.
                let child_node = self.component(child).ok_or(InvalidView::MissingNode)?;
                if let Component::Navigation { back, enabled, .. } = child_node
                    && (id != self.root
                        || !matches!(component, Component::Column(_))
                        || (*back && !enabled)
                        || !navigation.insert(*back))
                {
                    return Err(InvalidView::Navigation);
                }
                if matches!(component, Component::Grid { .. })
                    && !matches!(child_node, Component::Button { .. })
                {
                    return Err(InvalidView::Grid);
                }
                if !visited.insert(child) {
                    return Err(InvalidView::Graph);
                }
                pending.push((child, depth + 1));
            }
        }
        if visited.len() != count {
            return Err(InvalidView::Graph);
        }
        Ok(())
    }
}

const fn feature(component: &Component) -> Option<ViewFeature> {
    match component {
        Component::Column(_)
        | Component::Group { .. }
        | Component::Feedback(_)
        | Component::Progress(_)
        | Component::Navigation { .. }
        | Component::Button { .. }
        | Component::Status(_)
        | Component::Text(_) => None,
        Component::Grid { .. } => Some(ViewFeature::Grid),
        Component::EditText { .. } => Some(ViewFeature::EditText),
        Component::RequestFile { .. } => Some(ViewFeature::RequestFile),
        Component::SelectFile { .. } => Some(ViewFeature::SelectFile),
        Component::GestureSurface { .. } => Some(ViewFeature::GestureSurface),
    }
}

fn validate_component(
    component: &Component,
    bindings: &[impl AsRef<str>],
) -> Result<usize, InvalidView> {
    match component {
        Component::Grid { columns, .. }
            if !synra_plugin_api::view::GRID_COLUMNS.contains(columns) =>
        {
            Err(InvalidView::Grid)
        }
        Component::Column(ids)
        | Component::Group { children: ids, .. }
        | Component::Grid { children: ids, .. } => {
            if !(1..=MAX_CHILDREN).contains(&ids.len()) {
                return Err(InvalidView::Children);
            }
            Ok(0)
        }
        Component::Text(text) => label_size(text, MAX_PARAGRAPH_BYTES),
        Component::Status(text) | Component::Feedback(text) => label_size(text, MAX_LABEL_BYTES),
        Component::Progress(0..=100) => Ok(0),
        Component::Progress(_) => Err(InvalidView::InvalidLabel),
        Component::GestureSurface { .. } => Ok(0),
        Component::SelectFile { binding, .. } => {
            check_binding(binding, bindings)?;
            Ok(0)
        }
        Component::Navigation { label, binding, .. }
        | Component::RequestFile { label, binding, .. }
        | Component::Button { label, binding, .. }
        | Component::EditText { label, binding, .. } => {
            check_binding(binding, bindings)?;
            label_size(label, MAX_LABEL_BYTES)
        }
    }
}

fn check_binding(binding: &str, bindings: &[impl AsRef<str>]) -> Result<(), InvalidView> {
    if binding.len() > MAX_NAME_LEN
        || validate_action_name(binding).is_err()
        || !bindings.iter().any(|name| name.as_ref() == binding)
    {
        return Err(InvalidView::Binding);
    }
    Ok(())
}

fn label_size(text: &str, limit: usize) -> Result<usize, InvalidView> {
    if text.len() > limit || text.trim().is_empty() || text.chars().any(forbidden) {
        return Err(InvalidView::InvalidLabel);
    }
    Ok(text.len())
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}
