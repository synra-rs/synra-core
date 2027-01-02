use synra_control::{Client, Request, Response};

use super::transport_failure;
use crate::session::CommandOutcome;

/// Reinstalls the plugins a `.synrabackup` container lists.
///
/// # Why this is a sequence rather than one request
///
/// Because an install is one request per package, and the container is a list of packages. The kernel is asked once per
/// source, in the order the container records them, and the first refusal stops the sequence and names the plugin: a
/// partial reinstall is reported as exactly that, not rolled back into a lie about having installed nothing.
///
/// # Errors
///
/// Never in the Rust sense. A container that cannot be read, a kernel that is not running, and an install the kernel
/// refuses are all [`CommandOutcome::Failed`] with the reason a user can act on.
#[must_use]
pub fn reinstall(
    args: &crate::args::PluginArgs,
    format: Option<crate::args::OutputFormat>,
) -> CommandOutcome {
    use crate::args::PluginAction;

    let PluginAction::Reinstall { from } = &args.action else {
        return CommandOutcome::Failed("this command is not a reinstall".to_owned());
    };
    let entries = match synra_store::plugins_in_backup(from) {
        Ok(entries) => entries,
        Err(error) => return CommandOutcome::Failed(error.to_string()),
    };
    if entries.is_empty() {
        return CommandOutcome::Lines(vec![
            "the container lists no plugins to reinstall".to_owned(),
        ]);
    }
    let root = crate::session::data_root();
    let mut client = match Client::connect(&root) {
        Ok(client) => client,
        Err(error) => return transport_failure(&error),
    };
    if let Err(error) = client.handshake() {
        return transport_failure(&error);
    }
    reinstall_with(entries, format, |request| client.ask(request))
}

/// The loop over the container's plugin list, with the channel as a parameter.
///
/// One request owns the entire change. An older daemon can reject the
/// request without losing the installation or its sandbox.
fn reinstall_with(
    entries: Vec<synra_store::PluginEntry>,
    format: Option<crate::args::OutputFormat>,
    mut ask: impl FnMut(&Request) -> Result<Response, synra_control::SocketError>,
) -> CommandOutcome {
    let mut installed: Vec<String> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    for entry in entries {
        let Some(source) = entry.source else {
            // ★ Named rather than silent: a plugin with no recorded origin cannot be reinstalled, and the user has to
            // know which one to fetch by hand.
            skipped.push(entry.plugin_id);
            continue;
        };
        let request = Request::PluginReinstall {
            plugin_id: entry.plugin_id.clone(),
            path: source,
            version: entry.version,
            enabled: entry.enabled && !entry.grants.is_empty(),
            granted: entry.grants,
        };
        match ask(&request) {
            Ok(Response::Ok { value }) => {
                if let Some(reason) = value
                    .get("activationError")
                    .and_then(serde_json::Value::as_str)
                {
                    return CommandOutcome::Failed(format!(
                        "{} was reinstalled but could not start: {reason}",
                        entry.plugin_id
                    ));
                }
                installed.push(entry.plugin_id);
            }
            Ok(Response::Failed { message, .. }) => {
                return CommandOutcome::Failed(format!(
                    "{} could not be reinstalled: {message}",
                    entry.plugin_id
                ));
            }
            Ok(other) => {
                return CommandOutcome::Failed(format!(
                    "unexpected reinstall answer for {}: {other:?}",
                    entry.plugin_id
                ));
            }
            Err(error) => return transport_failure(&error),
        }
    }

    match format {
        Some(crate::args::OutputFormat::Json) => CommandOutcome::json(
            serde_json::json!({ "reinstalled": installed, "skipped": skipped }).to_string(),
        ),
        _ => {
            let mut lines: Vec<String> = installed
                .iter()
                .map(|id| format!("reinstalled {id}"))
                .collect();
            lines.extend(
                skipped
                    .iter()
                    .map(|id| format!("skipped {id}: the container recorded no source")),
            );
            if lines.is_empty() {
                lines.push("nothing needed reinstalling".to_owned());
            }
            CommandOutcome::Lines(lines)
        }
    }
}

#[cfg(test)]
mod tests;
