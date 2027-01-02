use super::{Direction, Interface, ParseError};

pub(super) fn resolve(
    interfaces: &mut [Interface],
    world_names: &[(String, Direction)],
    annotated_functions: &[String],
) -> Result<Option<String>, ParseError> {
    // The world's direction is applied to the interfaces it names, and a name it mentions that no interface defines
    // is refused: a world importing something absent is a component that would fail to load.
    for (name, direction) in world_names {
        let Some(interface) = interfaces
            .iter_mut()
            .find(|interface| interface.name == *name)
        else {
            return Err(ParseError::UndefinedInterface { name: name.clone() });
        };
        interface.direction = *direction;
    }

    // ★ The host's functions are re-checked now that the world has been applied. A function on the imported
    // interface with no annotation is [`ParseError::UngatedFunction`] — the refusal this whole module exists for,
    // because a host call without a gate is one **any plugin can make** and nothing in the kernel would be wrong.
    //
    // This runs here rather than during the walk because a world may be written before or after the interface it
    // names, so "is this the host" is not knowable until the whole file has been read.
    let imported: Vec<String> = world_names
        .iter()
        .filter(|(_, direction)| *direction == Direction::Import)
        .map(|(name, _)| name.clone())
        .collect();
    for interface in interfaces {
        if !imported.contains(&interface.name) {
            continue;
        }
        for function in &interface.functions {
            if !annotated_functions.contains(&function.name) {
                return Err(ParseError::UngatedFunction {
                    line: function.line,
                    function: function.name.clone(),
                });
            }
        }
    }

    // The interface the world imports, when there is exactly one. A second import is a contract this parser cannot
    // decide a table for, and `host()` returns `None` for it rather than picking one.
    let host_interface = match imported.as_slice() {
        [only] => Some(only.clone()),
        _ => None,
    };
    Ok(host_interface)
}
