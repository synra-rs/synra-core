use crate::transfer::{DEFAULT_CHUNK_SIZE, TransferSender};
use std::fs::{self, File};
use synra_protocol::session::TransferMeta;

fn owner() -> synra_protocol::PluginId {
    synra_protocol::PluginId::parse("@test/receiver").unwrap()
}

#[test]
fn path_replacement_cannot_redirect_a_selected_file_or_its_repairs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("private-name");
    fs::write(&path, b"hello").unwrap();
    let file = File::open(&path).unwrap();
    fs::rename(&path, dir.path().join("moved")).unwrap();
    fs::write(&path, b"other").unwrap();
    let sender = TransferSender::from_selection(file, "chosen.txt", 5, owner(), || false).unwrap();
    assert_eq!(sender.read_block(0).unwrap(), b"hello");
    assert_eq!(sender.read_block(0).unwrap(), b"hello");
    assert!(matches!(sender.request().meta,
        TransferMeta::PluginFile { file_name, plugin_id } if file_name == "chosen.txt" && plugin_id == owner()));
}

#[test]
fn refuse_an_in_place_edit_before_giving_that_block_to_the_socket() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data.bin");
    let mut bytes = vec![1u8; DEFAULT_CHUNK_SIZE as usize + 1];
    fs::write(&path, &bytes).unwrap();
    let sender = TransferSender::from_selection(
        File::open(&path).unwrap(),
        "data.bin",
        bytes.len() as u64,
        owner(),
        || false,
    )
    .unwrap();
    *bytes.last_mut().unwrap() = 0;
    fs::write(&path, &bytes).unwrap();
    assert!(sender.read_block(0).is_ok());
    assert!(sender.read_block(1).is_err());
}

#[test]
fn reject_changed_size_paths_and_cancelled_scans_before_proposing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data.bin");
    fs::write(&path, b"data").unwrap();
    for (label, size, cancel) in [
        ("data", 3, false),
        ("dir/data", 4, false),
        ("dir\\data", 4, false),
        ("data", 4, true),
    ] {
        assert!(
            TransferSender::from_selection(
                File::open(&path).unwrap(),
                label,
                size,
                owner(),
                || cancel
            )
            .is_err()
        );
    }
}
