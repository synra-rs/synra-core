use crate::transfer::{
    MAX_BLOCKS, MAX_CHUNK_SIZE, TransferError, TransferReceiver, TransferSender, plan_blocks,
};

#[test]
fn reject_oversized_plans_before_allocating_or_opening_destinations() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keep");
    let missing = dir.path().join("missing");
    std::fs::write(&path, b"original").unwrap();
    let mut proposal = TransferSender::open(&path, 1).unwrap().request();
    for (length, size) in [
        (MAX_BLOCKS + 1, 1),
        (u64::MAX, 1),
        (1, MAX_CHUNK_SIZE as u32 + 1),
    ] {
        proposal.byte_length = length;
        proposal.chunk_size = size;
        assert!(TransferReceiver::accept(&proposal, &path).is_err());
        assert!(TransferReceiver::accept(&proposal, &missing).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"original");
        assert!(!missing.exists());
    }
    assert_eq!(plan_blocks(MAX_BLOCKS, 1).unwrap().len() as u64, MAX_BLOCKS);
    assert!(matches!(
        plan_blocks(u64::MAX, 1),
        Err(TransferError::TooManyBlocks { count: u64::MAX })
    ));
}
