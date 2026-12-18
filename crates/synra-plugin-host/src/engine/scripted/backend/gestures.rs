//! Distinguish synthetic inputs without keeping raw coordinates in the script table.
use sha2::{Digest, Sha256};
use synra_plugin_api::gestures::Batch;

pub(super) fn key(batch: &Batch) -> String {
    let surface = batch.surface();
    let mut hash = Sha256::new();
    hash.update(surface.view_id.to_le_bytes());
    hash.update(surface.generation.to_le_bytes());
    hash.update(surface.node.to_le_bytes());
    hash.update(surface.width.to_le_bytes());
    hash.update(surface.height.to_le_bytes());
    hash.update(surface.scale.to_le_bytes());
    for sample in batch.samples() {
        hash.update(sample.first_id.to_le_bytes());
        hash.update(sample.id.to_le_bytes());
        hash.update(sample.time_us.to_le_bytes());
        hash.update([sample.kind as u8]);
        hash.update(sample.points.as_slice().len().to_le_bytes());
        for point in sample.points.as_slice() {
            hash.update(point.id.to_le_bytes());
            hash.update(point.x.to_le_bytes());
            hash.update(point.y.to_le_bytes());
        }
    }
    format!("{:x}", hash.finalize())
}
