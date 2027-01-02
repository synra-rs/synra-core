use super::valid_plan;
use crate::transfer::MAX_BLOCKS;

#[test]
fn reject_expensive_plans_before_prompting_or_sizing_a_file() {
    assert!(valid_plan(0, 256));
    assert!(valid_plan(MAX_BLOCKS * 1024, 1024));
    assert!(!valid_plan(MAX_BLOCKS * 1024 + 1, 1024));
    assert!(!valid_plan(u64::MAX, 1));
    assert!(!valid_plan(1, 0));
    assert!(!valid_plan(1, u32::MAX));
}
