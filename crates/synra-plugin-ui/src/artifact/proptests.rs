//! Path containment under arbitrary input.

use super::*;
use proptest::prelude::*;

proptest! {
    /// A path that passes the check never contains a traversal, an absolute root, a backslash, a null byte or a
    /// drive letter. The property is what makes the check worth having: a path that passes and *does* leave the
    /// artifact is the escape.
    #[test]
    fn an_accepted_path_is_contained(path in ".{0,600}") {
        if check_path(&path).is_ok() {
            prop_assert!(!path.is_empty());
            prop_assert!(!path.contains('\0'));
            prop_assert!(!path.contains('\\'));
            prop_assert!(!path.starts_with('/'));
            prop_assert!(path.len() <= MAX_ARTIFACT_PATH_LEN);
            for component in path.split('/') {
                prop_assert!(!component.is_empty(), "an empty component in {:?}", path);
                prop_assert_ne!(component, "..");
                prop_assert_ne!(component, ".");
                prop_assert!(!component.chars().any(char::is_control));
            }
            // And the drive-letter shape is absent, which is a colon in the second byte.
            prop_assert!(path.as_bytes().get(1) != Some(&b':') || path.len() < 2);
        }
    }

}
