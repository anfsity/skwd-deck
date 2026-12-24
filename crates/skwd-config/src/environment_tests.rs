use std::path::Path;

use super::*;

#[test]
fn resolve_tilde() {
    let resolved = resolve("~/x");
    assert!(Path::new(&resolved).ends_with("x"), "{resolved}");
    assert!(!resolved.starts_with('~'));
    assert_eq!(resolve("/abs/p"), "/abs/p");
    assert_eq!(resolve("~user/p"), "~user/p");
}
