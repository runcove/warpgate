/// The form of a username that every spelling of it shares: two names are the
/// same name when their keys are equal. Names are compared here and not in SQL
/// because databases disagree on letters: `lower()` in SQLite changes only
/// ASCII, and MySQL's default collation also ignores accents.
pub fn username_key(username: &str) -> String {
    username.to_lowercase()
}

pub fn username_eq_ci(a: &str, b: &str) -> bool {
    username_key(a) == username_key(b)
}

#[cfg(test)]
mod tests {
    use super::username_eq_ci;

    #[test]
    fn matches_regardless_of_case() {
        assert!(username_eq_ci("Alice", "alice"));
        assert!(username_eq_ci("ALICE", "alice"));
        assert!(username_eq_ci("alice", "alice"));
        assert!(username_eq_ci("Émile", "émile"));
    }

    #[test]
    fn rejects_different_names() {
        assert!(!username_eq_ci("alice", "bob"));
        assert!(!username_eq_ci("Émile", "emile"));
    }
}
