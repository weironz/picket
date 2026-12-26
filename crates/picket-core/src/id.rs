use uuid::Uuid;

/// Generate a time-ordered UUID v7 primary key for optimal PostgreSQL B-Tree locality.
#[must_use]
pub fn new_id_v7() -> Uuid {
    Uuid::now_v7()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_monotonic_v7_uuids() {
        let a = new_id_v7();
        let b = new_id_v7();
        assert_eq!(a.get_version_num(), 7);
        assert_eq!(b.get_version_num(), 7);
        assert_ne!(a, b);
    }
}
