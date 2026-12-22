//! The keys a did:webvh log has used so far, for the v2.0 key rules.

use std::{collections::BTreeSet, fmt, sync::Arc};

/// Keys by their `nextKeyHashes`-format hash.
type Run = BTreeSet<Arc<str>>;

/// The *used keys* of a DID up to an entry.
///
/// A used key has signed an entry's proof or, for a DID upgraded from v1.x,
/// was listed in a v1.x `updateKeys`. Its hash may not be committed in a
/// later `nextKeyHashes`.
///
/// Every validated entry keeps its own history, so it is stored as shared,
/// immutable runs that are merged as they grow: cloning is cheap, and a log
/// with many thousands of entries does not hold a full copy for each.
#[derive(Clone, Default)]
pub struct KeyHistory {
    runs: Vec<Arc<Run>>,
}

impl fmt::Debug for KeyHistory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyHistory({} keys)", self.len())
    }
}

impl KeyHistory {
    /// How many keys have been used.
    pub fn len(&self) -> usize {
        self.runs.iter().map(|r| r.len()).sum()
    }

    /// Has no key been used yet?
    pub fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }

    /// Is `hash` the hash of a used key?
    pub fn is_used(&self, hash: &str) -> bool {
        self.runs.iter().any(|r| r.contains(hash))
    }

    /// This history plus the keys with these `hashes`.
    pub(crate) fn with(&self, hashes: impl IntoIterator<Item = String>) -> Self {
        let mut added: Run = hashes
            .into_iter()
            .filter(|hash| !self.is_used(hash))
            .map(Into::into)
            .collect();
        let mut next = self.clone();
        if added.is_empty() {
            return next;
        }
        // Merge runs no larger than the new one, so there are at most
        // log2(keys) runs to search and each key is copied log2(keys) times.
        while next.runs.last().is_some_and(|r| r.len() <= added.len()) {
            if let Some(run) = next.runs.pop() {
                added.extend(run.iter().cloned());
            }
        }
        next.runs.push(Arc::new(added));
        next
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_every_key_in_few_runs() {
        let mut h = KeyHistory::default();
        let mut early = KeyHistory::default();
        for i in 0..1000 {
            h = h.with([format!("h{i}")]);
            if i == 9 {
                early = h.clone();
            }
        }
        assert!(h.runs.len() <= 11, "{} runs", h.runs.len());
        assert_eq!(h.len(), 1000);
        for i in 0..1000 {
            assert!(h.is_used(&format!("h{i}")));
        }
        // An earlier entry's history is unaffected by later ones.
        assert_eq!(early.len(), 10);
        assert!(!early.is_used("h10"));
    }

    #[test]
    fn a_key_used_again_is_counted_once() {
        let h = KeyHistory::default().with(["a".to_string(), "a".to_string()]);
        let h = h.with(["a".to_string(), "b".to_string()]);
        assert_eq!(h.len(), 2);
        assert!(h.is_used("a") && h.is_used("b"));
    }
}
