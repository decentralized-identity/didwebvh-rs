//! The keys a did:webvh log has used so far, for the v1.1 / v2.0 key rules.

use std::{collections::BTreeMap, fmt, sync::Arc};

/// Keys by their `nextKeyHashes`-format hash. The value is the multikey, once
/// a proof's `verificationMethod` has named it.
type Run = BTreeMap<Arc<str>, Option<Arc<str>>>;

/// The *used keys* of a DID up to an entry, and which of them are *revealed*.
///
/// - A **used key** has signed an entry's proof or, for a DID upgraded from
///   v1.0, was listed in a v1.0 `updateKeys`. Its hash may not be committed
///   in a later `nextKeyHashes`.
/// - A **revealed key** is a used key that some entry's proof named in its
///   `verificationMethod`. A later proof may name it by hash alone
///   (`verificationHash`).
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
    /// How many keys have been used. A key first listed in a v1.0
    /// `updateKeys` and later revealed by a proof may be counted twice.
    pub fn len(&self) -> usize {
        self.runs.iter().map(|r| r.len()).sum()
    }

    /// Has no key been used yet?
    pub fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }

    /// Is `hash` the hash of a used key?
    pub fn is_used(&self, hash: &str) -> bool {
        self.runs.iter().any(|r| r.contains_key(hash))
    }

    /// The multikey whose hash is `hash`, if an entry's proof has named it.
    pub fn revealed(&self, hash: &str) -> Option<&str> {
        self.runs
            .iter()
            .find_map(|r| r.get(hash).and_then(Option::as_deref))
    }

    /// This history plus `keys`, given as (hash, revealed multikey).
    pub(crate) fn with(&self, keys: impl IntoIterator<Item = (String, Option<String>)>) -> Self {
        let mut added = Run::new();
        for (hash, multikey) in keys {
            let known = match &multikey {
                Some(_) => self.revealed(&hash).is_some(),
                None => self.is_used(&hash) || added.contains_key(hash.as_str()),
            };
            if !known {
                added.insert(hash.into(), multikey.map(Into::into));
            }
        }
        let mut next = self.clone();
        if added.is_empty() {
            return next;
        }
        // Merge runs no larger than the new one, so there are at most
        // log2(keys) runs to search and each key is copied log2(keys) times.
        while next.runs.last().is_some_and(|r| r.len() <= added.len()) {
            if let Some(run) = next.runs.pop() {
                for (hash, multikey) in run.iter() {
                    let slot = added.entry(hash.clone()).or_default();
                    if slot.is_none() {
                        slot.clone_from(multikey);
                    }
                }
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
            h = h.with([(format!("h{i}"), Some(format!("k{i}")))]);
            if i == 9 {
                early = h.clone();
            }
        }
        assert!(h.runs.len() <= 11, "{} runs", h.runs.len());
        assert_eq!(h.len(), 1000);
        for i in 0..1000 {
            assert_eq!(h.revealed(&format!("h{i}")), Some(format!("k{i}").as_str()));
        }
        // An earlier entry's history is unaffected by later ones.
        assert_eq!(early.len(), 10);
        assert!(!early.is_used("h10"));
    }

    #[test]
    fn a_used_key_is_not_revealed_until_a_proof_names_it() {
        let h = KeyHistory::default().with([("h".to_string(), None)]);
        assert!(h.is_used("h"));
        assert_eq!(h.revealed("h"), None);
        let h = h
            .with([("other".to_string(), None)])
            .with([("h".to_string(), Some("k".to_string()))])
            .with([("h".to_string(), None)]);
        assert_eq!(h.revealed("h"), Some("k"));
        assert_eq!(h.revealed("other"), None);
    }
}
