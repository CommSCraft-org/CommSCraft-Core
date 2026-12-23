//! The subscription dialogs with two indexes, so that no event has to look at every dialog of
//! the node: dialogs by subscriber (`aor`) and category dialogs by watched publisher. Every
//! change goes through this type; the indexes cannot drift from the table.

use super::{Dialog, Kind};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Default)]
pub(crate) struct Dialogs {
    map: HashMap<u64, Dialog>,
    /// Subscriber AOR → its dialogs (all kinds).
    by_user: HashMap<String, BTreeSet<u64>>,
    /// Publisher AOR → category dialogs that watch it.
    watchers: HashMap<String, BTreeSet<u64>>,
    /// Publishers that became watched (true) or unwatched (false) since the last take.
    transitions: BTreeMap<String, bool>,
}

fn publishers(d: &Dialog) -> impl Iterator<Item = &String> {
    match &d.kind {
        Kind::Category(m) => Some(m.keys()),
        _ => None,
    }
    .into_iter()
    .flatten()
}

fn unlink(index: &mut HashMap<String, BTreeSet<u64>>, key: &str, id: u64) {
    if let Some(set) = index.get_mut(key) {
        set.remove(&id);
        if set.is_empty() {
            index.remove(key);
        }
    }
}

impl Dialogs {
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    pub(crate) fn get(&self, id: &u64) -> Option<&Dialog> {
        self.map.get(id)
    }

    fn link(&mut self, id: u64, d: &Dialog) {
        self.by_user.entry(d.aor.clone()).or_default().insert(id);
        for p in publishers(d) {
            let set = self.watchers.entry(p.clone()).or_default();
            if set.is_empty() {
                self.transitions.insert(p.clone(), true);
            }
            set.insert(id);
        }
    }

    fn unlink_all(&mut self, id: u64, d: &Dialog) {
        unlink(&mut self.by_user, &d.aor, id);
        for p in publishers(d) {
            unlink(&mut self.watchers, p, id);
            if !self.watchers.contains_key(p) {
                self.transitions.insert(p.clone(), false);
            }
        }
    }

    /// Publishers whose watched state changed, with the state now.
    /// Whether a dialog here watches `publisher`.
    pub(crate) fn watched(&self, publisher: &str) -> bool {
        self.watchers.contains_key(publisher)
    }

    #[cfg(test)]
    pub(crate) fn transitions_waiting(&self) -> usize {
        self.transitions.len()
    }

    pub(crate) fn take_transitions(&mut self) -> BTreeMap<String, bool> {
        std::mem::take(&mut self.transitions)
    }

    pub(crate) fn insert(&mut self, id: u64, d: Dialog) {
        self.remove(&id);
        self.link(id, &d);
        self.map.insert(id, d);
    }

    pub(crate) fn remove(&mut self, id: &u64) -> Option<Dialog> {
        let d = self.map.remove(id)?;
        self.unlink_all(*id, &d);
        Some(d)
    }

    /// Changes a dialog; the indexes follow whatever `f` changes.
    pub(crate) fn update<R>(&mut self, id: &u64, f: impl FnOnce(&mut Dialog) -> R) -> Option<R> {
        let mut d = self.remove(id)?;
        let r = f(&mut d);
        self.insert(*id, d);
        Some(r)
    }

    /// Keeps the dialogs for which `keep` is true.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&Dialog) -> bool) {
        let gone: Vec<u64> = self
            .map
            .iter()
            .filter(|(_, d)| !keep(d))
            .map(|(id, _)| *id)
            .collect();
        for id in gone {
            self.remove(&id);
        }
    }

    /// The dialogs of one subscriber, in id order.
    pub(crate) fn of_user<'a>(&'a self, aor: &str) -> impl Iterator<Item = (u64, &'a Dialog)> {
        self.by_user
            .get(aor)
            .into_iter()
            .flatten()
            .filter_map(|id| self.map.get(id).map(|d| (*id, d)))
    }

    /// The category dialogs that watch `publisher`, in id order.
    pub(crate) fn watching<'a>(
        &'a self,
        publisher: &str,
    ) -> impl Iterator<Item = (u64, &'a Dialog)> {
        self.watchers
            .get(publisher)
            .into_iter()
            .flatten()
            .filter_map(|id| self.map.get(id).map(|d| (*id, d)))
    }

    /// Consistency of the indexes (tests).
    #[cfg(test)]
    pub(crate) fn check(&self) -> bool {
        let users: usize = self.by_user.values().map(BTreeSet::len).sum();
        let watched: usize = self.watchers.values().map(BTreeSet::len).sum();
        let expected: usize = self.map.values().map(|d| publishers(d).count()).sum();
        users == self.map.len()
            && watched == expected
            && self.map.iter().all(|(id, d)| {
                self.by_user.get(&d.aor).is_some_and(|s| s.contains(id))
                    && publishers(d).all(|p| self.watchers.get(p).is_some_and(|s| s.contains(id)))
            })
    }
}
