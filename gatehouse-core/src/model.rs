use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub group: String,
    pub tags: Vec<String>,
    /// Base32 TOTP secret, empty if unused.
    pub totp: String,
    pub created: u64,
    pub modified: u64,
}

impl Entry {
    pub fn new(title: impl Into<String>) -> Self {
        let mut id = [0u8; 16];
        OsRng.fill_bytes(&mut id);
        let t = now();
        Entry {
            id: id.iter().map(|b| format!("{b:02x}")).collect(),
            title: title.into(),
            username: String::new(),
            password: String::new(),
            url: String::new(),
            notes: String::new(),
            group: String::new(),
            tags: Vec::new(),
            totp: String::new(),
            created: t,
            modified: t,
        }
    }

    pub fn touch(&mut self) {
        self.modified = now();
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.password.zeroize();
        self.notes.zeroize();
        self.totp.zeroize();
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Database {
    pub entries: Vec<Entry>,
    /// Explicitly created groups, so that a group can exist while empty.
    /// Files written before this field existed load with an empty list.
    #[serde(default)]
    pub groups: Vec<String>,
}

impl Database {
    /// Case-insensitive search over title, username, url, group and tags.
    pub fn search(&self, query: &str) -> Vec<&Entry> {
        let q = query.to_lowercase();
        self.entries
            .iter()
            .filter(|e| {
                q.is_empty()
                    || [&e.title, &e.username, &e.url, &e.group]
                        .iter()
                        .any(|f| f.to_lowercase().contains(&q))
                    || e.tags.iter().any(|t| t.to_lowercase().contains(&q))
            })
            .collect()
    }

    /// All non-empty group names: explicit ones plus those used by entries.
    pub fn groups(&self) -> Vec<String> {
        let mut g: Vec<String> = self
            .entries
            .iter()
            .map(|e| e.group.clone())
            .chain(self.groups.iter().cloned())
            .filter(|g| !g.is_empty())
            .collect();
        g.sort();
        g.dedup();
        g
    }

    /// Registers a group. Returns false if the name is blank or already exists.
    pub fn add_group(&mut self, name: &str) -> bool {
        let name = name.trim();
        if name.is_empty() || self.groups().iter().any(|g| g == name) {
            return false;
        }
        self.groups.push(name.to_owned());
        true
    }
}
