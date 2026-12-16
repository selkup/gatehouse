//! CSV import (KeePass, Chrome/Edge, Firefox, Bitwarden and similar exports).
//! Columns are matched by header name, case-insensitively.

use crate::model::{Database, Entry};

/// Minimal RFC 4180 parser: quoted fields, `""` escapes, CRLF or LF rows.
pub fn parse(text: &str) -> Vec<Vec<String>> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    field.push('"');
                    chars.next();
                }
                '"' => in_quotes = false,
                _ => field.push(c),
            }
        } else {
            match c {
                '"' => in_quotes = true,
                ',' => row.push(std::mem::take(&mut field)),
                '\r' => {}
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                }
                _ => field.push(c),
            }
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows.retain(|r| !(r.len() == 1 && r[0].is_empty()));
    rows
}

#[derive(Debug, PartialEq, Eq)]
pub enum ImportError {
    Empty,
    /// No recognizable title/username/password columns in the header row.
    UnknownColumns,
}

fn column(header: &[String], names: &[&str]) -> Option<usize> {
    header
        .iter()
        .position(|h| names.contains(&h.trim().to_lowercase().as_str()))
}

/// Imports entries from CSV text into `db`; returns how many were added.
/// Groups are created for any new group/folder names.
pub fn import(db: &mut Database, text: &str) -> Result<usize, ImportError> {
    let rows = parse(text);
    let (header, body) = rows.split_first().ok_or(ImportError::Empty)?;

    let title = column(header, &["title", "name", "account", "site"]);
    let user = column(header, &["username", "user name", "login", "login_username", "login name"]);
    let pass = column(header, &["password", "login_password"]);
    let url = column(header, &["url", "login_uri", "web site", "website", "login url"]);
    let notes = column(header, &["notes", "note", "comments", "extra"]);
    let group = column(header, &["group", "folder", "grouping"]);
    let totp = column(header, &["totp", "login_totp", "otpauth"]);
    if title.is_none() && user.is_none() && pass.is_none() {
        return Err(ImportError::UnknownColumns);
    }

    let get = |row: &[String], c: Option<usize>| {
        c.and_then(|i| row.get(i)).map(|s| s.trim().to_owned()).unwrap_or_default()
    };
    let mut count = 0;
    for row in body {
        let mut e = Entry::new("");
        e.title = get(row, title);
        e.username = get(row, user);
        e.password = row.get(pass.unwrap_or(usize::MAX)).cloned().unwrap_or_default();
        e.url = get(row, url);
        e.notes = row.get(notes.unwrap_or(usize::MAX)).cloned().unwrap_or_default();
        e.group = get(row, group);
        e.totp = get(row, totp);
        if e.title.is_empty() {
            // Browsers often have no title; fall back to the URL or login.
            e.title = if !e.url.is_empty() { e.url.clone() } else { e.username.clone() };
        }
        if e.title.is_empty() && e.password.is_empty() {
            continue;
        }
        if !e.group.is_empty() {
            db.add_group(&e.group.clone());
        }
        db.entries.push(e);
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quotes_and_newlines() {
        let rows = parse("a,\"b,c\",\"d \"\"q\"\"\"\r\n1,\"two\nlines\",3\n");
        assert_eq!(rows[0], vec!["a", "b,c", "d \"q\""]);
        assert_eq!(rows[1], vec!["1", "two\nlines", "3"]);
        assert_eq!(rows.len(), 2);
    }

    #[test]
    fn imports_keepass_style() {
        let mut db = Database::default();
        let csv = "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\"\n\
                   \"Work\",\"Mail\",\"me\",\"p,w\",\"https://m\",\"n\"\n";
        assert_eq!(import(&mut db, csv), Ok(1));
        let e = &db.entries[0];
        assert_eq!((e.group.as_str(), e.title.as_str(), e.password.as_str()), ("Work", "Mail", "p,w"));
        assert_eq!(db.groups(), vec!["Work"]);
    }

    #[test]
    fn imports_chrome_style_with_bom_and_title_fallback() {
        let mut db = Database::default();
        let csv = "\u{feff}name,url,username,password\n,https://x.org,bob,secret\n";
        assert_eq!(import(&mut db, csv), Ok(1));
        assert_eq!(db.entries[0].title, "https://x.org");
    }

    #[test]
    fn rejects_unknown_files() {
        let mut db = Database::default();
        assert_eq!(import(&mut db, ""), Err(ImportError::Empty));
        assert_eq!(import(&mut db, "foo,bar\n1,2\n"), Err(ImportError::UnknownColumns));
    }
}
