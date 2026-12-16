use rand::{rngs::OsRng, seq::SliceRandom, Rng};

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.?/";
const AMBIGUOUS: &str = "O0oIl1|";

#[derive(Debug, Clone)]
pub struct GeneratorOptions {
    pub length: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

impl Default for GeneratorOptions {
    fn default() -> Self {
        Self {
            length: 20,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        }
    }
}

/// Generates a password using the OS RNG. Guarantees at least one character
/// from every enabled set. Returns `None` if no set is enabled or the length
/// is smaller than the number of enabled sets.
pub fn generate(opts: &GeneratorOptions) -> Option<String> {
    let sets: Vec<Vec<char>> = [
        (opts.lower, LOWER),
        (opts.upper, UPPER),
        (opts.digits, DIGITS),
        (opts.symbols, SYMBOLS),
    ]
    .into_iter()
    .filter(|(on, _)| *on)
    .map(|(_, s)| {
        s.chars()
            .filter(|c| !(opts.exclude_ambiguous && AMBIGUOUS.contains(*c)))
            .collect::<Vec<_>>()
    })
    .collect();

    if sets.is_empty() || opts.length < sets.len() {
        return None;
    }
    let all: Vec<char> = sets.iter().flatten().copied().collect();
    let mut rng = OsRng;
    let mut out: Vec<char> = sets
        .iter()
        .map(|s| s[rng.gen_range(0..s.len())])
        .collect();
    while out.len() < opts.length {
        out.push(all[rng.gen_range(0..all.len())]);
    }
    out.shuffle(&mut rng);
    Some(out.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respects_length_and_sets() {
        let p = generate(&GeneratorOptions::default()).unwrap();
        assert_eq!(p.chars().count(), 20);
        assert!(p.chars().any(|c| c.is_ascii_lowercase()));
        assert!(p.chars().any(|c| c.is_ascii_uppercase()));
        assert!(p.chars().any(|c| c.is_ascii_digit()));
        assert!(p.chars().any(|c| SYMBOLS.contains(c)));
    }

    #[test]
    fn excludes_ambiguous() {
        let o = GeneratorOptions {
            length: 200,
            exclude_ambiguous: true,
            ..Default::default()
        };
        let p = generate(&o).unwrap();
        assert!(!p.chars().any(|c| AMBIGUOUS.contains(c)));
    }

    #[test]
    fn rejects_bad_options() {
        let o = GeneratorOptions {
            lower: false,
            upper: false,
            digits: false,
            symbols: false,
            ..Default::default()
        };
        assert!(generate(&o).is_none());
        let o = GeneratorOptions {
            length: 2,
            ..Default::default()
        };
        assert!(generate(&o).is_none());
    }
}
