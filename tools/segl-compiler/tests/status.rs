//! The security status must stay in `README.md`.

const README: &str = include_str!("../../../README.md");

fn missing(text: &str) -> Vec<&'static str> {
    let Some((_, rest)) = text.split_once("\n## Security status\n") else {
        return vec!["## Security status"];
    };
    let section = rest.split("\n## ").next().unwrap_or("");
    [
        "Segl is a draft.",
        "Don't use it to protect real data or real systems.",
        "No independent person has reviewed the code or the design.",
        "The code was written and checked with AI tools.",
        "The project has one maintainer, so release signing is blocked.",
        "Published tests are used. They show correct calculation, not a safe design.",
        "Reviewers are welcome.",
        "Ownership checker",
        "OpenPGP parser",
        "Sandbox and brokers",
        "Runtime locks",
        "`Secret<T>`",
        "Key combination",
        "Encryption format",
    ]
    .into_iter()
    .filter(|s| !section.contains(s))
    .collect()
}

#[test]
fn readme_states_the_security_status() {
    assert_eq!(missing(README), Vec::<&str>::new());
    assert!(!missing("# Segl\n").is_empty());
    assert!(!missing("\n## Security status\n\n## Next\nSegl is a draft.").is_empty());
}
