//! The vault directories before 0.7, which 0.7 moved to `~/.pinkvault` and 0.8 no longer does
//! (OV-15). A command that finds one of them, and no `~/.pinkvault`, stops and says which to
//! move, rather than starting a new vault beside it or saying there's none.

use std::env;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use pinkvault_service::home::Location;

/// The directories, newest first: latem vault's in 0.6, then openvault's before it.
const OLD_DIRS: [&str; 2] = [".latem-vault", ".openvault"];

/// The vault directory: `PINKVAULT_HOME` if it's set, used as it is, else `~/.pinkvault`, unless
/// that doesn't exist and an old directory does.
pub(crate) fn locate() -> Result<PathBuf> {
    match Location::from_env()? {
        Location::Chosen(dir) => Ok(dir),
        Location::Default(dir) => {
            check(&dir)?;
            Ok(dir)
        }
    }
}

/// Fails, saying what to move, when `new` doesn't exist and an old directory beside it does.
fn check(new: &Path) -> Result<()> {
    // Anything at `new`, a broken link included, is the person's vault directory.
    if new.symlink_metadata().is_ok() {
        return Ok(());
    }
    let Some(home) = new.parent() else {
        return Ok(());
    };
    let found: Vec<PathBuf> = OLD_DIRS
        .iter()
        .map(|dir| home.join(dir))
        .filter(|dir| dir.is_dir())
        .collect();
    match &found[..] {
        [] => Ok(()),
        [old] => bail!(
            "the vault is still in {old}, and since 0.8 pinkvault looks for it only in {new}. \
             Stop any service that runs for it, move it with `mv {old} {new}`, then run \
             `pinkvault service install`",
            old = shown(old),
            new = shown(new),
        ),
        [first, others @ ..] => {
            let others: Vec<String> = others.iter().map(|dir| shown(dir)).collect();
            bail!(
                "{first} and {others} are both here, and since 0.8 pinkvault looks for the vault \
                 only in {new}. Check which one is the vault you use with \
                 `PINKVAULT_HOME={first} pinkvault devices`, move that one to {new} and the \
                 other out of your home directory, then run `pinkvault service install`",
                first = shown(first),
                others = others.join(" and "),
                new = shown(new),
            )
        }
    }
}

/// `path`, with `~` for the home directory.
fn shown(path: &Path) -> String {
    match env::home_dir().and_then(|home| Some(path.strip_prefix(home).ok()?.to_owned())) {
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn no_old_directory_is_fine() {
        let home = tempfile::tempdir().unwrap();
        check(&home.path().join(".pinkvault")).unwrap();
    }

    #[test]
    fn an_old_directory_alone_is_named() {
        for old in OLD_DIRS {
            let home = tempfile::tempdir().unwrap();
            fs::create_dir(home.path().join(old)).unwrap();
            let why = check(&home.path().join(".pinkvault"))
                .unwrap_err()
                .to_string();
            assert!(why.starts_with("the vault is still in "), "{why}");
            assert!(why.contains(&format!("/{old},")), "{why}");
            assert!(why.contains("`mv "), "{why}");
        }
    }

    #[test]
    fn two_old_directories_are_both_named() {
        let home = tempfile::tempdir().unwrap();
        for old in OLD_DIRS {
            fs::create_dir(home.path().join(old)).unwrap();
        }
        let why = check(&home.path().join(".pinkvault"))
            .unwrap_err()
            .to_string();
        assert!(why.contains("are both here"), "{why}");
        for old in OLD_DIRS {
            assert!(why.contains(old), "{why}");
        }
    }

    #[test]
    fn the_new_directory_wins_over_old_ones() {
        let home = tempfile::tempdir().unwrap();
        for old in OLD_DIRS {
            fs::create_dir(home.path().join(old)).unwrap();
        }
        let new = home.path().join(".pinkvault");
        fs::create_dir(&new).unwrap();
        check(&new).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_at_the_new_directory_counts() {
        let home = tempfile::tempdir().unwrap();
        fs::create_dir(home.path().join(OLD_DIRS[0])).unwrap();
        let new = home.path().join(".pinkvault");
        std::os::unix::fs::symlink(home.path().join("elsewhere"), &new).unwrap();
        check(&new).unwrap();
    }

    #[test]
    fn an_old_file_is_not_a_vault() {
        let home = tempfile::tempdir().unwrap();
        fs::write(home.path().join(OLD_DIRS[0]), b"").unwrap();
        check(&home.path().join(".pinkvault")).unwrap();
    }
}
