//! Where a device's vault directory is: `KIST_HOME` if it's set, else `~/.kist`
//! (service.md, the directory).
//!
//! The directory was `~/.pinkvault` in 0.7 and 0.8, named by `PINKVAULT_HOME`. The old variable
//! is still read for one release, and the CLI moves the old directory to the new one on its first
//! run (`kist`'s migrate.rs). Both go when the old names do (OV-22). Older directories, from
//! before 0.7, aren't moved: the CLI says which to move (old_home.rs).

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// The variable that names another vault directory.
pub const HOME_VAR: &str = "KIST_HOME";
/// [`HOME_VAR`]'s earlier names: 0.7 and 0.8's. Still read for one release, after [`HOME_VAR`].
pub const OLD_HOME_VARS: [&str; 1] = ["PINKVAULT_HOME"];
/// The vault directory in the home directory, without [`HOME_VAR`].
pub const DIR: &str = ".kist";
/// [`DIR`]'s earlier names: 0.7 and 0.8's. The CLI moves the one that holds the vault to [`DIR`].
pub const OLD_DIRS: [&str; 1] = [".pinkvault"];

/// Where the vault directory is, before anything is moved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Location {
    /// Named by [`HOME_VAR`] or one of [`OLD_HOME_VARS`], and used as it is.
    Chosen(PathBuf),
    /// The default: `new`, unless the vault is still in one of `old`, newest first.
    Default { new: PathBuf, old: Vec<PathBuf> },
}

impl Location {
    /// Where this process's environment puts the vault directory.
    pub fn from_env() -> Result<Self, NoHome> {
        if let Some(dir) = var_os(HOME_VAR, &OLD_HOME_VARS) {
            return Ok(Self::Chosen(dir.into()));
        }
        let home = std::env::home_dir().ok_or(NoHome)?;
        Ok(Self::in_home(&home))
    }

    /// The default directories in the home directory `home`.
    pub fn in_home(home: &Path) -> Self {
        Self::Default {
            new: home.join(DIR),
            old: OLD_DIRS.iter().map(|dir| home.join(dir)).collect(),
        }
    }

    /// The directory as it is now, without moving anything: the new one, unless it doesn't exist
    /// and the old one does. For the apps, which read the directory and leave moving it to the
    /// CLI.
    pub fn current(&self) -> PathBuf {
        match self {
            Self::Chosen(dir) => dir.clone(),
            Self::Default { new, .. } if exists(new) => new.clone(),
            Self::Default { new, old } => {
                old.iter().find(|dir| dir.is_dir()).unwrap_or(new).clone()
            }
        }
    }
}

/// There's no home directory, and no [`HOME_VAR`] naming the vault directory.
#[derive(Debug, thiserror::Error)]
#[error("can't find your home directory; set {HOME_VAR}")]
pub struct NoHome;

/// The variable `new`, or else the first of `old` that is set: the names it had before, still
/// read for one release.
pub fn var_os(new: &str, old: &[&str]) -> Option<OsString> {
    std::iter::once(new)
        .chain(old.iter().copied())
        .find_map(std::env::var_os)
}

/// Whether anything is at `path`, a broken link included.
pub fn exists(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_new_directory_wins_once_it_exists() {
        let home = tempfile::tempdir().unwrap();
        let location = Location::in_home(home.path());
        assert_eq!(location.current(), home.path().join(".kist"));

        // Directories from before 0.7 aren't the vault's: the CLI says to move them by hand.
        std::fs::create_dir(home.path().join(".latem-vault")).unwrap();
        assert_eq!(location.current(), home.path().join(".kist"));

        std::fs::create_dir(home.path().join(".pinkvault")).unwrap();
        assert_eq!(location.current(), home.path().join(".pinkvault"));

        std::fs::create_dir(home.path().join(".kist")).unwrap();
        assert_eq!(location.current(), home.path().join(".kist"));
    }

    #[test]
    fn a_chosen_directory_is_used_as_it_is() {
        let location = Location::Chosen("/somewhere".into());
        assert_eq!(location.current(), PathBuf::from("/somewhere"));
    }
}
