//! Where a device's vault directory is: `PINKVAULT_HOME` if it's set, else `~/.pinkvault`
//! (service.md, the directory).

use std::path::{Path, PathBuf};

/// The variable that names another vault directory.
pub const HOME_VAR: &str = "PINKVAULT_HOME";
/// The vault directory in the home directory, without [`HOME_VAR`].
pub const DIR: &str = ".pinkvault";

/// Where the vault directory is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Location {
    /// Named by [`HOME_VAR`], and used as it is.
    Chosen(PathBuf),
    /// The default, [`DIR`] in the home directory.
    Default(PathBuf),
}

impl Location {
    /// Where this process's environment puts the vault directory.
    pub fn from_env() -> Result<Self, NoHome> {
        if let Some(dir) = std::env::var_os(HOME_VAR) {
            return Ok(Self::Chosen(dir.into()));
        }
        let home = std::env::home_dir().ok_or(NoHome)?;
        Ok(Self::in_home(&home))
    }

    /// The default directory in the home directory `home`.
    pub fn in_home(home: &Path) -> Self {
        Self::Default(home.join(DIR))
    }

    /// The directory.
    pub fn dir(&self) -> &Path {
        match self {
            Self::Chosen(dir) | Self::Default(dir) => dir,
        }
    }
}

/// There's no home directory, and no [`HOME_VAR`] naming the vault directory.
#[derive(Debug, thiserror::Error)]
#[error("can't find your home directory; set {HOME_VAR}")]
pub struct NoHome;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_is_in_the_home_directory() {
        let location = Location::in_home(Path::new("/home/me"));
        assert_eq!(location.dir(), Path::new("/home/me/.pinkvault"));
    }

    #[test]
    fn a_chosen_directory_is_used_as_it_is() {
        let location = Location::Chosen("/somewhere".into());
        assert_eq!(location.dir(), Path::new("/somewhere"));
    }
}
