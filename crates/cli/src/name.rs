//! The name the person typed for this command, which hints use. `kist` has no short name, so
//! hints name `kist`; the list of short names ([`SHORT`]) is kept for when one has. Any other
//! name, such as a copy renamed by hand, gets `kist`, the name latem looks for. So do the old
//! names, `pinkvault` and its short name `pink`, which Homebrew and the release archives link to
//! `kist` for one release, and which say so first ([`old_name_notice`]).
//!
//! Messages are written naming `` `kist …` `` and pass through [`hint`] on their way out:
//! errors in `main`, help when the command line is parsed, and other output through [`say!`] and
//! [`esay!`]. Where the name is the program itself rather than a command to type, such as a
//! version line or what macOS asks about, it stays `kist`.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::path::Path;
use std::sync::OnceLock;

/// The binary's own name.
pub const FULL: &str = "kist";

/// The short names, as latem has `ltm`. `kist` has none: four letters are short enough. A short
/// name would also go in release.yml's archive step, tests/cli.rs, the README and the tap's
/// formula.
const SHORT: [&str; 0] = [];

/// The command's names before 0.9: PinkVault's `pinkvault`, and `pink` for short. Release
/// archives and the tap link them to this binary for one release, and they go when the old names
/// do (OV-22).
pub const OLD: [&str; 2] = ["pinkvault", "pink"];

/// The name to put in hints for a program run as `argv0`.
pub fn chosen(argv0: Option<&OsStr>) -> &'static str {
    let Some(file) = file_name(argv0) else {
        return FULL;
    };
    SHORT
        .into_iter()
        .find(|short| *short == file)
        .unwrap_or(FULL)
}

/// The old name a program run as `argv0` was run by, if it was.
fn old(argv0: Option<&OsStr>) -> Option<&'static str> {
    let file = file_name(argv0)?;
    OLD.into_iter().find(|old| *old == file)
}

/// The file name in `argv0`, without the `.exe` that the name typed on Windows doesn't have.
fn file_name(argv0: Option<&OsStr>) -> Option<String> {
    let file = Path::new(argv0?).file_name()?.to_string_lossy();
    Some(file.strip_suffix(".exe").unwrap_or(&file).to_owned())
}

/// What to say on stderr when this process was run by an old name: that it's `kist` now,
/// and the old name goes in the next release.
pub fn old_name_notice() -> Option<String> {
    notice_for(std::env::args_os().next().as_deref())
}

fn notice_for(argv0: Option<&OsStr>) -> Option<String> {
    let old = old(argv0)?;
    Some(format!(
        "`{old}` is now `kist`. The old name works until the next release."
    ))
}

/// The name this process was run as, for hints.
pub fn typed() -> &'static str {
    static TYPED: OnceLock<&'static str> = OnceLock::new();
    TYPED.get_or_init(|| chosen(std::env::args_os().next().as_deref()))
}

/// `text`, with each command it names written as the person typed it.
pub fn hint(text: &str) -> Cow<'_, str> {
    hint_as(text, typed())
}

fn hint_as<'a>(text: &'a str, name: &str) -> Cow<'a, str> {
    if name == FULL || !text.contains("`kist") {
        return Cow::Borrowed(text);
    }
    Cow::Owned(
        text.replace("`kist ", &format!("`{name} "))
            .replace("`kist`", &format!("`{name}`")),
    )
}

/// `println!`, with the commands it names as the person typed them.
macro_rules! say {
    ($($arg:tt)*) => {
        println!("{}", $crate::name::hint(&format!($($arg)*)))
    };
}

/// `eprintln!`, with the commands it names as the person typed them.
macro_rules! esay {
    ($($arg:tt)*) => {
        eprintln!("{}", $crate::name::hint(&format!($($arg)*)))
    };
}

pub(crate) use {esay, say};

/// The command line's definition, with the person's name for it in usage lines and in the
/// commands its help names. `--version` still says `kist`.
pub fn command(command: clap::Command) -> clap::Command {
    rename(command.bin_name(typed()), typed())
}

fn rename(command: clap::Command, name: &str) -> clap::Command {
    let mut command = command.mut_args(|arg| {
        let help = arg
            .get_help()
            .map(|help| hint_as(&help.to_string(), name).into_owned());
        let long = arg
            .get_long_help()
            .map(|help| hint_as(&help.to_string(), name).into_owned());
        let arg = match help {
            Some(help) => arg.help(help),
            None => arg,
        };
        match long {
            Some(long) => arg.long_help(long),
            None => arg,
        }
    });
    if let Some(about) = command.get_about().map(|about| about.to_string()) {
        command = command.about(hint_as(&about, name).into_owned());
    }
    if let Some(long) = command.get_long_about().map(|about| about.to_string()) {
        command = command.long_about(hint_as(&long, name).into_owned());
    }
    let subcommands: Vec<String> = command
        .get_subcommands()
        .map(|sub| sub.get_name().to_owned())
        .collect();
    for sub in subcommands {
        command = command.mut_subcommand(sub, |sub| rename(sub, name));
    }
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_short_names_are_kept() {
        for short in SHORT {
            for typed in [
                short.to_owned(),
                format!("/opt/homebrew/bin/{short}"),
                format!("../bin/{short}"),
                format!("/home/me/bin/{short}/"),
                format!("{short}.exe"),
            ] {
                assert_eq!(chosen(Some(OsStr::new(&typed))), short, "{typed}");
            }
            let windows = format!(r"C:\tools\{short}.exe");
            let want = if cfg!(windows) { short } else { FULL };
            assert_eq!(chosen(Some(OsStr::new(&windows))), want);
            // Only the name itself: not a longer one, nor another case.
            assert_eq!(chosen(Some(OsStr::new(&format!("{short}2")))), FULL);
            assert_eq!(chosen(Some(OsStr::new(&short.to_uppercase()))), FULL);
        }
    }

    #[test]
    fn any_other_name_is_kist() {
        assert_eq!(chosen(Some(OsStr::new("kist"))), FULL);
        assert_eq!(chosen(Some(OsStr::new("/usr/local/bin/kist"))), FULL);
        assert_eq!(chosen(Some(OsStr::new("kist.exe"))), FULL);
        for old in OLD {
            assert_eq!(chosen(Some(OsStr::new(old))), FULL);
        }
        assert_eq!(chosen(Some(OsStr::new(""))), FULL);
        assert_eq!(chosen(None), FULL);
    }

    #[test]
    fn an_old_name_says_it_is_kist_now() {
        for (typed, old) in [
            ("pinkvault", "pinkvault"),
            ("/opt/homebrew/bin/pinkvault", "pinkvault"),
            ("pink", "pink"),
            ("/home/me/.local/bin/pink", "pink"),
            ("pinkvault.exe", "pinkvault"),
        ] {
            let notice = notice_for(Some(OsStr::new(typed))).unwrap();
            assert!(
                notice.starts_with(&format!("`{old}` is now `kist`")),
                "{notice}"
            );
        }
        for typed in [
            "kist",
            "latem-vault",
            "openvault",
            "latem",
            "pinkvault2",
            "",
        ] {
            assert_eq!(notice_for(Some(OsStr::new(typed))), None, "{typed}");
        }
        assert_eq!(notice_for(None), None);
    }

    #[test]
    fn hints_name_the_command_as_typed() {
        assert_eq!(
            hint_as("run `kist service install` here", "k"),
            "run `k service install` here"
        );
        assert_eq!(
            hint_as("run `kist join` and `kist approve` again", "k"),
            "run `k join` and `k approve` again"
        );
        assert_eq!(hint_as("any `kist` command", "k"), "any `k` command");
    }

    #[test]
    fn the_program_itself_keeps_its_name() {
        for text in [
            "The service is running: kist 0.9.0, pid 7.",
            "macOS asks whether kist may find devices on your local network",
            "Written to ~/.kist/keys",
        ] {
            assert!(matches!(hint_as(text, "k"), Cow::Borrowed(t) if t == text));
        }
        let text = "run `kist init`";
        assert!(matches!(hint_as(text, FULL), Cow::Borrowed(t) if t == text));
    }
}
