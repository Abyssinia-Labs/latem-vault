//! Since 0.8 a vault still in `~/.latem-vault` or `~/.openvault`, where it was before 0.7, isn't
//! moved: commands stop and say which directory to move (old_home.rs). Each test has a temporary
//! `HOME` with no vault variable set.
#![cfg(unix)]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

/// The vault directories before 0.7: 0.6's, then openvault's.
const OLD: [&str; 2] = [".latem-vault", ".openvault"];

struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    /// A home directory with a vault in `~/<old>`, holding `latem/A`.
    fn with_vault_in(old: &str) -> Self {
        let home = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        home.make_vault(old, "1");
        home
    }

    /// Makes a vault in `~/<dir>` whose `latem/A` is `value`.
    fn make_vault(&self, dir: &str, value: &str) {
        let dir = self.path(dir);
        let init = self
            .command(&["init", "--keys", "software", "--name", "old"])
            .env("PINKVAULT_HOME", &dir)
            .output()
            .unwrap();
        assert!(init.status.success(), "{}", stderr(&init));
        for args in [
            &["collections", "create", "latem"][..],
            &["set", "latem/A", "--var"],
        ] {
            let mut child = self
                .command(args)
                .env("PINKVAULT_HOME", &dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let input = if args[0] == "set" {
                value.to_owned()
            } else {
                phrase(&String::from_utf8_lossy(&init.stdout))
            };
            std::io::Write::write_all(child.stdin.as_mut().unwrap(), input.as_bytes()).unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(output.status.success(), "{}", stderr(&output));
        }
    }

    fn path(&self, dir: &str) -> PathBuf {
        self.dir.path().join(dir)
    }

    fn new_dir(&self) -> PathBuf {
        self.path(".pinkvault")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pinkvault"));
        command
            .args(args)
            .env_remove("PINKVAULT_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .env("HOME", self.dir.path())
            .env(
                "PINKVAULT_MDNS_SERVICE",
                format!("ovm-{:x}", std::process::id()),
            )
            .stdin(Stdio::null());
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        let output = self.command(args).output().unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        output
    }

    fn fail(&self, args: &[&str]) -> String {
        let output = self.command(args).output().unwrap();
        assert!(!output.status.success(), "{}", stdout(&output));
        stderr(&output)
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The recovery phrase in `init`'s output, whose numbered words run down columns.
fn phrase(stdout: &str) -> String {
    let words: Vec<&str> = stdout.split_whitespace().collect();
    let mut numbered: Vec<(usize, &str)> = words
        .windows(2)
        .filter_map(|pair| Some((pair[0].strip_suffix('.')?.parse().ok()?, pair[1])))
        .collect();
    numbered.sort();
    numbered
        .into_iter()
        .map(|(_, word)| word)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Each old directory is named, with the move to make, and nothing moves or starts beside it.
#[test]
fn an_old_directory_is_named_and_left_where_it_is() {
    for old in OLD {
        let home = Home::with_vault_in(old);
        for args in [&["get", "latem/A"][..], &["init", "--keys", "software"]] {
            let why = home.fail(args);
            assert_eq!(
                why,
                format!(
                    "pinkvault: the vault is still in ~/{old}, and since 0.8 pinkvault looks for \
                     it only in ~/.pinkvault. Stop any service that runs for it, move it with \
                     `mv ~/{old} ~/.pinkvault`, then run `pinkvault service install`\n"
                ),
                "{args:?}"
            );
            assert!(home.path(old).is_dir() && !home.new_dir().exists());
        }

        // Moved by hand, as the message says, it's found.
        fs::rename(home.path(old), home.new_dir()).unwrap();
        let moved = home.run(&["get", "latem/A"]);
        assert_eq!(stdout(&moved), "1");
        assert_eq!(stderr(&moved), "");
    }
}

#[test]
fn two_old_directories_are_both_named() {
    let home = Home::with_vault_in(".latem-vault");
    home.make_vault(".openvault", "2");
    let why = home.fail(&["get", "latem/A"]);
    assert!(
        why.starts_with(
            "pinkvault: ~/.latem-vault and ~/.openvault are both here, and since 0.8 pinkvault \
             looks for the vault only in ~/.pinkvault. Check which one is the vault you use with \
             `PINKVAULT_HOME=~/.latem-vault pinkvault devices`"
        ),
        "{why}"
    );
    assert!(home.path(".latem-vault").is_dir() && home.path(".openvault").is_dir());
    assert!(!home.new_dir().exists());
}

/// Once `~/.pinkvault` is there, an old directory beside it is left alone, and nothing is said.
#[test]
fn the_new_directory_wins() {
    let home = Home::with_vault_in(".openvault");
    home.make_vault(".pinkvault", "2");
    let output = home.run(&["get", "latem/A"]);
    assert_eq!(stdout(&output), "2");
    assert_eq!(stderr(&output), "");
    assert!(home.path(".openvault").is_dir());
}

/// A directory `PINKVAULT_HOME` names is used as it is.
#[test]
fn a_chosen_directory_is_used_as_it_is() {
    let home = Home::with_vault_in(".latem-vault");
    let output = home
        .command(&["get", "latem/A"])
        .env("PINKVAULT_HOME", home.path(".latem-vault"))
        .output()
        .unwrap();
    assert_eq!(stdout(&output), "1", "{}", stderr(&output));
    assert_eq!(stderr(&output), "");
    assert!(home.path(".latem-vault").is_dir() && !home.new_dir().exists());
}
