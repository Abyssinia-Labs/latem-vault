//! The first run after 0.8 moves `~/.pinkvault` to `~/.kist` (migrate.rs), in a temporary `HOME`
//! with no vault variable set, and a `PATH` that holds only a fake `latem`.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

/// The vault directory in 0.7 and 0.8.
const OLD: [&str; 1] = [".pinkvault"];

/// Every name for the vault directory's variable, the old one included.
const HOME_VARS: [&str; 2] = ["KIST_HOME", "PINKVAULT_HOME"];

struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    /// A home directory with a vault in `~/<old>`, holding `latem/A`.
    fn with_vault_in(old: &str) -> Self {
        let home = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        fs::create_dir(home.bin()).unwrap();
        home.make_vault(old, "1");
        home
    }

    /// Makes a vault in `~/<dir>` whose `latem/A` is `value`.
    fn make_vault(&self, dir: &str, value: &str) {
        let dir = self.path(dir);
        let init = self
            .command(&["init", "--keys", "software", "--name", "old"])
            .env("KIST_HOME", &dir)
            .output()
            .unwrap();
        assert!(init.status.success(), "{}", stderr(&init));
        for args in [
            &["collections", "create", "latem"][..],
            &["set", "latem/A", "--var"],
        ] {
            let mut child = self
                .command(args)
                .env("KIST_HOME", &dir)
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
        self.path(".kist")
    }

    fn bin(&self) -> PathBuf {
        self.dir.path().join("bin")
    }

    /// Puts a `latem` on `PATH` that says it's `version`.
    fn latem(&self, version: &str) {
        let latem = self.bin().join("latem");
        fs::write(
            &latem,
            format!("#!/bin/sh\necho 'latem version {version}'\n"),
        )
        .unwrap();
        fs::set_permissions(&latem, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kist"));
        command.args(args);
        for variable in HOME_VARS {
            command.env_remove(variable);
        }
        command
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XPC_SERVICE_NAME")
            .env("HOME", self.dir.path())
            .env("PATH", self.bin())
            .env("KIST_MDNS_SERVICE", format!("ovm-{:x}", std::process::id()))
            .stdin(Stdio::null());
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        let output = self.command(args).output().unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        output
    }

    /// `kist service` on `~/<old>`, as 0.8's would be.
    fn old_service(&self, old: &str) -> Service {
        let child = self
            .command(&["service"])
            .env("KIST_HOME", self.path(old))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let socket = self.path(old).join("service.sock");
        let started = Instant::now();
        while std::os::unix::net::UnixStream::connect(&socket).is_err() {
            assert!(started.elapsed() < Duration::from_secs(20), "no service");
            std::thread::sleep(Duration::from_millis(50));
        }
        Service(child)
    }
}

struct Service(Child);

impl Drop for Service {
    fn drop(&mut self) {
        // SAFETY: kill has no memory-safety preconditions; the pid is our own child's.
        unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
        let _ = self.0.wait();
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

#[test]
fn the_first_run_moves_the_vault_from_each_old_directory() {
    for old in OLD {
        let home = Home::with_vault_in(old);
        let keys = fs::read(home.path(old).join("keys")).unwrap();

        let moved = home.run(&["get", "latem/A"]);
        assert_eq!(stdout(&moved), "1");
        assert_eq!(
            stderr(&moved),
            format!("Moved the vault from ~/{old} to ~/.kist.\n")
        );
        assert!(!home.path(old).exists());
        assert_eq!(fs::read(home.new_dir().join("keys")).unwrap(), keys);

        let again = home.run(&["get", "latem/A"]);
        assert_eq!(stdout(&again), "1");
        assert_eq!(stderr(&again), "");
    }
}

/// A vault from before 0.7 beside `~/.pinkvault` is left where it is: 0.7 moved the one it used
/// to `~/.pinkvault`, so the other is a leftover.
#[test]
fn a_directory_from_before_0_7_stays_where_it_is() {
    let home = Home::with_vault_in(".pinkvault");
    home.make_vault(".latem-vault", "2");
    let moved = home.run(&["get", "latem/A"]);
    assert_eq!(stdout(&moved), "1");
    assert_eq!(
        stderr(&moved),
        "Moved the vault from ~/.pinkvault to ~/.kist.\n"
    );
    assert!(home.path(".latem-vault").is_dir());
}

#[test]
fn the_new_directory_wins_over_an_old_one() {
    let home = Home::with_vault_in(".kist");
    home.make_vault(".pinkvault", "2");
    let output = home.run(&["get", "latem/A"]);
    assert_eq!(stdout(&output), "1");
    assert_eq!(stderr(&output), "");
    assert!(home.path(".pinkvault").is_dir());
}

#[test]
fn an_old_latem_keeps_the_vault_where_it_is() {
    let home = Home::with_vault_in(".pinkvault");
    home.latem("v0.14.1");

    let stayed = home.run(&["get", "latem/A"]);
    assert_eq!(stdout(&stayed), "1");
    let why = stderr(&stayed);
    assert!(
        why.starts_with(
            "The vault stays in ~/.pinkvault for now, not ~/.kist: ~/bin/latem is latem \
             0.14.1"
        ),
        "{why}"
    );
    assert!(why.contains("`latem update`"), "{why}");
    assert!(home.path(".pinkvault").is_dir() && !home.new_dir().exists());

    home.latem("v0.15.0");
    let moved = home.run(&["get", "latem/A"]);
    assert!(
        stderr(&moved).starts_with("Moved the vault"),
        "{}",
        stderr(&moved)
    );
    assert!(home.new_dir().is_dir() && !home.path(".pinkvault").exists());
}

#[test]
fn a_running_service_keeps_the_vault_where_it_is() {
    let home = Home::with_vault_in(".pinkvault");
    let service = home.old_service(".pinkvault");

    let stayed = home.run(&["get", "latem/A"]);
    assert_eq!(stdout(&stayed), "1");
    assert!(
        stderr(&stayed).contains(": a service is running for it. Stop it, then run any"),
        "{}",
        stderr(&stayed)
    );
    assert!(home.path(".pinkvault").is_dir() && !home.new_dir().exists());

    drop(service);
    let moved = home.run(&["get", "latem/A"]);
    assert!(
        stderr(&moved).starts_with("Moved the vault"),
        "{}",
        stderr(&moved)
    );
    assert!(!home.new_dir().join("service.sock").exists());
}

#[test]
fn the_service_moves_the_vault_when_it_starts() {
    let home = Home::with_vault_in(".pinkvault");
    let log = home.dir.path().join("service.log");
    let child = home
        .command(&["service", "--log", log.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _service = Service(child);
    let socket = home.new_dir().join("service.sock");
    let started = Instant::now();
    while std::os::unix::net::UnixStream::connect(&socket).is_err() {
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "{}",
            fs::read_to_string(&log).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let log = fs::read_to_string(&log).unwrap();
    assert!(
        log.starts_with("Moved the vault from ~/.pinkvault"),
        "{log}"
    );
    assert!(!home.path(".pinkvault").exists());
    assert_eq!(stdout(&home.run(&["get", "latem/A"])), "1");
}

/// The old variables are still read, and a directory any of them names is used as it is.
#[test]
fn a_chosen_directory_is_never_moved() {
    let home = Home::with_vault_in(".pinkvault");
    for variable in HOME_VARS {
        let output = home
            .command(&["get", "latem/A"])
            .env(variable, home.path(".pinkvault"))
            .output()
            .unwrap();
        assert_eq!(stdout(&output), "1", "{variable}: {}", stderr(&output));
        assert_eq!(stderr(&output), "");
        assert!(home.path(".pinkvault").is_dir() && !home.new_dir().exists());
    }
}

/// `KIST_HOME` wins over the old name.
#[test]
fn the_newest_variable_wins() {
    let home = Home::with_vault_in("a");
    home.make_vault("b", "2");
    let get = |vars: &[(&str, &str)]| {
        let mut command = home.command(&["get", "latem/A"]);
        for (variable, dir) in vars {
            command.env(variable, home.path(dir));
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        stdout(&output)
    };
    let all = [("KIST_HOME", "a"), ("PINKVAULT_HOME", "b")];
    assert_eq!(get(&all), "1");
    assert_eq!(get(&all[1..]), "2");
}
