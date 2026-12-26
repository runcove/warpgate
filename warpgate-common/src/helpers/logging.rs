use std::fmt::{self, Debug, Write};

/// Format a list of IDs for storage in LogEntry fields
pub fn format_related_ids<T: std::fmt::Display>(ids: &[T]) -> String {
    let mut result = String::new();
    for id in ids {
        result.push('$');
        result.push_str(&id.to_string());
    }
    result.push('$');
    result
}

/// Logged in place of a name that is not one of a fixed list.
pub const WITHHELD: &str = "<withheld>";

/// The programs whose names are logged. A program missing here is logged as
/// [`WITHHELD`]: nothing tells the name of an unknown program from a secret
/// typed at a prompt. For the same reason an ordinary word that people use as a
/// password belongs here only when the program is a very common one.
const PROGRAMS: &[&str] = &[
    "alias",
    "ansible",
    "apk",
    "apt",
    "apt-get",
    "awk",
    "aws",
    "az",
    "base64",
    "bash",
    "bd",
    "bzip2",
    "cargo",
    "cat",
    "cd",
    "chmod",
    "chown",
    "claude",
    "clear",
    "cmake",
    "cove",
    "cp",
    "crontab",
    "curl",
    "cut",
    "date",
    "dd",
    "df",
    "diff",
    "dig",
    "dmesg",
    "dnf",
    "doas",
    "docker",
    "dpkg",
    "du",
    "echo",
    "emacs",
    "env",
    "exit",
    "export",
    "find",
    "free",
    "g++",
    "gcc",
    "gcloud",
    "gh",
    "git",
    "go",
    "gpg",
    "grep",
    "gunzip",
    "gzip",
    "head",
    "helm",
    "history",
    "hostname",
    "htop",
    "id",
    "ifconfig",
    "ip",
    "iptables",
    "java",
    "javac",
    "journalctl",
    "jq",
    "kill",
    "killall",
    "kubectl",
    "less",
    "ln",
    "ls",
    "lsof",
    "make",
    "md5sum",
    "mkdir",
    "mount",
    "mv",
    "mysql",
    "mysqldump",
    "nano",
    "nc",
    "netstat",
    "nginx",
    "node",
    "npm",
    "npx",
    "nslookup",
    "nvim",
    "openssl",
    "perl",
    "pg_dump",
    "pgrep",
    "php",
    "ping",
    "pip",
    "pip3",
    "pkill",
    "pnpm",
    "podman",
    "printenv",
    "printf",
    "ps",
    "psql",
    "pwd",
    "python",
    "python3",
    "redis-cli",
    "rg",
    "rm",
    "rmdir",
    "rpm",
    "rsync",
    "rustc",
    "scp",
    "screen",
    "sed",
    "service",
    "sftp",
    "sftp-server",
    "sh",
    "sha256sum",
    "sleep",
    "sort",
    "sqlite3",
    "ss",
    "ssh",
    "ssh-add",
    "ssh-keygen",
    "stat",
    "strace",
    "su",
    "sudo",
    "systemctl",
    "tail",
    "tar",
    "tcpdump",
    "tee",
    "terraform",
    "tmux",
    "top",
    "touch",
    "tr",
    "traceroute",
    "umount",
    "uname",
    "uniq",
    "unzip",
    "uptime",
    "useradd",
    "uv",
    "vi",
    "vim",
    "wc",
    "wget",
    "which",
    "whoami",
    "xargs",
    "xz",
    "yarn",
    "yum",
    "zip",
    "zsh",
    "zstd",
];

/// `name` when it is exactly one of [`PROGRAMS`], otherwise [`WITHHELD`].
pub fn known_program(name: &str) -> &'static str {
    PROGRAMS
        .iter()
        .find(|program| **program == name)
        .copied()
        .unwrap_or(WITHHELD)
}

/// The program `word` runs, given by its name or by an absolute path.
fn word_program(word: &str) -> &'static str {
    let name = match word.rsplit_once('/') {
        Some((_, name)) if word.starts_with('/') => name,
        _ => word,
    };
    known_program(name)
}

/// The program a shell command line runs, for logs: its first word, when that is
/// one of [`PROGRAMS`]. No later word is looked at, so a line that starts with an
/// assignment gives [`WITHHELD`]: where its value ends is up to the shell.
pub fn command_program(line: &str) -> &'static str {
    // Only what separates words in a shell: a no-break space does not.
    line.split([' ', '\t', '\r', '\n'])
        .find(|word| !word.is_empty())
        .map_or(WITHHELD, word_program)
}

/// As [`command_program`], for a command that is already split into arguments.
/// Empty when there is no command.
pub fn argv_program(argv: &[String]) -> &'static str {
    argv.first().map_or("", |program| word_program(program))
}

/// The length in bytes of `argv` joined with single spaces.
pub fn argv_length(argv: &[String]) -> usize {
    argv.iter().map(String::len).sum::<usize>() + argv.len().saturating_sub(1)
}

const STATEMENT_KINDS: &[&str] = &[
    "ABORT",
    "ALTER",
    "ANALYZE",
    "BEGIN",
    "CALL",
    "CHECKPOINT",
    "CLOSE",
    "CLUSTER",
    "COMMENT",
    "COMMIT",
    "COPY",
    "CREATE",
    "DEALLOCATE",
    "DECLARE",
    "DELETE",
    "DESC",
    "DESCRIBE",
    "DISCARD",
    "DO",
    "DROP",
    "END",
    "EXECUTE",
    "EXPLAIN",
    "FETCH",
    "FLUSH",
    "GRANT",
    "HANDLER",
    "INSERT",
    "KILL",
    "LISTEN",
    "LOAD",
    "LOCK",
    "MERGE",
    "MOVE",
    "NOTIFY",
    "OPTIMIZE",
    "PREPARE",
    "REFRESH",
    "REINDEX",
    "RELEASE",
    "RENAME",
    "REPLACE",
    "RESET",
    "REVOKE",
    "ROLLBACK",
    "SAVEPOINT",
    "SELECT",
    "SET",
    "SHOW",
    "START",
    "TABLE",
    "TRUNCATE",
    "UNLISTEN",
    "UNLOCK",
    "UPDATE",
    "USE",
    "VACUUM",
    "VALUES",
    "WITH",
    "XA",
];

/// The keyword an SQL statement starts with, for logs, when it is one of
/// a fixed list; otherwise [`WITHHELD`]. Comments in front are skipped.
pub fn statement_kind(statement: &str) -> &'static str {
    let mut rest = statement.trim_start();
    loop {
        let after = if let Some(comment) = rest.strip_prefix("/*") {
            comment.split_once("*/")
        } else if rest.starts_with("--") || rest.starts_with('#') {
            rest.split_once('\n')
        } else {
            break;
        };
        rest = after.map_or("", |(_, after)| after.trim_start());
    }
    let word = rest
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .next()
        .unwrap_or_default();
    STATEMENT_KINDS
        .iter()
        .find(|kind| kind.eq_ignore_ascii_case(word))
        .copied()
        .unwrap_or(WITHHELD)
}

/// The name of an enum value's variant, for logs, without what it holds. For a
/// type with a derived `Debug`.
pub fn variant_name(value: &impl Debug) -> String {
    /// Takes text up to the first character that cannot be in a name, then
    /// stops the formatting.
    struct Name(String);

    impl Write for Name {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            for c in text.chars() {
                if !c.is_alphanumeric() && c != '_' {
                    return Err(fmt::Error);
                }
                self.0.push(c);
            }
            Ok(())
        }
    }

    let mut name = Name(String::new());
    let _ = write!(name, "{value:?}");
    name.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_programs_are_sorted_and_unique() {
        assert!(PROGRAMS.is_sorted_by(|a, b| a < b));
    }

    #[test]
    fn a_known_program_is_logged_by_name() {
        for (line, program) in [
            ("ls", "ls"),
            ("  ls -la /tmp", "ls"),
            ("\tls\t-la", "ls"),
            ("/usr/bin/git status", "git"),
            ("/usr/bin/curl -H token", "curl"),
            ("sudo -u bob psql", "sudo"),
            ("env A=b printenv", "env"),
            ("sh -c 'curl x'", "sh"),
            ("g++ a.cc", "g++"),
            // The first line of a command that goes on in the next one.
            ("mysql -u root \\", "mysql"),
        ] {
            assert_eq!(command_program(line), program, "{line}");
        }
    }

    #[test]
    fn anything_else_is_withheld() {
        for line in [
            "",
            "   ",
            // Not on the list, the user's own scripts included.
            "./deploy.sh x",
            "deploy --now",
            "~/bin/git",
            "../bin/git",
            "bin/git",
            "GIT",
            "Git status",
            // What a prompt can read that is no command: the rest of a
            // continued line, a line of a heredoc, a password.
            "-phunter2",
            "--token \\",
            "abc123",
            "password: hunter2",
            "hunter2",
            "ghp0123456789abcdefg",
            "c2VjcmV0/c2VjcmV0",
            // An assignment, however its value ends.
            "KEY=my secret deploy",
            "KEY=my\u{a0}secret deploy",
            "KEY= hunter2 deploy",
            "KEY=abc git status",
            "KEY='my git word' deploy",
            "KEY=/usr/bin/git status",
            // Only a shell's own separators end a word.
            "git\u{a0}status",
            "git\u{2003}status",
            "'my secret' x",
            "\"ls\" x",
            "\\ls",
            "$(cat key)",
            "ls;secret",
            "ls|secret",
            "ls>secret",
            "https://bob:secret@host/git",
            "/",
            "/usr/bin/",
            "..",
        ] {
            assert_eq!(command_program(line), WITHHELD, "{line}");
        }
    }

    #[test]
    fn a_split_command_is_logged_as_its_program_and_length() {
        let argv = |args: &[&str]| args.iter().map(ToString::to_string).collect::<Vec<_>>();
        for (args, program, length) in [
            (argv(&[]), "", 0),
            (argv(&[""]), WITHHELD, 0),
            (argv(&["/bin/ls", "-la"]), "ls", 11),
            (argv(&["sh", "-c", "echo secret"]), "sh", 17),
            (argv(&["echo secret"]), WITHHELD, 11),
            (argv(&["ls secret"]), WITHHELD, 9),
            (argv(&["./deploy.sh", "x"]), WITHHELD, 13),
        ] {
            assert_eq!(argv_program(&args), program, "{args:?}");
            assert_eq!(argv_length(&args), length, "{args:?}");
        }
    }

    #[test]
    fn a_statement_is_logged_as_its_kind() {
        for (statement, kind) in [
            ("SELECT 'secret'", "SELECT"),
            ("  insert into t values (1)", "INSERT"),
            ("/* app */ -- note\n # more\n update t set a = 1", "UPDATE"),
            ("BEGIN;", "BEGIN"),
            ("select*from t", "SELECT"),
            ("", WITHHELD),
            ("secret", WITHHELD),
            ("SELECTsecret", WITHHELD),
            ("select_secret", WITHHELD),
            ("(SELECT 1)", WITHHELD),
            ("/* secret", WITHHELD),
            ("-- secret", WITHHELD),
            ("/*!40101 SET secret */", WITHHELD),
        ] {
            assert_eq!(statement_kind(statement), kind, "{statement}");
        }
    }

    #[test]
    fn a_variant_is_logged_without_what_it_holds() {
        #[derive(Debug)]
        #[allow(dead_code)]
        enum Value {
            Unit,
            Tuple(&'static str),
            Struct { field: &'static str },
        }

        assert_eq!(variant_name(&Value::Unit), "Unit");
        assert_eq!(variant_name(&Value::Tuple("secret")), "Tuple");
        assert_eq!(variant_name(&Value::Struct { field: "secret" }), "Struct");
    }
}
