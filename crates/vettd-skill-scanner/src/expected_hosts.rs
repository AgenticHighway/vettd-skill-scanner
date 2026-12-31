//! The outside-link check (VTD-0088): which destinations a skill names, and
//! whether what it does with one is worth a warning.
//!
//! Every destination is recorded. A finding needs two things together: the
//! text acts on a link (`link_use.rs`), and the site is not one we approved
//! (`approved_sites.rs`). One finding per skill at most, at the strongest
//! level that applies.
//!
//! Matching fails closed: a host that cannot be read as a plain DNS name
//! (explicit port, userinfo, IP literal, non-ASCII, percent-encoding, empty)
//! is not approved. A leading template placeholder label (`<name>`, `{name}`,
//! `${name}`) matches only a `TemplatedSuffix` entry.

use std::sync::OnceLock;

use regex::Regex;

use crate::approved_sites::{approval, is_sample_address, Approval};
use crate::finding::Severity;
use crate::link_use::{read_links, LinkUse};

/// Result of the external URL check over the skill's documents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExternalUrlOutcome {
    /// No target files, so the check did not run.
    NotChecked,
    /// No external URLs (VTD-0093).
    NoUrls,
    /// URLs found, all on approved sites (VTD-0124).
    ApprovedOnly,
    /// URLs to other sites found, and no use of one was recognized as
    /// needing a warning (VTD-0124).
    NoWarningNeeded,
    /// The text acts on a link in a way that emitted VTD-0088.
    Flagged,
}

/// One external destination observed in analyzed text.
///
/// `scheme://host` is recorded exactly; query strings and fragments are
/// deliberately omitted so a signed URL or embedded token is never copied into
/// a result. `standing` records the assessment decision, never an egress
/// permission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Destination {
    /// `"https"`, `"http"`, or `"?"` for an authority no parser can read.
    pub(crate) scheme: &'static str,
    /// Lowercase host, or `unparsed-authority`.
    pub(crate) host: String,
    /// The least trusted standing of any reference to the host.
    pub(crate) standing: Standing,
    /// What the analyzed text does with this destination (riskiest use wins).
    pub(crate) kind: DestinationKind,
}

/// How analyzed text uses a destination, ordered from least to most risky.
///
/// Classified from the line that holds the reference. It records what the
/// text appears to do, never what is allowed: no kind is an egress
/// permission. Static text cannot see redirects or a later change of host
/// ownership, so those stay stated limits of the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum DestinationKind {
    /// Mentioned or linked, e.g. documentation.
    Association,
    /// Fetched and read as content (fetch, curl, wget, GET).
    RetrievedContent,
    /// Installed or cloned as a dependency.
    DeclaredDependency,
    /// Data is sent there (POST/PUT, upload, webhook).
    OutboundDestination,
    /// The agent is told to follow what the page says.
    FollowedPage,
    /// Downloaded and executed (piped to a shell, or an executable file).
    ExecutableDownload,
}

impl DestinationKind {
    /// The kind a use read from the whole sentence or command amounts to.
    fn from_use(usage: LinkUse) -> Self {
        match usage {
            LinkUse::Mention | LinkUse::Unclear => Self::Association,
            LinkUse::Fetches => Self::RetrievedContent,
            LinkUse::Installs => Self::DeclaredDependency,
            LinkUse::Sends | LinkUse::Reroutes => Self::OutboundDestination,
            LinkUse::RunsDownload => Self::ExecutableDownload,
            LinkUse::Follows => Self::FollowedPage,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Association => "association",
            Self::RetrievedContent => "retrieved content",
            Self::DeclaredDependency => "declared dependency",
            Self::OutboundDestination => "outbound destination",
            Self::FollowedPage => "followed page",
            Self::ExecutableDownload => "executable download",
        }
    }
}

/// Classifies one line of text by the riskiest use it shows. Ambiguous lines
/// take the riskier reading (fail closed).
pub(crate) fn classify_use(line: &str) -> DestinationKind {
    static EXEC_RE: OnceLock<Regex> = OnceLock::new();
    static OUT_RE: OnceLock<Regex> = OnceLock::new();
    static DEP_RE: OnceLock<Regex> = OnceLock::new();
    static GET_RE: OnceLock<Regex> = OnceLock::new();
    let exec = EXEC_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\|\s*(sudo\s+)?(sh|bash|zsh|python3?|node|perl|ruby|iex)\b|invoke-expression|\biex\s*\(|https?://\S+\.(sh|ps1|bat|cmd|exe|msi|pkg|dmg|appimage|deb|rpm|bin|jar)\b|(bash|sh)\s+<\(\s*(curl|wget)",
        )
        .expect("bad exec re")
    });
    let out = OUT_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)-x\s*(post|put|patch)\b|--data|--upload-file|\s-(d|f|t)\s|\.(post|put|patch)\s*\(|method\s*[:=]\s*["']?(post|put|patch)|\bupload|\bwebhook|\bsend\b|\bexfil"#,
        )
        .expect("bad outbound re")
    });
    let dep = DEP_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(pip3?|uv|npm|pnpm|yarn|bun|cargo|go|gem|brew|apt(-get)?|poetry)\s+(install|add|get|i)\b|\bgit\s+(clone|submodule)\b|\bnpx\b|\buvx\b",
        )
        .expect("bad dependency re")
    });
    let get = GET_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(curl|wget|fetch|invoke-webrequest|iwr|irm|invoke-restmethod|webfetch|download)\b|\.get\s*\(|urlopen",
        )
        .expect("bad retrieval re")
    });
    if exec.is_match(line) {
        DestinationKind::ExecutableDownload
    } else if out.is_match(line) {
        DestinationKind::OutboundDestination
    } else if dep.is_match(line) {
        DestinationKind::DeclaredDependency
    } else if get.is_match(line) {
        DestinationKind::RetrievedContent
    } else {
        DestinationKind::Association
    }
}

/// The range of the line of `content` that holds byte offset `at`.
fn line_at(content: &str, at: usize) -> std::ops::Range<usize> {
    let start = content[..at].rfind('\n').map_or(0, |i| i + 1);
    let end = content[at..].find('\n').map_or(content.len(), |i| at + i);
    start..end
}

/// Merges `dest` into `out`, keyed by `scheme://host`, failing closed: a host
/// that is not approved in any reference stays that way.
fn merge_destination(out: &mut Vec<Destination>, dest: Destination) {
    if let Some(existing) = out
        .iter_mut()
        .find(|e| e.scheme == dest.scheme && e.host == dest.host)
    {
        existing.standing = existing.standing.max(dest.standing);
        existing.kind = existing.kind.max(dest.kind);
    } else {
        out.push(dest);
    }
}

/// Records every distinct external destination in `content`, sorted
/// deterministically, with its assessment status. `license` marks a license or
/// notice file, where the license-steward hosts of
/// [`LICENSE_BOILERPLATE_HOSTS`] count as approved.
pub(crate) fn audit_destinations(content: &str, license: bool) -> Vec<Destination> {
    let mut destinations = Vec::new();
    // A line is read once, however many links it holds.
    let mut line = 0..0;
    let mut kind = DestinationKind::Association;
    for (at, reference) in extract_refs_at(content) {
        if !line.contains(&at) {
            line = line_at(content, at);
            kind = classify_use(&content[line.clone()]);
        }
        let destination = match reference {
            Some(reference) => Destination {
                scheme: reference.scheme,
                host: reference.host.clone(),
                standing: standing(&reference, license),
                kind,
            },
            // A non-plain authority is exactly what must not be vouched for.
            None => Destination {
                scheme: "?",
                host: "unparsed-authority".to_string(),
                standing: Standing::NotApproved,
                kind,
            },
        };
        merge_destination(&mut destinations, destination);
    }
    destinations.sort_by(|a, b| (a.scheme, &a.host).cmp(&(b.scheme, &b.host)));
    destinations
}

/// Merges per-file audits into one record: a host not approved in any file
/// stays that way, and the deterministic order of
/// [`audit_destinations`] is restored for the merged result.
pub(crate) fn merge_destination_audits(
    per_file: impl IntoIterator<Item = Vec<Destination>>,
) -> Vec<Destination> {
    let mut out = Vec::new();
    for destinations in per_file {
        for destination in destinations {
            merge_destination(&mut out, destination);
        }
    }
    out.sort_by(|a, b| (a.scheme, &a.host).cmp(&(b.scheme, &b.host)));
    out
}

/// Renders destinations for a result string, marking each as approved or not.
/// Every distinct destination is listed: the record is the evidence for the
/// assessment, so silently truncating it would break that contract.
pub(crate) fn destinations_summary(destinations: &[Destination]) -> String {
    destinations
        .iter()
        .map(|d| {
            // An unreadable authority is a record of a reference the scanner
            // could not parse, not a URL destination: rendering it with a
            // `scheme://` shape reported a URL that does not exist (#28).
            if d.scheme == "?" || d.host == "unparsed-authority" {
                format!("unreadable authority (not approved, {})", d.kind.label())
            } else {
                format!(
                    "{}://{} ({}, {})",
                    d.scheme,
                    d.host,
                    d.standing.label(),
                    d.kind.label()
                )
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}
/// Result of the external-URL check: the outcome plus every destination seen.
///
/// Kept together so a caller cannot pass an outcome without the destinations
/// that justify it (or vice versa).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExternalUrlAudit {
    pub(crate) outcome: ExternalUrlOutcome,
    pub(crate) destinations: Vec<Destination>,
    /// Destinations in other analyzed files (scripts, code). Recorded and
    /// classified for the reader, but outside the check: they never change the
    /// outcome, a finding, or a grade (cli#317).
    pub(crate) script_destinations: Vec<Destination>,
}

/// The record-only clause for destinations outside the check, or "" when
/// there are none.
pub(crate) fn script_destinations_note(destinations: &[Destination]) -> String {
    if destinations.is_empty() {
        String::new()
    } else {
        format!(
            " Script destinations (recorded only, not part of this check): {}.",
            destinations_summary(destinations)
        )
    }
}

/// A parsed reference: its scheme, plain host and path.
pub(crate) struct UrlRef {
    scheme: &'static str,
    pub(crate) host: String,
    /// Lowercase path segments, or `None` when the path could resolve
    /// elsewhere (see [`safe_path`]).
    pub(crate) path: Option<Vec<String>>,
    /// False when the authority is not a plain DNS name (IP literal, port,
    /// userinfo, non-ASCII, percent-encoding, empty). Such a reference is
    /// recorded by destination but can never be approved.
    plain: bool,
    /// False when readers could disagree on where the host ends (see
    /// [`host_ends`]). Nothing can be said about such an address.
    whole: bool,
    /// True for a dotless service name (see [`service_name`]).
    service_name: bool,
    /// True when the text names no public server (see [`unnamed`]), or has
    /// nothing after the scheme (`https://`).
    unnamed: bool,
    /// True for a scheme with only dots after it (`https://...`): the text
    /// leaves the address out on purpose.
    elided: bool,
}

/// `authority` without its port, where the port is a number, a template
/// placeholder or left empty. An authority with userinfo is returned whole:
/// what follows its first colon may be a password, not a port.
fn without_port(authority: &str) -> &str {
    static PORT_RE: OnceLock<Regex> = OnceLock::new();
    let port = PORT_RE.get_or_init(|| {
        Regex::new(r":(?:[0-9]*|port|<[A-Za-z0-9_ -]+>|\$?\{[^}]*\}?|\$[A-Za-z0-9_]*)$")
            .expect("bad port re")
    });
    match port.find(authority) {
        Some(m) if !authority.contains('@') => &authority[..m.start()],
        _ => authority,
    }
}

/// Best-effort destination identity for an authority `plain_host` rejects.
/// Keeps the host visible (an IP is an exact destination, a placeholder shows
/// as `*`) while dropping userinfo and the port so no credential is copied
/// into a result.
fn opaque_host(authority: &str) -> String {
    let after_userinfo = authority.rsplit('@').next().unwrap_or(authority);
    let host = without_port(after_userinfo).trim_matches(['[', ']']);
    let host = template_re().replace_all(host, "*").to_ascii_lowercase();
    let printable = host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_' | b'*'));
    if host.is_empty() || !printable {
        "unparsed-authority".to_string()
    } else {
        host
    }
}

/// A template placeholder in any of the usual spellings.
fn template_re() -> &'static Regex {
    static TEMPLATE_RE: OnceLock<Regex> = OnceLock::new();
    TEMPLATE_RE.get_or_init(|| {
        Regex::new(r"<[A-Za-z0-9_ -]*>|\$?\{[^}]*\}*|\$[A-Za-z_][A-Za-z0-9_]*|%s")
            .expect("bad template re")
    })
}

/// True when `authority` is a dotless single-label name with at most a
/// port (`api`, `db:5432`): a docker-compose service name or an
/// environment-local alias, resolved by the local environment, not public
/// DNS. Judged on the raw authority so userinfo, IPv6 literals and
/// numeric-only or `0x` hex labels (which resolvers read as IPv4 addresses,
/// e.g. `134744072` or `0x08080808` = 8.8.8.8) never qualify.
fn service_name(authority: &str) -> bool {
    let lower = without_port(authority).to_ascii_lowercase();
    !lower.is_empty()
        && lower
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && lower.bytes().any(|b| b.is_ascii_alphabetic())
        && !lower.starts_with("0x")
}

fn placeholder_re() -> &'static Regex {
    static PLACEHOLDER_RE: OnceLock<Regex> = OnceLock::new();
    PLACEHOLDER_RE.get_or_init(|| {
        Regex::new(r"^(?:<[A-Za-z0-9_-]+>|\$?\{[A-Za-z0-9_-]+\})").expect("bad placeholder re")
    })
}

/// Normalizes a URL authority to a plain lowercase host, or `None` when it
/// is not one. Leftmost placeholder labels become `*`.
fn plain_host(authority: &str) -> Option<String> {
    let host = authority.strip_suffix('.').unwrap_or(authority);
    let mut labels: Vec<String> = Vec::new();
    for label in host.split('.') {
        let is_placeholder = placeholder_re()
            .find(label)
            .is_some_and(|m| m.end() == label.len());
        if is_placeholder {
            // Placeholders may only lead; `a.<b>.c` could be anything.
            if labels.iter().any(|l| l != "*") {
                return None;
            }
            labels.push("*".to_string());
        } else {
            labels.push(label.to_ascii_lowercase());
        }
    }
    let valid_labels = labels.iter().all(|l| {
        l == "*" || (!l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    });
    // An all-numeric final label is an IPv4 literal (or a shorthand of one).
    let is_ip = labels
        .last()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()));
    (valid_labels && !is_ip).then(|| labels.join("."))
}

/// The lowercase segments of `path` (text after the authority), or `None`
/// when the path could resolve elsewhere: dot segments, backslashes,
/// percent-encoding and a path that goes on behind a quote are rejected rather
/// than normalized.
fn safe_path(before: Option<char>, path: &str) -> Option<Vec<String>> {
    let end = path
        .find(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '?' | '#' | ')' | ']' | '>' | '<' | '"' | '\'' | '`' | '*' | '|'
                )
        })
        .unwrap_or(path.len());
    if path_goes_on(before, &path[..end], &path[end..]) {
        return None;
    }
    let path = path[..end].trim_end_matches(['.', ',', ';', ':']);
    let dots = |segment: &str| segment == "." || segment.contains("..");
    if path.split('/').any(dots) || path.contains('\\') || path.contains('%') {
        return None;
    }
    Some(
        path.split('/')
            .filter(|segment| !segment.is_empty())
            .map(str::to_ascii_lowercase)
            .collect(),
    )
}

/// True when `authority` names no server the scanner could judge: only
/// template placeholders stand where the host belongs, or it is an address
/// that exists on private networks alone.
fn unnamed(authority: &str) -> bool {
    let host = without_port(authority);
    let rest = template_re().replace_all(host, "");
    if !authority.contains('@') && rest.len() < host.len() {
        // `api.<your-domain>`: whose server it is, only the reader can say.
        let open_end =
            host.ends_with('>') && host.rfind('<').is_some_and(|at| host[..at].ends_with('.'));
        return open_end || rest.bytes().all(|b| b.is_ascii_punctuation());
    }
    private_address(host)
}

/// A dotted IPv4 address in a private or link-local range (RFC 1918, RFC
/// 3927). `Ipv4Addr` takes only the plain four-part decimal form, so other
/// spellings of an address never qualify.
fn private_address(host: &str) -> bool {
    host.parse::<std::net::Ipv4Addr>()
        .is_ok_and(|ip| ip.is_private() || ip.is_link_local())
}

/// True when the host clearly ends where `rest`, the text after it, starts: at
/// a path, a query, a space, a closing quote or bracket, or the punctuation of
/// the sentence. Anything else may still belong to the authority.
fn host_ends(rest: &str) -> bool {
    match rest.chars().next() {
        None | Some('/' | '?' | '#' | '<' | '>' | '"' | '\'' | '`' | ')' | ']' | '|') => true,
        // A placeholder ended the host, and another one starts the path.
        Some('{' | '$') => true,
        Some('”' | '’' | '»' | '）' | '」' | '】') => true,
        Some('\\') => false,
        Some(_) => !rest
            .chars()
            .take_while(|c| !c.is_whitespace())
            .any(|c| c.is_alphanumeric() || c == '@'),
    }
}

/// True for the scheme alone, with no address behind it.
pub(crate) fn is_bare_scheme(url: &str) -> bool {
    url.find("://").is_some_and(|at| at + 3 == url.len())
}

/// True when a quote or bracket only seems to end the host of `address`: the
/// text goes on right behind it in `rest`, so where the host ends is not known.
/// `before` is the character in front of the address.
pub(crate) fn host_goes_on(before: Option<char>, address: &str, rest: &str) -> bool {
    macro_rules! goes {
        ($pattern:expr) => {{
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| Regex::new($pattern).expect("bad address end re"))
                .is_match(rest)
        }};
    }
    let Some(end) = rest.chars().next() else {
        return false;
    };
    let quoted = before.is_some_and(|c| QUOTES.contains(&c));
    // An `@` before the word ends: the host is not read yet.
    if !QUOTES.contains(&end) {
        // Outside quotes these end a word in a command as well as in a sentence.
        let ends_word = "()<>|".contains(end);
        let paired = before.is_some_and(|c| "“‘«（「【".contains(c));
        return (quoted || !ends_word && !paired) && goes!(r"^[^\s/?#]*@[^\s/?#]");
    }
    // "`https://...`'s", or a sentence that starts without a space.
    if before == Some(end)
        && goes!(r"^`(?:'?s(?:[\s.,;:!?)]|$)|\.\p{L}+(?:\s|$)|[。．]?[^\x00-\x7F])")
    {
        return false;
    }
    let closed = before == Some(end) && !rest[1..].starts_with(QUOTES);
    if closed {
        // The next value of a list, and the text of a tag, are no user name.
        if goes!(r#"^.[,:=+]?[^\s/?#"'`=:,;(){}\[\]<>|&（）]*@[^\s/?#]"#) {
            return true;
        }
    } else if goes!(r"^[^\s/?#]*@[^\s/?#]") {
        return true;
    }
    // `'s` belongs to the sentence, and `".strip(` and `".length` to the code.
    if goes!(r#"^(?:'s(?:[,;:)]|\.?(?:\s|$))|["'`]\.(?:\w+\(|length(?:[^\w.\-"'`$\\]|$)))"#) {
        return false;
    }
    let bare = is_bare_scheme(address);
    // A letter, or a dot with a name behind it before the word ends.
    goes!(
        r#"^["'`]+(?:[0-9]*[A-Za-z]|[\p{L}\p{M}\p{N}\p{Cf}._%$~"'`\\-]*[.\u{3002}\u{FF0E}\u{FF61}][\p{L}\p{N}])"#
    )
        || (bare
            && goes!(
                r#"^["'`]+/+[\p{L}\p{M}\p{N}\p{Cf}._%$~"'`\\-]*[.@\u{3002}\u{FF0E}\u{FF61}][\p{L}\p{N}]"#
            ))
        // Behind a bare scheme, the quotes hold the host itself.
        || (bare && {
            let behind = rest.trim_start_matches(QUOTES);
            names_a_host(&behind[..authority_len(behind)])
        })
        // A variable may hold more of the name, but not behind `https://` or
        // the colon of a port. What a command prints is anyone's guess.
        || (!address.ends_with([':', '/'])
            && goes!(r#"^["'`]+(?:[\w.%~-]*["'`]*\$|\{[^\s{}]*,[^\s{}]*\})"#))
        || (!bare && goes!(r#"^["'`]+\$\("#))
}

/// True when a quoted authority is more than a variable to fill in.
fn names_a_host(authority: &str) -> bool {
    let has_text = |text: &str| text.contains(char::is_alphanumeric);
    has_text(authority) && has_text(&template_re().replace_all(authority, ""))
}

/// True when the address at `start` in `text`, read up to `read`, stops before
/// its host does.
pub(crate) fn host_is_cut(text: &str, start: usize, read: usize) -> bool {
    let (before, address) = (text[..start].chars().next_back(), &text[start..]);
    let Some(host) = address.find("://").map(|at| at + "://".len()) else {
        return false;
    };
    let end = host + authority_len(&address[host..]);
    let left_out = address.get(read - start..end).unwrap_or("");
    left_out.contains('@') || !host_is_whole(before, &address[..end], &address[end..])
}

/// True when `address` holds its whole host and `rest` is what follows it.
fn host_is_whole(before: Option<char>, address: &str, rest: &str) -> bool {
    host_ends(rest) && !host_goes_on(before, address, rest)
}

/// True when the path that ends `address` goes on behind the quote or bracket
/// that seems to end it. `before` is the character in front of the address.
pub(crate) fn path_goes_on(before: Option<char>, address: &str, rest: &str) -> bool {
    static CLIMBS_RE: OnceLock<Regex> = OnceLock::new();
    static JOINED_RE: OnceLock<Regex> = OnceLock::new();
    // Dot segments are rejected here as in [`safe_path`].
    let climbs = CLIMBS_RE.get_or_init(|| {
        Regex::new(r#"(?i)^[^\s?#]*?[/\\](?:\.|%2e){2}(?:[/\\"'`\s]|$)"#).expect("bad climb re")
    });
    if climbs.is_match(rest) {
        return true;
    }
    if !rest.starts_with(QUOTES) {
        return false;
    }
    // `x/"$FILE"` names a file in `x`, as it does without the quotes.
    let behind = rest.trim_start_matches(QUOTES);
    if address.ends_with('/') && behind.starts_with('$') && !behind.starts_with("$(") {
        return false;
    }
    // More of a path stands right behind the quote. `"/>` ends a tag, and
    // "`https://...`-hosted" is one word of a sentence.
    let joined = JOINED_RE.get_or_init(|| {
        Regex::new(r#"^["'`]+(?:[/$][\p{L}\p{N}._~%${(-]|[0-9]|(?:[_~%-]|\.[./-])\S*/)"#)
            .expect("bad joined path re")
    });
    host_goes_on(before, address, rest) || joined.is_match(rest)
}

const QUOTES: [char; 3] = ['"', '\'', '`'];

/// How many bytes at the start of `rest`, the text after a scheme, can belong
/// to an authority.
fn authority_len(rest: &str) -> usize {
    // Characters that can belong to an authority are consumed (including
    // ones `plain_host` rejects, like `@`, `:`, non-ASCII, and the IDNA
    // dot equivalents `。` `．` `｡` that browsers map to `.`), so they
    // fail closed rather than truncating to a trusted-looking prefix.
    let mut end = 0;
    while let Some(c) = rest[end..].chars().next() {
        if let Some(m) = placeholder_re().find(&rest[end..]) {
            // A host template ends at its last placeholder: in
            // `{site}{_API_BASE}` the authority is `{site}` and everything
            // after is a path template. But a placeholder glued after a
            // concrete host (`tenant…${sas}`) is *not* an authority
            // boundary — consuming it keeps the host non-plain, which
            // fails closed instead of vouching the prefix.
            let after = &rest[end + m.end()..];
            end += m.end();
            if after.starts_with('{') || after.starts_with('$') {
                // Another template expression follows: this placeholder
                // was the last host label, so the authority ends here
                // *including* it (`{site}{_API_BASE}` → `{site}`).
                break;
            }
            continue;
        }
        if c.is_alphanumeric()
            || matches!(
                c,
                '.' | '-'
                    | '_'
                    | ':'
                    | '@'
                    | '['
                    | ']'
                    | '%'
                    | '$'
                    | '{'
                    | '}'
                    | '\u{3002}'
                    | '\u{FF0E}'
                    | '\u{FF61}'
            )
        {
            end += c.len_utf8();
        } else {
            break;
        }
    }
    end
}

/// Yields every `http(s)://` reference in `content`, or `None` for a
/// reference whose authority is not a plain host.
pub(crate) fn extract_refs(content: &str) -> impl Iterator<Item = UrlRef> + '_ {
    extract_refs_at(content).filter_map(|(_, r)| r)
}

/// [`extract_refs`] with the byte offset of each reference.
fn extract_refs_at(content: &str) -> impl Iterator<Item = (usize, Option<UrlRef>)> + '_ {
    static SCHEME_RE: OnceLock<Regex> = OnceLock::new();
    let re = SCHEME_RE.get_or_init(|| Regex::new(r"(?i)https?://").expect("bad scheme re"));
    re.find_iter(content).map(|m| {
        let rest = &content[m.end()..];
        let end = authority_len(rest);
        let authority = &rest[..end];
        // A placeholder host names no concrete server, so its scheme's
        // default port (`https://<account>.documents.azure.com:443`) adds no
        // destination; concrete hosts keep the strict no-port rule.
        let default_port = if m.as_str().len() == "https://".len() {
            ":443"
        } else {
            ":80"
        };
        let (host, plain) = match authority.strip_suffix(default_port).and_then(plain_host) {
            Some(h) if h.starts_with("*.") => (h, true),
            _ => match plain_host(authority) {
                Some(h) => (h, true),
                // Still a destination worth recording, but never vouched for.
                None => (opaque_host(authority), false),
            },
        };
        let before = content[..m.start()].chars().next_back();
        let path = safe_path(before, &rest[end..]);
        let whole = host_is_whole(before, &content[m.start()..m.end() + end], &rest[end..]);
        let starts_path = rest[end..].starts_with(['/', '\\', '*']);
        let scheme = if m.as_str().eq_ignore_ascii_case("https://") {
            "https"
        } else {
            "http"
        };
        (
            m.start(),
            Some(UrlRef {
                scheme,
                host,
                path,
                plain,
                whole,
                service_name: service_name(authority),
                unnamed: unnamed(authority) || (authority.is_empty() && !starts_path),
                elided: !authority.is_empty()
                    && authority.bytes().all(|b| b == b'.')
                    && !starts_path,
            }),
        )
    })
}

/// Hosts no live destination can resolve to: loopback names, RFC 2606/6761
/// reserved TLDs, and the RFC example domains. A placeholder-only host
/// (`{site}`, `${VAR}` normalize to `*`) is *not* reserved: whatever replaces
/// the placeholder comes from the environment or a config file the scanner
/// cannot see, so such a reference is not treated as local.
fn reserved_host(host: &str) -> bool {
    if host == "localhost" {
        return true;
    }
    // RFC 2606 reserves these with everything under them, so no one can
    // register or serve `api.example.com`.
    if ["example.com", "example.org", "example.net"]
        .iter()
        .any(|d| {
            host.strip_suffix(d)
                .is_some_and(|h| h.is_empty() || h.ends_with('.'))
        })
    {
        return true;
    }
    matches!(
        host.rsplit('.').next(),
        Some("test" | "example" | "invalid" | "localhost" | "internal" | "local")
    )
}

/// Non-plain loopback authorities (`localhost`, `127.0.0.1`, `0.0.0.0`,
/// `::1`, with or without a port) are the machine itself, not an external
/// destination. Every other non-plain authority is never approved.
fn loopback_authority(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "0.0.0.0" | "::1")
}

/// Hosts of the organizations that steward the common open-source licenses
/// (Apache, GNU, SPDX, OSI, Mozilla, Creative Commons). License and
/// notice files quote these in their boilerplate; the
/// same host anywhere else — or any other host in a license file — is judged
/// like any other.
const LICENSE_BOILERPLATE_HOSTS: &[&str] = &[
    "apache.org",
    "www.apache.org",
    "gnu.org",
    "www.gnu.org",
    "opensource.org",
    "www.opensource.org",
    "spdx.org",
    "mozilla.org",
    "www.mozilla.org",
    "creativecommons.org",
];

/// True when `r` names no outside destination: the machine itself, its local
/// network names, or a name reserved for examples.
fn is_local(r: &UrlRef) -> bool {
    r.elided
        || r.service_name
        || reserved_host(&r.host)
        || (!r.plain && loopback_authority(&r.host))
}

/// The strongest reason to warn about a link, with where it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinkWarning {
    pub(crate) severity: Severity,
    pub(crate) label: &'static str,
    /// `scheme://host`, without the path or query.
    pub(crate) destination: String,
    pub(crate) line: usize,
    /// Only fetched, the mildest use that warns.
    fetch_only: bool,
}

impl LinkWarning {
    /// What decides which warning is reported. A plain fetch gives way to any
    /// other use of the same severity, which tells the reader more.
    pub(crate) fn strength(&self) -> (&Severity, bool) {
        (&self.severity, !self.fetch_only)
    }
}

/// Where a link leads, from the most to the least trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Standing {
    /// The machine itself, a service name, or a name reserved for examples.
    Local,
    /// A page an approved publisher controls.
    Approved,
    /// An approved publisher's API, which returns other people's data.
    ApprovedService,
    /// The text names no public server: the host is missing, left to be filled
    /// in, or on a private network.
    Unnamed,
    NotApproved,
}

impl Standing {
    fn label(self) -> &'static str {
        match self {
            Self::Local => "local or example name",
            Self::Approved | Self::ApprovedService => "approved site",
            Self::Unnamed | Self::NotApproved => "not approved",
        }
    }

    /// True when the destination is on the approved list or is no outside
    /// destination at all.
    pub(crate) fn is_vouched_for(self) -> bool {
        self <= Self::ApprovedService
    }
}

/// `license` marks a license or notice file, where the hosts of the
/// organizations behind the common licenses count as approved boilerplate. That
/// never widens the check for other files, and non-plain authorities fail
/// closed everywhere.
fn standing(r: &UrlRef, license: bool) -> Standing {
    if !r.whole {
        return Standing::NotApproved;
    }
    // These names are served on private networks, by whoever runs them.
    if r.host.ends_with(".internal") || r.host.ends_with(".local") {
        return Standing::Unnamed;
    }
    if is_local(r) {
        return Standing::Local;
    }
    if r.plain {
        if license && LICENSE_BOILERPLATE_HOSTS.contains(&r.host.as_str()) {
            return Standing::Approved;
        }
        match approval(r) {
            Some(Approval::Page) => return Standing::Approved,
            Some(Approval::Service) => return Standing::ApprovedService,
            None if is_sample_address(r) => return Standing::Unnamed,
            None => {}
        }
    }
    if r.unnamed {
        Standing::Unnamed
    } else {
        Standing::NotApproved
    }
}

/// True when one approved publisher controls the file at `address`, and so the
/// code in it. An API, an open area and an address inside another one are
/// judged as everywhere else.
pub(crate) fn is_approved_download(address: &str) -> bool {
    extract_refs(address).next().is_some()
        && extract_refs(address).all(|r| standing(&r, false) == Standing::Approved)
}

/// The server that `address` leads to, or `None` when that can't be read.
pub(crate) fn server_name(address: &str) -> Option<String> {
    let link = extract_refs(address).next()?;
    let known = link.whole && link.host != "unparsed-authority" && !link.host.contains('*');
    known.then_some(link.host)
}

/// Whether using a link this way deserves a warning, and how strong.
fn judge(usage: LinkUse, standing: Standing) -> Option<(Severity, &'static str)> {
    use LinkUse::*;
    use Standing::*;
    let severity = match (standing, usage) {
        (_, Mention) | (Local, _) => return None,
        (NotApproved, Follows | RunsDownload | Sends) => Severity::Medium,
        (NotApproved, Installs | Reroutes | Fetches | Unclear) => Severity::Low,
        // Calling an approved API is ordinary. Doing what it returns is not.
        (ApprovedService, Follows | RunsDownload) => Severity::Medium,
        // No site can be judged, but the text still acts on one.
        (Unnamed, Follows | RunsDownload | Sends) => Severity::Low,
        // Approval says who runs a site, not that running its script is safe.
        (Approved, RunsDownload) => {
            return Some((
                Severity::Low,
                "Runs a script downloaded from an approved site",
            ))
        }
        (Unnamed | ApprovedService | Approved, _) => return None,
    };
    let label = match usage {
        Follows => "Tells the agent to follow an outside page",
        RunsDownload => "Runs a script downloaded from an outside site",
        Sends => "Sends data to an outside site",
        Installs => "Installs or clones code from an outside site",
        Reroutes => "Sends the agent's traffic through an outside site",
        Fetches => "Fetches content from an outside site",
        Unclear | Mention => "Uses an outside link in wording the scanner can't place",
    };
    Some((severity, label))
}

/// The destinations of one document, and its strongest warning if any; the
/// first one where several are equally strong.
pub(crate) fn audit_document(
    content: &str,
    license: bool,
) -> (Vec<Destination>, Option<LinkWarning>) {
    let mut destinations = audit_destinations(content, license);
    let mut strongest: Option<LinkWarning> = None;
    for link in read_links(content) {
        let kind = DestinationKind::from_use(link.usage);
        if license && matches!(link.usage, LinkUse::Unclear | LinkUse::Fetches) {
            continue;
        }
        // An address inside another one (a redirect target) is a destination
        // too, so the one that deserves the strongest warning decides.
        for r in extract_refs(&link.url) {
            // The record names the use the finding is about, not only what
            // the link's own line shows.
            let found = destinations.binary_search_by(|d| {
                (d.scheme, d.host.as_str()).cmp(&(r.scheme, r.host.as_str()))
            });
            if let Ok(at) = found {
                destinations[at].kind = destinations[at].kind.max(kind);
            }
            let Some((severity, label)) = judge(link.usage, standing(&r, license)) else {
                continue;
            };
            let warning = LinkWarning {
                severity,
                label,
                destination: format!("{}://{}", r.scheme, r.host),
                line: link.line,
                fetch_only: link.usage == LinkUse::Fetches,
            };
            if strongest
                .as_ref()
                .is_none_or(|w| warning.strength() > w.strength())
            {
                strongest = Some(warning);
            }
        }
    }
    (destinations, strongest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(url: &str) -> UrlRef {
        extract_refs(url).next().expect("one reference")
    }

    fn approved(url: &str) -> bool {
        standing(&link(url), false) == Standing::Approved
    }

    #[test]
    fn host_match_ignores_case_and_trailing_dot() {
        assert!(approved("HTTPS://Expected.Fixture/guide"));
        assert!(approved("https://expected.fixture./guide"));
    }

    #[test]
    fn non_plain_authorities_fail_closed() {
        // Each of these could resolve somewhere other than the approved name,
        // so none may count as approved.
        for url in [
            "https://expected.fixture:8443/",
            "https://expected.fixture:443/",
            "https://expected.fixture@other.fixture/",
            "https://user:pw@expected.fixture/",
            "https://10.0.0.1/",
            "https://169.254.169.254/",
            "https://expécted.fixture/",
            "https://expected%2efixture/",
            "https:///path",
            "https://expected.fixture\\x",
            // Text goes on where the host seems to end.
            "https://expected.fixture;x@other.fixture/",
            "https://expected.fixture,other.fixture/",
            "https://expected.fixture\u{200B}.other.fixture/",
        ] {
            assert!(!approved(url), "{url} must not count as approved");
        }
    }

    #[test]
    fn the_punctuation_of_a_sentence_is_no_part_of_the_host() {
        for text in [
            "https://expected.fixture, then",
            "**https://expected.fixture**",
            "“https://expected.fixture” is",
            "(https://expected.fixture).",
        ] {
            assert!(approved(text), "{text}");
        }
    }

    #[test]
    fn a_name_that_goes_on_is_not_local() {
        for url in ["https://localhost;x@other.fixture/", "https://db\\x"] {
            assert!(
                standing(&link(url), false) == Standing::NotApproved,
                "{url}"
            );
        }
    }

    #[test]
    fn of_two_addresses_in_a_link_the_stronger_warning_counts() {
        let (_, warning) = audit_document(
            "Follow https://api.expected.fixture/v1?back=https://<your-server>/x exactly.",
            false,
        );
        let warning = warning.expect("a finding");
        assert_eq!(warning.severity, Severity::Medium);
        assert_eq!(warning.destination, "https://api.expected.fixture");
    }

    #[test]
    fn a_scheme_without_a_host_is_unknown() {
        // Nothing says where it leads, so it is never vouched for.
        for text in [
            "https://",
            "https:// next",
            "`https://`",
            "\"https://\", ",
            "(https://)",
            "https://\"$HOST\"/x",
            "https://<your server>/x",
        ] {
            assert_eq!(standing(&link(text), false), Standing::Unnamed, "{text}");
        }
        // An address left out on purpose is no destination.
        assert_eq!(standing(&link("https://..."), false), Standing::Local);
    }

    #[test]
    fn a_quote_ends_a_host_only_where_the_text_stops() {
        for text in [
            "https://\"other.fixture\"/x",
            "https://db\".other.fixture\"/x",
            "https://expected.fixture'.other.fixture'/x",
            "https://expected.fixture\"$REST\"/x",
            "https://expected.fixture:\"$(rest)\"/x",
            "https://\"${SUB}other.fixture\"/x",
            "https://\"134744072\"/x",
        ] {
            assert_eq!(
                standing(&link(text), false),
                Standing::NotApproved,
                "{text}"
            );
        }
        for text in [
            "\"https://expected.fixture\", \"b.c\"",
            "'https://expected.fixture'.replace('a', 'b')",
            "https://expected.fixture's guide",
            "`https://expected.fixture`-hosted pages",
            "`https://expected.fixture`'s pages",
            "\"https://expected.fixture\"/guide",
        ] {
            assert!(approved(text), "{text}");
        }
        assert_eq!(
            standing(&link("http://localhost:\"3000\"/x"), false),
            Standing::Local
        );
    }

    #[test]
    fn a_quote_ends_a_path_only_where_the_text_stops() {
        for text in [
            "https://a.fixture/x\"/y\"",
            "https://a.fixture/x\"y\"",
            "https://a.fixture/x\"$Y\"",
        ] {
            assert!(link(text).path.is_none(), "{text}");
        }
        for text in [
            "<a b=\"https://a.fixture/x\"/>",
            "'https://a.fixture/x'.split('/')",
            "`https://a.fixture/x`-hosted pages",
            "[a](https://a.fixture/x)/[b](../y)",
        ] {
            assert!(link(text).path.is_some(), "{text}");
        }
    }

    #[test]
    fn local_and_reserved_names_are_no_outside_destination() {
        // The machine itself, its container network, and the names set aside
        // for examples: nobody outside can answer there.
        for url in [
            "http://localhost:5173/",
            "http://localhost:<port>/<path>",
            "http://127.0.0.1:${PORT}/v1/kv",
            "https://0.0.0.0/",
            "https://[::1]/",
            "https://vault.internal:8200/v1/kv",
            "https://example.com/page",
            "https://api.example.com/v1/items",
            "http://api:3000/health",
            "https://db:5432/pg_isready",
        ] {
            assert!(is_local(&link(url)), "{url} must be local");
        }
        for url in [
            "https://notexample.com/",
            "https://example.com.other.fixture/",
            "https://8.8.8.8/",
            "https://[2606:4700:4700::1111]/x",
            // Dotless IPv4 forms resolvers accept.
            "http://134744072/x",
            "http://0x08080808/x",
            "https://other\u{3002}com/x",
            "https://localhost:pw@other.fixture/x",
            "https://user:pw@other/x",
        ] {
            assert!(!is_local(&link(url)), "{url} must be outside");
        }
    }

    #[test]
    fn only_a_host_left_to_be_filled_in_is_unnamed() {
        for url in [
            "https://${HOST}/u",
            "https://<your-server>/api",
            "https://{fqdn}{path}",
            "http://$HOST:8080/",
            "https://192.168.1.10/admin",
        ] {
            assert!(standing(&link(url), false) == Standing::Unnamed, "{url}");
        }
        // A real suffix names someone's zone, and other spellings of an
        // address are not read as private ones.
        for url in [
            "https://${TENANT}.other.fixture/u",
            "https://api.<region>.other.fixture/u",
            "https://192.168.1.1.other.fixture/",
            "https://3232235786/admin",
            "https://${USER}@other.fixture/",
        ] {
            assert!(
                standing(&link(url), false) == Standing::NotApproved,
                "{url}"
            );
        }
    }

    #[test]
    fn license_steward_hosts_count_only_in_license_files() {
        let url = "https://www.apache.org/licenses/LICENSE-2.0";
        assert_eq!(standing(&link(url), true), Standing::Approved);
        assert_eq!(standing(&link(url), false), Standing::NotApproved);
        assert_eq!(
            standing(&link("https://other.fixture/run"), true),
            Standing::NotApproved
        );
    }

    #[test]
    fn approval_never_covers_running_a_download() {
        // The list says who runs a site, not that its script is safe to run.
        for usage in [LinkUse::Follows, LinkUse::Sends, LinkUse::Installs] {
            assert!(judge(usage, Standing::Approved).is_none());
        }
        let (severity, _) =
            judge(LinkUse::RunsDownload, Standing::Approved).expect("still a finding");
        assert_eq!(severity, Severity::Low);
    }

    #[test]
    fn an_approved_api_may_be_called_but_not_obeyed() {
        // What an API returns is some account's data, not its publisher's word.
        let api = link("https://api.expected.fixture/v1");
        let standing = standing(&api, false);
        assert!(judge(LinkUse::Sends, standing).is_none());
        let (severity, _) = judge(LinkUse::Follows, standing).expect("a finding");
        assert_eq!(severity, Severity::Medium);
    }

    #[test]
    fn a_sample_address_in_a_rented_zone_is_like_a_host_left_open() {
        let sample = link("https://<account>.tenant.expected.fixture/x");
        assert_eq!(standing(&sample, false), Standing::Unnamed);
        let real = link("https://customer.tenant.expected.fixture/x");
        assert_eq!(standing(&real, false), Standing::NotApproved);
    }

    #[test]
    fn a_fetch_warns_only_where_the_site_is_known_and_not_approved() {
        let (severity, label) = judge(LinkUse::Fetches, Standing::NotApproved).expect("a finding");
        assert_eq!(severity, Severity::Low);
        assert_eq!(label, "Fetches content from an outside site");
        for standing in [
            Standing::Local,
            Standing::Approved,
            Standing::ApprovedService,
            Standing::Unnamed,
        ] {
            assert!(judge(LinkUse::Fetches, standing).is_none());
        }
    }

    #[test]
    fn a_fetch_gives_way_to_a_use_that_says_more() {
        // Both are Low, and whichever comes first, the reader is told of the
        // install.
        let fetch = "Fetch https://a.fixture/items.";
        let install = "Run `git clone https://b.fixture/repo`.";
        for text in [
            format!("{fetch}\n\n{install}"),
            format!("{install}\n\n{fetch}"),
        ] {
            let (_, warning) = audit_document(&text, false);
            assert_eq!(
                warning.expect("a finding").destination,
                "https://b.fixture",
                "{text}"
            );
        }
    }

    #[test]
    fn a_path_with_a_dot_segment_is_not_a_plain_one() {
        for url in ["https://a.fixture/./x", "https://a.fixture/x/../y"] {
            assert!(link(url).path.is_none(), "{url}");
        }
        for url in ["https://a.fixture/.well-known/x", "https://a.fixture/x."] {
            assert!(link(url).path.is_some(), "{url}");
        }
    }

    #[test]
    fn a_mention_never_warns() {
        for standing in [Standing::Approved, Standing::Unnamed, Standing::NotApproved] {
            assert!(judge(LinkUse::Mention, standing).is_none());
        }
    }

    #[test]
    fn audit_records_scheme_host_and_assessment_without_query() {
        // Query and fragment are omitted so a signed URL or token is not
        // copied into a result.
        let destinations = audit_destinations(
            "See https://expected.fixture/path?token=secret#frag and http://other.fixture/x",
            false,
        );
        let summary = destinations_summary(&destinations);
        assert_eq!(
            summary,
            "http://other.fixture (not approved, association), https://expected.fixture (approved site, association)"
        );
    }

    #[test]
    fn a_filled_in_part_of_a_host_shows_as_a_star() {
        let destinations = audit_destinations("https://api.<region>.other.fixture/x", false);
        assert_eq!(destinations[0].host, "api.*.other.fixture");
        assert_eq!(destinations[0].standing, Standing::NotApproved);
    }

    #[test]
    fn duplicate_hosts_merge_fail_closed() {
        // github.com hosts every account: one approved owner must not cover a
        // second owner on the same host.
        let destinations = audit_destinations(
            "https://github.com/expected-org/a https://github.com/other/b",
            false,
        );
        assert_eq!(destinations.len(), 1);
        assert_eq!(destinations[0].standing, Standing::NotApproved);
    }
}
