//! The approved sites (allow list) for the outside-link check, VTD-0088.
//!
//! The check asks two things: what does the text have the agent do with a
//! link (`link_use.rs`), and is the site one we approved (this file)? The list
//! is only consulted when a skill acts on a link, so it does not have to cover
//! every site a skill may mention.
//!
//! Who belongs here, who keeps the list, and how to add or remove an entry are
//! in `docs/approved-sites.md`. In short: an entry must name an address where
//! one publisher controls every page. Hosts where anyone can publish (package
//! registries, model hubs, shared documents, code hosts as a whole) never
//! qualify.
//!
//! The list is compiled in, so the suite and `vettd-cli` scan against the same
//! set with no network I/O. An entry records who runs a site. It is never a
//! permission to send data there.

use crate::expected_hosts::UrlRef;

/// Version of the approved list, recorded with every assessment so a result
/// says which list it was judged against. A test ties it to the entries: any
/// edit to the list fails until this is changed too.
pub(crate) const APPROVED_SITES_VERSION: &str = "2026-12-27";

/// What an entry covers.
pub(crate) enum Covers {
    /// This lowercase host and nothing else, not even its subdomains.
    Exact(&'static str),
    /// The files of repositories owned by this lowercase GitHub account, on
    /// `github.com` and `raw.githubusercontent.com`. Pages that visitors can
    /// write to (issues, discussions, pull requests, wikis, attachments) are
    /// not the owner's files.
    GitHubOwner(&'static str),
    /// This lowercase host, a product's API. The publisher runs it, and what
    /// it returns belongs to whoever has an account, so the entry covers
    /// calling it and never following or running what comes back.
    Api(&'static str),
    /// `<placeholder>.<suffix>`, a sample address in a zone the publisher
    /// runs and customers rent names in. It is treated like any host left to
    /// be filled in, not as the publisher's own. A real host in that zone
    /// needs its own entry.
    TemplatedSuffix(&'static str),
}

use Covers::{Api, Exact, GitHubOwner, TemplatedSuffix};

/// One approved site. The scanner matches on `covers`; the rest is there for
/// whoever reviews the list, and the tests hold every entry to it.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct ApprovedSite {
    pub(crate) covers: Covers,
    /// Who controls every page the entry covers.
    pub(crate) publisher: &'static str,
    /// Why the site is on the list.
    pub(crate) reason: &'static str,
    /// The day the entry was added, `YYYY-MM-DD`.
    pub(crate) added: &'static str,
}

const fn site(
    covers: Covers,
    publisher: &'static str,
    reason: &'static str,
    added: &'static str,
) -> ApprovedSite {
    ApprovedSite {
        covers,
        publisher,
        reason,
        added,
    }
}

/// Parts of an approved host that visitors or third parties write to, by path
/// segment. A link into one of them is not approved.
const OPEN_AREAS: &[(&str, &str)] = &[
    ("ai.google.dev", "competition"),
    ("aws.amazon.com", "marketplace"),
    ("cloud.google.com", "marketplace"),
    ("docs.microsoft.com", "answers"),
    ("docs.microsoft.com", "archive"),
    ("go.dev", "cl"),
    ("go.dev", "issue"),
    ("go.dev", "issues"),
    ("go.dev", "play"),
    ("learn.microsoft.com", "answers"),
    ("learn.microsoft.com", "archive"),
    ("learn.microsoft.com", "users"),
    ("microsoft.com", "store"),
    ("platform.openai.com", "playground"),
    ("pytorch.org", "hub"),
    ("supabase.com", "partners"),
    ("vercel.com", "clone"),
    ("vercel.com", "integrations"),
    ("vercel.com", "marketplace"),
    ("vercel.com", "new"),
    ("vercel.com", "templates"),
    ("www.microsoft.com", "store"),
    ("www.python.org", "jobs"),
    ("www.w3.org", "bugs"),
    ("www.w3.org", "community"),
    ("www.w3.org", "wiki"),
];

/// The approved sites, by publisher. One line per entry keeps a change easy to
/// review.
#[rustfmt::skip]
pub(crate) const APPROVED_SITES: &[ApprovedSite] = &[
    // Amazon Web Services
    site(Exact("aws.amazon.com"), "Amazon Web Services", "company site; its marketplace is excluded", "2026-12-27"),
    site(Exact("docs.aws.amazon.com"), "Amazon Web Services", "documentation", "2026-12-27"),
    site(GitHubOwner("aws"), "Amazon Web Services", "files in its own repositories", "2026-12-27"),
    site(GitHubOwner("awslabs"), "Amazon Web Services", "files in its own repositories", "2026-12-27"),
    // Anthropic
    site(Api("api.anthropic.com"), "Anthropic", "product API", "2026-12-27"),
    site(Exact("code.claude.com"), "Anthropic", "Claude Code documentation", "2026-12-27"),
    site(Exact("platform.claude.com"), "Anthropic", "API platform and documentation", "2026-12-27"),
    site(GitHubOwner("anthropics"), "Anthropic", "files in its own repositories", "2026-11-11"),
    // Astral
    site(Exact("astral.sh"), "Astral", "company site and the uv and ruff installers", "2026-12-27"),
    site(Exact("docs.astral.sh"), "Astral", "documentation for uv and ruff", "2026-12-27"),
    // Better Auth
    site(Exact("better-auth.com"), "Better Auth", "product site and documentation", "2026-10-26"),
    site(GitHubOwner("better-auth"), "Better Auth", "files in its own repositories", "2026-10-26"),
    // Browserbase
    site(Api("api.browserbase.com"), "Browserbase", "product API", "2026-10-26"),
    site(Exact("browserbase.com"), "Browserbase", "company site", "2026-10-26"),
    site(Exact("docs.browserbase.com"), "Browserbase", "documentation", "2026-10-26"),
    site(Exact("www.browserbase.com"), "Browserbase", "company site", "2026-11-11"),
    site(GitHubOwner("browserbase"), "Browserbase", "files in its own repositories", "2026-10-26"),
    // Cloudflare
    site(Api("api.cloudflare.com"), "Cloudflare", "product API", "2026-12-27"),
    site(Exact("challenges.cloudflare.com"), "Cloudflare", "Turnstile script and API", "2026-10-26"),
    site(Exact("dash.cloudflare.com"), "Cloudflare", "account dashboard", "2026-10-26"),
    site(Exact("developers.cloudflare.com"), "Cloudflare", "documentation", "2026-10-26"),
    site(GitHubOwner("cloudflare"), "Cloudflare", "files in its own repositories", "2026-10-26"),
    // Composio
    site(Exact("composio.dev"), "Composio", "Composio's own site and toolkit pages", "2026-10-26"),
    site(Exact("platform.composio.dev"), "Composio", "sign-in and API keys for Composio's product", "2026-10-26"),
    site(Exact("rube.app"), "Composio", "Composio's own Rube product", "2026-10-26"),
    // Docker
    site(Exact("docs.docker.com"), "Docker", "documentation", "2026-12-27"),
    // Firecrawl
    site(Api("api.firecrawl.dev"), "Firecrawl", "product API", "2026-10-26"),
    site(Exact("docs.firecrawl.dev"), "Firecrawl", "documentation", "2026-10-26"),
    site(Exact("www.firecrawl.dev"), "Firecrawl", "company site", "2026-10-26"),
    site(GitHubOwner("firecrawl"), "Firecrawl", "files in its own repositories", "2026-10-26"),
    // GitHub
    site(Exact("docs.github.com"), "GitHub", "documentation", "2026-11-11"),
    // Google
    site(Exact("ai.google.dev"), "Google", "Gemini API documentation; its competition entries are excluded", "2026-12-27"),
    site(Exact("cloud.google.com"), "Google", "Google Cloud site; its marketplace is excluded", "2026-12-27"),
    site(Exact("docs.cloud.google.com"), "Google", "Google Cloud documentation", "2026-12-27"),
    site(Exact("go.dev"), "Google", "Go site and documentation; its playground, issues and reviews are excluded", "2026-12-27"),
    // Jesse Vincent
    site(GitHubOwner("obra"), "Jesse Vincent", "files in their own repositories", "2026-10-26"),
    // Kubernetes project
    site(Exact("kubernetes.io"), "Kubernetes project", "site and documentation", "2026-12-27"),
    // Microsoft
    site(Api("api.loganalytics.azure.cn"), "21Vianet", "log analytics API of Azure China, which it runs for Microsoft", "2026-10-26"),
    site(Api("auth.msft.communication.azure.com"), "Microsoft", "Azure Communication Services token scope", "2026-10-26"),
    site(Exact("azure.microsoft.com"), "Microsoft", "Azure product site", "2026-10-26"),
    site(Api("cognitiveservices.azure.com"), "Microsoft", "Azure AI token scope", "2026-10-26"),
    site(Exact("docs.microsoft.com"), "Microsoft", "older address of the documentation; its public Q&A and archive are excluded", "2026-11-11"),
    site(Exact("documentintelligence.ai.azure.com"), "Microsoft", "Document Intelligence studio", "2026-10-26"),
    site(Api("graph.microsoft.com"), "Microsoft", "Microsoft Graph API", "2026-10-26"),
    site(Exact("js.monitor.azure.com"), "Microsoft", "Azure Monitor browser script", "2026-10-26"),
    site(Exact("learn.microsoft.com"), "Microsoft", "documentation; its public Q&A, archive and user pages are excluded", "2026-10-26"),
    site(Api("login.microsoftonline.com"), "Microsoft", "Microsoft sign-in", "2026-12-27"),
    site(Api("management.azure.com"), "Microsoft", "Azure management API", "2026-10-26"),
    site(Api("management.chinacloudapi.cn"), "21Vianet", "management API of Azure China, which it runs for Microsoft", "2026-10-26"),
    site(Api("mcp.ai.azure.com"), "Microsoft", "Azure AI MCP server", "2026-10-26"),
    site(Exact("mcr.microsoft.com"), "Microsoft", "Microsoft's own container images", "2026-10-26"),
    site(Exact("microsoft.com"), "Microsoft", "company site; its app store is excluded", "2026-10-26"),
    site(Exact("www.microsoft.com"), "Microsoft", "company site; its app store is excluded", "2026-12-27"),
    site(Exact("schemas.openxmlformats.org"), "Microsoft", "names of the Office file format parts", "2026-12-27"),
    site(Exact("portal.azure.com"), "Microsoft", "Azure account portal", "2026-10-26"),
    site(GitHubOwner("azure"), "Microsoft", "files in its own repositories", "2026-10-26"),
    site(GitHubOwner("azure-samples"), "Microsoft", "files in its own repositories", "2026-10-26"),
    site(GitHubOwner("microsoft"), "Microsoft", "files in its own repositories", "2026-10-26"),
    // Microsoft service zones behind placeholder hosts, e.g.
    // `https://<account>.blob.core.windows.net` (#24). A real tenant host is
    // someone's own server and is never covered.
    site(TemplatedSuffix("api.cognitive.microsoft.com"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("azconfig.io"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("azurecr.io"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("azurewebsites.net"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("batch.azure.com"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("blob.core.windows.net"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("cognitiveservices.azure.com"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("communication.azure.com"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("dfs.core.windows.net"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("documents.azure.com"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("eventgrid.azure.net"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("file.core.windows.net"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("in.applicationinsights.azure.com"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("ingest.monitor.azure.com"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("kusto.windows.net"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("openai.azure.com"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("queue.core.windows.net"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("scm.azurewebsites.net"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("search.windows.net"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("services.ai.azure.com"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("stt.speech.microsoft.com"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("table.core.windows.net"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("table.cosmos.azure.com"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("table.cosmosdb.azure.com"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("vault.azure.net"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    site(TemplatedSuffix("webpubsub.azure.com"), "Microsoft", "Azure service zone, for sample addresses", "2026-10-26"),
    // Model Context Protocol project
    site(Exact("modelcontextprotocol.io"), "Model Context Protocol project", "specification and documentation", "2026-12-27"),
    // Neon
    site(Exact("console.neon.tech"), "Neon", "account console", "2026-10-26"),
    site(Exact("neon.com"), "Neon", "company site and documentation", "2026-10-26"),
    site(GitHubOwner("neondatabase"), "Neon", "files in its own repositories", "2026-10-26"),
    // NVIDIA
    site(Exact("build.nvidia.com"), "NVIDIA", "model catalog and API keys", "2026-12-27"),
    site(Exact("developer.nvidia.com"), "NVIDIA", "developer site", "2026-12-27"),
    site(Exact("docs.nvidia.com"), "NVIDIA", "documentation", "2026-12-27"),
    site(Exact("docs.omniverse.nvidia.com"), "NVIDIA", "Omniverse documentation", "2026-12-27"),
    site(Api("health.api.nvidia.com"), "NVIDIA", "product API", "2026-12-27"),
    site(Api("integrate.api.nvidia.com"), "NVIDIA", "product API", "2026-12-27"),
    site(Exact("network.nvidia.com"), "NVIDIA", "networking product site", "2026-12-27"),
    site(Exact("www.nvidia.com"), "NVIDIA", "company site", "2026-12-27"),
    site(GitHubOwner("nvidia"), "NVIDIA", "files in its own repositories", "2026-12-27"),
    site(GitHubOwner("nvidia-nemo"), "NVIDIA", "files in its own repositories", "2026-12-27"),
    site(GitHubOwner("nvidia-omniverse"), "NVIDIA", "files in its own repositories", "2026-12-27"),
    site(GitHubOwner("nvlabs"), "NVIDIA", "files in its own repositories", "2026-12-27"),
    // OpenAI
    site(Api("api.openai.com"), "OpenAI", "product API", "2026-12-27"),
    site(Exact("developers.openai.com"), "OpenAI", "documentation", "2026-10-26"),
    site(Exact("platform.openai.com"), "OpenAI", "API platform and documentation; its playground is excluded", "2026-10-26"),
    site(GitHubOwner("openai"), "OpenAI", "files in its own repositories", "2026-10-26"),
    // OpenJS Foundation
    site(Exact("nodejs.org"), "OpenJS Foundation", "Node.js site, documentation and downloads", "2026-12-27"),
    // Python Software Foundation
    site(Exact("docs.python.org"), "Python Software Foundation", "Python documentation", "2026-12-27"),
    site(Exact("www.python.org"), "Python Software Foundation", "Python site and downloads; its job board is excluded", "2026-12-27"),
    // PyTorch Foundation
    site(Exact("docs.pytorch.org"), "PyTorch Foundation", "documentation", "2026-12-27"),
    site(Exact("download.pytorch.org"), "PyTorch Foundation", "official PyTorch packages", "2026-12-27"),
    site(Exact("pytorch.org"), "PyTorch Foundation", "project site; its model hub is excluded", "2026-12-27"),
    // Remotion
    site(Exact("www.remotion.dev"), "Remotion", "product site and documentation", "2026-10-26"),
    site(GitHubOwner("remotion-dev"), "Remotion", "files in its own repositories", "2026-10-26"),
    // Resend
    site(Api("api.resend.com"), "Resend", "product API", "2026-11-11"),
    site(Exact("resend.com"), "Resend", "company site and documentation", "2026-10-26"),
    site(GitHubOwner("resend"), "Resend", "files in its own repositories", "2026-10-26"),
    // Rust project
    site(Exact("sh.rustup.rs"), "Rust project", "the official Rust installer", "2026-12-27"),
    // Sentry
    site(Exact("develop.sentry.dev"), "Sentry", "engineering documentation", "2026-10-26"),
    site(Api("mcp.sentry.dev"), "Sentry", "Sentry's MCP server", "2026-11-11"),
    site(Api("sentry.sentry.io"), "Sentry", "Sentry's own organization, through its API", "2026-10-26"),
    site(Api("us.sentry.io"), "Sentry", "product API, US region", "2026-10-26"),
    site(GitHubOwner("getsentry"), "Sentry", "files in its own repositories", "2026-11-11"),
    // Stripe
    site(Api("api.stripe.com"), "Stripe", "product API", "2026-12-27"),
    site(Exact("cli.stripe.com"), "Stripe", "command-line tool", "2026-12-27"),
    site(Exact("dashboard.stripe.com"), "Stripe", "account dashboard", "2026-12-27"),
    site(Exact("docs.stripe.com"), "Stripe", "documentation", "2026-12-27"),
    site(Exact("support.stripe.com"), "Stripe", "support articles", "2026-12-27"),
    // Supabase
    site(Api("mcp.supabase.com"), "Supabase", "Supabase's MCP server", "2026-10-26"),
    site(Exact("supabase.com"), "Supabase", "company site and documentation; its partner pages are excluded", "2026-10-26"),
    site(GitHubOwner("supabase"), "Supabase", "files in its own repositories", "2026-10-26"),
    // Trail of Bits
    site(Exact("blog.trailofbits.com"), "Trail of Bits", "company blog", "2026-10-26"),
    site(GitHubOwner("crytic"), "Trail of Bits", "files in its own repositories", "2026-11-11"),
    site(GitHubOwner("trailofbits"), "Trail of Bits", "files in its own repositories", "2026-10-26"),
    // Vercel
    site(Exact("vercel.com"), "Vercel", "company site and documentation; its templates, marketplace and deploy links are excluded", "2026-10-26"),
    // W3C
    site(Exact("www.w3.org"), "W3C", "web standards; its wiki and community pages are excluded", "2026-12-27"),
];

/// Entries on the reserved `.fixture` name, so tests never depend on the
/// production list.
#[cfg(test)]
pub(crate) const TEST_SITES: &[ApprovedSite] = &[
    site(Exact("expected.fixture"), "Fixture", "test", "2026-12-27"),
    site(Api("api.expected.fixture"), "Fixture", "test", "2026-12-27"),
    site(GitHubOwner("expected-org"), "Fixture", "test", "2026-12-27"),
    site(
        TemplatedSuffix("tenant.expected.fixture"),
        "Fixture",
        "test",
        "2026-12-27",
    ),
];

fn entries() -> impl Iterator<Item = &'static ApprovedSite> {
    #[cfg(test)]
    let extra = TEST_SITES.iter();
    #[cfg(not(test))]
    let extra = [].iter();
    APPROVED_SITES.iter().chain(extra)
}

/// How far the approved list vouches for an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Approval {
    /// The publisher controls the page.
    Page,
    /// The publisher runs the service, and what it returns is someone's data.
    Service,
}

/// What the approved list says about `link`, or `None` when no entry covers it.
pub(crate) fn approval(link: &UrlRef) -> Option<Approval> {
    approval_from(entries(), link)
}

fn approval_from<'a>(
    mut entries: impl Iterator<Item = &'a ApprovedSite>,
    link: &UrlRef,
) -> Option<Approval> {
    entries.find_map(|entry| match entry.covers {
        Exact(host) if link.host == host && !in_open_area(link) => Some(Approval::Page),
        GitHubOwner(owner) if is_file_of(owner, link) => Some(Approval::Page),
        Api(host) if link.host == host => Some(Approval::Service),
        _ => None,
    })
}

/// True for a sample address in a zone a listed publisher runs
/// (`https://<account>.blob.core.windows.net`).
pub(crate) fn is_sample_address(link: &UrlRef) -> bool {
    entries().any(|entry| match entry.covers {
        TemplatedSuffix(suffix) => {
            let mut rest = link.host.as_str();
            while let Some(r) = rest.strip_prefix("*.") {
                rest = r;
            }
            rest.len() < link.host.len() && rest == suffix
        }
        _ => false,
    })
}

/// True when `link` leads into one of the [`OPEN_AREAS`]. A path that cannot
/// be read plainly counts as leading there.
fn in_open_area(link: &UrlRef) -> bool {
    OPEN_AREAS.iter().any(|(host, area)| {
        link.host == *host
            && link.path.as_ref().is_none_or(|path| {
                // Documentation paths may start with a locale (`en-us`).
                // A group's wiki can sit deeper (`/2001/sw/wiki`).
                let depth = if *area == "wiki" { path.len() } else { 2 };
                path.iter().take(depth).any(|segment| segment == area)
            })
    })
}

/// True when `link` is a page or file of a repository `owner` controls. Only
/// the listed kinds of page count; every other kind is one visitors can write
/// to or that this check does not know.
fn is_file_of(owner: &str, link: &UrlRef) -> bool {
    let Some(path) = &link.path else {
        return false;
    };
    let mut path = path.iter().map(String::as_str);
    if path.next() != Some(owner) {
        return false;
    }
    let rest: Vec<&str> = path.skip(1).collect();
    match link.host.as_str() {
        "github.com" => match rest.as_slice() {
            [] | ["releases", ..] => true,
            ["blob" | "tree" | "raw" | "archive", at @ ..] => is_owners_ref(at),
            _ => false,
        },
        "raw.githubusercontent.com" => is_owners_ref(&rest),
        _ => false,
    }
}

/// True when a GitHub path names a branch or tag, which only the owner can
/// set. A pull request or a bare commit hash is not one.
fn is_owners_ref(at: &[&str]) -> bool {
    let Some(first) = at.first() else {
        return false;
    };
    let name = first.split(['.', '~', '^']).next().unwrap_or(first);
    // GitHub also takes the start of a hash.
    let hash = name.len() >= 4 && name.bytes().all(|b| b.is_ascii_hexdigit());
    !hash
        && !at.iter().any(|part| ends_in_hash(part))
        && !matches!(at, ["pull", ..] | ["refs", "pull", ..])
}

/// True for a version name that ends in a hash, as `git describe` writes it.
fn ends_in_hash(part: &str) -> bool {
    part.match_indices("-g").any(|(at, mark)| {
        let number = part[..at].rsplit('-').next().unwrap_or("");
        let hash = part[at + mark.len()..].split(|c: char| !c.is_ascii_alphanumeric());
        let hash = hash.into_iter().next().unwrap_or("");
        number.len() < at
            && !number.is_empty()
            && number.bytes().all(|b| b.is_ascii_hexdigit())
            && hash.len() >= 4
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::expected_hosts::extract_refs;

    fn covered(url: &str) -> bool {
        approval(&extract_refs(url).next().expect("one reference")).is_some()
    }

    fn key(entry: &ApprovedSite) -> String {
        match entry.covers {
            Exact(host) => format!("E{host}"),
            Api(host) => format!("A{host}"),
            GitHubOwner(owner) => format!("G{owner}"),
            TemplatedSuffix(suffix) => format!("T{suffix}"),
        }
    }

    #[test]
    fn every_entry_says_who_why_and_when() {
        // An entry nobody can explain cannot be reviewed or removed.
        for entry in APPROVED_SITES {
            let key = key(entry);
            assert!(!entry.publisher.is_empty(), "{key} needs a publisher");
            assert!(!entry.reason.is_empty(), "{key} needs a reason");
            let date: Vec<&str> = entry.added.split('-').collect();
            assert!(
                matches!(date.as_slice(), [y, m, d] if y.len() == 4 && m.len() == 2 && d.len() == 2)
                    && date.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit())),
                "{key} needs a YYYY-MM-DD date"
            );
            assert!(
                entry.added <= APPROVED_SITES_VERSION,
                "{key} is newer than the list version"
            );
        }
    }

    #[test]
    fn entries_are_unique_lowercase_names() {
        // An entry in another form would never match, silently dropping a site.
        let mut seen = HashSet::new();
        for entry in APPROVED_SITES {
            assert!(seen.insert(key(entry)), "{} is listed twice", key(entry));
            let (Exact(name) | Api(name) | GitHubOwner(name) | TemplatedSuffix(name)) =
                entry.covers;
            assert!(
                name.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b)),
                "{name}"
            );
            assert_eq!(name.contains('.'), !matches!(entry.covers, GitHubOwner(_)));
        }
    }

    #[test]
    fn places_where_anyone_can_publish_are_never_entries() {
        // One listed page would vouch for everyone else's on the same host.
        for shared in [
            "github.com",
            "api.github.com",
            "gist.github.com",
            "raw.githubusercontent.com",
            "gitlab.com",
            "pypi.org",
            "npmjs.com",
            "www.npmjs.com",
            "registry.npmjs.org",
            "huggingface.co",
            "docs.google.com",
            "cdnjs.cloudflare.com",
            "cdn.jsdelivr.net",
            "unpkg.com",
            "aka.ms",
        ] {
            assert!(
                !covered(&format!("https://{shared}/anyone/page")),
                "{shared}"
            );
        }
    }

    #[test]
    fn every_listed_site_is_approved_and_its_lookalikes_are_not() {
        for entry in APPROVED_SITES {
            match entry.covers {
                Exact(host) | Api(host) => {
                    assert!(covered(&format!("https://{host}/")), "{host}");
                    let mut lookalikes = vec![
                        format!("{host}.other.fixture"),
                        format!("other-{host}"),
                        format!("other.{host}"),
                        format!("{host}m"),
                    ];
                    for (i, _) in host.match_indices('.') {
                        lookalikes.push(format!("{}-{}", &host[..i], &host[i + 1..]));
                    }
                    for lookalike in lookalikes {
                        // `docs.browserbase.com` is its own entry, not a lookalike.
                        if APPROVED_SITES
                            .iter()
                            .any(|e| matches!(e.covers, Exact(h) | Api(h) if h == lookalike))
                        {
                            continue;
                        }
                        assert!(!covered(&format!("https://{lookalike}/")), "{lookalike}");
                    }
                }
                GitHubOwner(owner) => {
                    assert!(covered(&format!("https://github.com/{owner}/repo")));
                    for lookalike in [
                        format!("https://github.com/{owner}-other/repo"),
                        format!("https://github.com/other/{owner}"),
                        format!("https://github.com/other/repo/blob/main/{owner}"),
                        format!("https://gitlab.com/{owner}/repo"),
                        format!("https://{owner}.github.io/repo"),
                    ] {
                        assert!(!covered(&lookalike), "{lookalike}");
                    }
                }
                TemplatedSuffix(zone) => {
                    // The publisher runs the zone, and customers pick the
                    // names in it, so no address there is the publisher's.
                    let sample = extract_refs(&format!("https://<name>.{zone}/"))
                        .next()
                        .expect("one reference");
                    assert!(is_sample_address(&sample), "{zone}");
                    assert!(!covered(&format!("https://<name>.{zone}/")), "{zone}");
                    assert!(!covered(&format!("https://customer.{zone}/")), "{zone}");
                }
            }
        }
    }

    #[test]
    fn a_github_entry_covers_the_owners_files_only() {
        for url in [
            "https://github.com/expected-org",
            "https://github.com/Expected-Org/repo.git",
            "https://github.com/expected-org/repo/blob/main/x.md",
            "https://github.com/expected-org/repo/tree/v1/docs",
            "https://github.com/expected-org/repo/releases/latest",
            "https://raw.githubusercontent.com/expected-org/repo/main/x.md",
        ] {
            assert!(covered(url), "{url} is the owner's own");
        }
        for url in [
            "https://github.com/expected-org/repo/issues/1",
            "https://github.com/expected-org/repo/discussions/1",
            "https://github.com/expected-org/repo/pull/1/files",
            "https://github.com/expected-org/repo/wiki",
            "https://github.com/expected-org/repo/blob/refs/pull/1/head/x.md",
            "https://raw.githubusercontent.com/expected-org/repo/refs/pull/1/head/x.md",
            "https://github.com/expected-org/repo/blob/0123abc/x.md",
            "https://github.com/expected-org/repo/blob/0123a/x.md",
            "https://raw.githubusercontent.com/expected-org/repo/0123abc~0/x.md",
            "https://raw.githubusercontent.com/expected-org/repo/v1-0-g0123abc/x.md",
            "https://github.com/expected-org/repo/archive/v1.2-0-g0123abc.tar.gz",
            "https://github.com/expected-org/repo/archive/0123456789abcdef0123456789abcdef01234567.zip",
            "https://raw.githubusercontent.com/expected-org/repo/0123456789abcdef0123456789abcdef01234567/x.md",
            // Browsers resolve these to another path.
            "https://github.com/expected-org/../other/repo",
            "https://github.com/expected-org/%2e%2e/other",
        ] {
            assert!(!covered(url), "{url} is not the owner's own");
        }
    }

    #[test]
    fn parts_others_write_to_are_not_approved() {
        for (host, area) in OPEN_AREAS {
            assert!(covered(&format!("https://{host}/page")), "{host}");
            assert!(!covered(&format!("https://{host}/{area}/1")), "{host}");
            assert!(
                !covered(&format!("https://{host}/en-us/{area}/1")),
                "{host}"
            );
            assert!(
                !covered(&format!("https://{host}/a%2f{area}/1")),
                "{host}: a path that cannot be read plainly is not approved"
            );
        }
        assert!(!covered("https://www.w3.org/2001/sw/wiki/Tools"));
    }

    #[test]
    fn an_api_entry_vouches_for_the_service_only() {
        for entry in APPROVED_SITES {
            if let Api(host) = entry.covers {
                let link = extract_refs(&format!("https://{host}/v1"))
                    .next()
                    .expect("one reference");
                assert_eq!(approval(&link), Some(Approval::Service), "{host}");
            }
        }
    }

    #[test]
    fn removing_an_entry_revokes_it() {
        let link = extract_refs("https://expected.fixture/x")
            .next()
            .expect("one reference");
        assert!(approval_from(TEST_SITES.iter(), &link).is_some());
        assert!(approval_from([].iter(), &link).is_none());
    }

    #[test]
    fn list_version_is_tied_to_the_entries() {
        // FNV-1a over the entries. The version is recorded in every result, so
        // it must never describe a different list than the one that ran.
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for entry in APPROVED_SITES {
            let row = [&key(entry), entry.publisher, entry.reason, entry.added].join("\t");
            for byte in row.bytes().chain([b'\n']) {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x100_0000_01b3);
            }
        }
        for (host, area) in OPEN_AREAS {
            for byte in host.bytes().chain(area.bytes()).chain([b'\n']) {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x100_0000_01b3);
            }
        }
        assert_eq!(
            (APPROVED_SITES_VERSION, hash),
            ("2026-12-27", 14_399_772_793_457_198_732),
            "approved sites changed: set APPROVED_SITES_VERSION to today and update this pair"
        );
    }
}
