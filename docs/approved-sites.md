# Approved sites

The outside-link check (VTD-0088) asks two questions: what does a skill have
the agent do with a link, and is the site one we approved? The approved sites
are the answer to the second one. They live in
[`approved_sites.rs`](../crates/vettd-skill-scanner/src/approved_sites.rs),
compiled into the scanner.

The list is only consulted when a skill **acts** on a link. A skill may cite any
site without needing it here.

| What the skill does | Site not on the list | Site on the list | Host left to be filled in |
|---|---|---|---|
| Tells the agent to follow the page | Medium | No warning | Low |
| Sends data to it | Medium | No warning | Low |
| Runs something downloaded from it | Medium | Low | Low |
| Installs or clones code from it | Low | No warning | No warning |
| Fetches content from it | Low | No warning | No warning |
| Sets it as the proxy or model address for the agent's traffic | Low | No warning | No warning |
| Uses the link in wording the scanner can't place | Low | No warning | No warning |
| Only mentions it | No warning | No warning | No warning |

The third row also sets the level of a script that saves a download and runs it
later (VTD-0126, "Downloaded file is run"), with these differences. The level for
an approved site needs a plain `curl` or `wget` command with one `https` address
written out in it, any variable inside quotes, and nothing that the scanner can
see sending the download or the installer elsewhere, such as a proxy or a mirror
address. Any address the scanner can't work out is medium.
A public IP address in place of a name is critical.

"Host left to be filled in" covers `https://<your-server>/`, addresses and
`.internal` or `.local` names on a private network, and sample addresses in a
cloud provider's zone. It also covers a link with nothing after `https://`. Text
that only talks about `https://` never warns.

A link counts as not on the list where the scanner can't tell where its host
ends.

Names that lead to no outside site never warn: `localhost`, a bare service name
such as `http://db/`, and the names reserved for examples (`example.com`,
`.test`, `.example`, `.invalid`).

License and notice files get one allowance. The pages of the organizations
behind the common licenses (such as `apache.org` and `gnu.org`) count as
approved there, and a fetch or wording the scanner can't place is ignored. A link
the file tells the agent to act on in any other way is judged like any other. Those hosts are in
`LICENSE_BOILERPLATE_HOSTS`, not on this list.

Being on the list says who runs a site. It is not a permission to send data
there, and not a promise that a page is safe.

## Owner

`kmondlane`. The owner approves every change to the list and reads through it at
each scanner release.

## Who belongs on it

An entry must meet all of these:

1. One publisher controls every page the entry covers.
2. The publisher is known, and the address is theirs: it is linked from their
   own site or documentation.
3. A real skill uses it, so the entry saves a wrong warning.

These never qualify, however common they are:

- Places where anyone can publish: package registries, model hubs, shared
  documents, code hosts as a whole, link shorteners.
- A customer's own address in a cloud provider's zone.
- A site because a skill calls it its homepage. A skill cannot approve itself.

Each entry says what it covers:

- `Exact`: every page on that host, and none on its subdomains. Where part of
  the site is open to others, such as a public Q&A, a marketplace or a wiki, that part
  goes in `OPEN_AREAS` and is not covered.
- `Api`: calling a product's API. What an API returns is some account's data, so
  following or running it is judged as if the site were not listed.
- `GitHubOwner`: the files on branches and tags of one account's repositories,
  and its releases. Issues, discussions, pull requests, wikis, attachments and
  bare commit hashes are not covered.
- `TemplatedSuffix`: sample addresses in a zone where customers rent names.
  They are treated as a host left to be filled in.

## Add a site

1. Add one line under its publisher, with the publisher, the reason and today's
   date:

   ```rust
   site(Exact("docs.example.org"), "Example", "documentation", "2026-12-27"),
   ```

2. Set `APPROVED_SITES_VERSION` to today. Run `cargo test`: the test
   `list_version_is_tied_to_the_entries` fails and prints the new pair to paste
   in.
3. Open a pull request that says which skills act on the site and how you
   checked who runs it. The owner approves it.

## Remove a site

Delete its line and update the version the same way. Remove an entry when the
publisher loses or sells the address, opens it to others, or no one can say why
it is there.

A change takes effect when a scanner release that holds it is deployed and
skills are scanned again. Every result names the list version it was judged
against.
