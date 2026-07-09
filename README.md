# Vestige

Traces people leave behind, across the live web and its archive.

Vestige is an OSINT tool that pulls identifiers for a domain from both its
current live site and its historical Wayback Machine snapshots, then groups
them for an analyst. Both sources feed the same extraction core, so anything
the tool can find is found in the past and the present alike.

It exists for one situation that comes up constantly in investigations: the
current site has been cleaned up, but the archive still remembers. A scrubbed
contact page, a removed crypto donation footer, a renamed entity or an old team
page: Wayback kept the version that still has the data, and Vestige reads both
the past and the present in one run.

## What it finds

<table>
<tr><th align="left">Kind</th><th align="left">What Vestige pulls out</th></tr>
<tr>
<td>📧 Emails</td>
<td>Addresses with common obfuscation decoded (name at domain dot com, Cloudflare protected, mailto links, full width characters). Free provider addresses are kept, since they are often the real contact.</td>
</tr>
<tr>
<td>☎️ Phone numbers</td>
<td>Parsed and validated with libphonenumber, shown in international format, enriched offline with carrier, line type and region. Template placeholders and part number look alikes are dropped.</td>
</tr>
<tr>
<td>🔗 Social profiles</td>
<td>Twitter/X, Instagram, Facebook, LinkedIn, YouTube, TikTok, VK, OK, Telegram, WhatsApp, GitHub, Reddit and more, shown as full clickable links, with share and post noise filtered out.</td>
</tr>
<tr>
<td>₿ Crypto wallets</td>
<td>BTC, ETH/EVM, TRON, LTC, DOGE, XRP, TON and extended public keys, every hit checksum validated so random hex never slips through.</td>
</tr>
<tr>
<td>📍 Locations</td>
<td>Map coordinates from geo meta tags, Maps embeds and schema.org data, plus labelled postal addresses, rendered as a Maps link.</td>
</tr>
</table>

## How it works

Your domain flows through two sources that share the same extraction core.

The live crawler starts at the domain and walks it with a global best first
frontier: pages that look like contact, team or about pages are fetched first
no matter how deep they sit, while low value pages (tags, categories, search,
feeds) are left for last. It stays on the same site, keeps a polite rate limit,
and also reads robots.txt and sitemap.xml to reach pages the homepage never
links to. You choose how many link hops deep it goes (0 to 10).

The archive engine asks the Internet Archive CDX index which URLs the domain
ever exposed, ranks them by how likely each path is to carry identifiers,
fetches the most promising snapshots under a wall clock budget, and probes a
list of well known contact paths that the index can miss. A snapshot cache
avoids fetching the same capture twice.

Every page from either source, live or archived, is handed to one extraction
step. Before the matchers run, the page is normalised: HTML entities decoded,
obfuscation undone, and known false positive shapes (dates, coordinates, tax
and registration numbers, tracking IDs) blanked out so they are never mistaken
for phone numbers. If the page is a JavaScript app, its hydration payload
(Next.js, Nuxt, Redux, Apollo) is mined in pure Python, so client rendered
emails and links surface without a browser. Each hit is then validated or
normalised: crypto addresses must pass a checksum, phone numbers are parsed
with libphonenumber, social links are canonicalised and stripped of share and
post noise.

The validated hits are grouped by kind, printed as a report, written to a CSV,
and recorded in a tamper evident audit log. Only the target site and
web.archive.org are ever contacted.

## What Vestige adds

Vestige keeps the archive scanning core of kronikier and builds on it:

<table>
<tr><th align="left">Area</th><th align="left">Original kronikier</th><th align="left">Vestige</th></tr>
<tr><td>Where it looks</td><td>The Wayback archive only</td><td>The live site now and the archive, or both side by side</td></tr>
<tr><td>What it finds</td><td>Emails and phones</td><td>Emails, phones, social profiles, crypto wallets and locations</td></tr>
<tr><td>How you run it</td><td>Command line flags</td><td>A guided wizard, or a one command mode</td></tr>
<tr><td>Languages</td><td>English</td><td>English, Русский, Türkçe, interface and scan progress</td></tr>
<tr><td>Modern JS sites</td><td>Plain HTML only</td><td>Reads JavaScript rendered (SPA) content with no browser</td></tr>
<tr><td>While it runs</td><td>Scrolling log lines</td><td>A live dashboard with a progress bar and per category counters</td></tr>
<tr><td>Trust in results</td><td>Raw regex matches</td><td>Validation everywhere: checksums, line type checks, placeholder filtering</td></tr>
<tr><td>Record keeping</td><td>None</td><td>A tamper evident, SHA256 hash chained audit log</td></tr>
</table>

## Sources

<table>
<tr><th align="left">Source</th><th align="left">What it does</th></tr>
<tr>
<td>Current live site</td>
<td>A best first crawl that visits contact, team and about pages first no matter how deep they sit, and leaves low value pages (tags, categories, search, feeds) for last. It reads robots.txt and sitemap.xml too. You choose the depth (0 to 10).</td>
</tr>
<tr>
<td>Wayback archive</td>
<td>Historical snapshots via the Internet Archive CDX and availability APIs, ranked by how likely a URL is to carry identifiers. This is where the tool shines: it recovers what the live site no longer shows.</td>
</tr>
<tr>
<td>Both</td>
<td>Runs the two and reports them side by side, so you can see what changed over time.</td>
</tr>
</table>

## Install

Requires Python 3.10 or newer.

```
pip install .
```

## Quick start

Run with no arguments for a guided wizard. It walks you through four choices:
language, source, categories, then the domain and crawl depth.

```
vestige
```

Vestige then scans the selected sources, prints a categorised report (one
section per identifier kind) and writes a CSV.

## One command mode

Skip the wizard and drive the whole scan in a single command:

```
vestige example.com                       # archive scan
vestige example.com --current-site        # scan the live site now
vestige example.com --both --json         # both sources, JSON to stdout
vestige example.com --depth 2 --lang tr   # depth and language
vestige example.com --categories email,social
```

<table>
<tr><th align="left">Flag</th><th align="left">Meaning</th></tr>
<tr><td><code>--current-site</code></td><td>Scan the current live site</td></tr>
<tr><td><code>--archive-scan</code></td><td>Scan the Wayback archive</td></tr>
<tr><td><code>--both</code></td><td>Scan both sources, side by side</td></tr>
<tr><td><code>--depth N</code></td><td>Live crawl depth, 0 to 10 (default 2)</td></tr>
<tr><td><code>--lang en ru tr</code></td><td>Output language</td></tr>
<tr><td><code>--categories ...</code></td><td>email, phone, social, crypto, geo (default all)</td></tr>
<tr><td><code>--json</code></td><td>Emit JSON to stdout</td></tr>
</table>

Run `vestige --help` for the full, example driven guide.

## Categories

Pick exactly what you want, the rest is skipped.

<table>
<tr><th align="left">Category</th><th align="left">Notes</th></tr>
<tr><td>Emails</td><td>Free provider addresses are kept, since they are often the real business contact.</td></tr>
<tr><td>Phone numbers</td><td>Shown in international format, with template placeholders and part number look alikes dropped.</td></tr>
<tr><td>Social profiles</td><td>Normalised and shown as full links, with share, intent and post noise filtered.</td></tr>
<tr><td>Crypto wallets</td><td>Validation is mandatory, a broken checksum or a typo is rejected.</td></tr>
<tr><td>Locations</td><td>Coordinates and labelled postal addresses, kept conservative to avoid false positives.</td></tr>
</table>

## Languages

The whole interface, and the archive scan progress messages, are available in
English, Русский and Türkçe. Output is UTF8, so Cyrillic and Turkish glyphs
render correctly on any terminal.

## Output

Every run produces three things:

<table>
<tr><th align="left">Output</th><th align="left">Details</th></tr>
<tr><td>Grouped report</td><td>A table on screen, split by source and by category, with a first seen and last seen timeline for archived hits.</td></tr>
<tr><td>CSV file</td><td>UTF8 with BOM so Excel opens it cleanly, one row per value with its source, canonical form, raw forms and source URLs.</td></tr>
<tr><td>Audit log</td><td>A SHA256 hash chain: each entry seals itself and links to the one before it, so any later edit to the file is detectable.</td></tr>
</table>

Only the target site and web.archive.org are contacted; nothing is uploaded
anywhere.

## Credits and license

Vestige began as a fork of [soxoj/kronikier](https://github.com/soxoj/kronikier),
whose archive scanning core it keeps. Full credit to soxoj for the original
idea and the archive scanning engine.

Released under the MIT license.
