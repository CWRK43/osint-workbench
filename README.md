
<div align="center">

# ◆ OSINT Workbench

<p><strong>Local-first OSINT investigation workbench — case graph, evidence vault, transparent confidence scoring.</strong></p>

<p><code>Local-first PWA</code> <code>Installable · offline app shell</code> <code>EN / فارسی · real RTL</code> <code>MIT</code></p>

<p>🌐 <a href="https://cwrk43.github.io/osint-workbench/"><strong>Live app</strong></a> · <a href="https://cwrk43.github.io/">All tools &amp; guides</a> · <a href="README.fa.md">فارسی</a></p>

</div>

---


A local-first OSINT investigation workbench: case graph, evidence vault, and
transparent confidence scoring, and lawful public-source pivot modules.
Installable PWA, bilingual English/Persian with real RTL layout.

## What it does

- **Cases**: each investigation starts from a written research question and an
  authorized target/scope, with open/paused/closed status.
- **Entities & links**: person, username, email, domain, IP, organization, URL;
  links carry a relation, a source, and weighted confidence signals.
- **Confidence engine**: log-odds scoring with a skeptical prior. Every score
  shows its reasons and weights; a single weak signal (same username) can
  never look like proof, and the score is capped below certainty.
- **Evidence vault**: each item records source URL, UTC capture time, capture
  method, observation, interpretation, and an explicit limitation ("what it
  does not prove"), sealed with a SHA-256 integrity hash you can re-verify.
- **Graph**: interactive SVG link graph; edge colour shows link confidence.
- **Export/import**: case JSON with hostile-input validation (size/count caps,
  schema checks, hash re-verification). A rejected import never touches
  existing data. Printable report with per-claim confidence.

## Rules of use

Public sources and authorized targets only. Never bypass logins, use leaked
private data, or identify faces. A confidence score is an analyst aid, not
proof: matching usernames, avatars or names do not prove two accounts belong
to the same person.

## Pivot modules (public sources only)

Findings (except the password check, which is never stored) enter the case
as hashed evidence with source, UTC capture time,
confidence signals and an explicit limitation — never as raw lists or proof.

- **Username**: public profile links for major sites plus a browser fetch
  check classified honestly as candidate / not found / unknown (CORS, rate
  limits and soft-404s mean a responding page is only a lead).
- **Domain**: DNS over HTTPS (A/AAAA/MX/TXT/NS), RDAP registration data, and
  subdomains from crt.sh certificate transparency.
- **Email**: structure validation, MX lookup for the domain, and public
  Gravatar presence by email hash. No mailbox probing, no password-reset
  probing, no leaked private data.
- **Password breach check**: Have I Been Pwned Pwned Passwords via
  k-anonymity — only the first 5 characters of the SHA-1 hash leave the
  device; the password is never sent in full and never stored.
- **Image/file metadata**: local EXIF (including an explicit GPS warning) and
  PNG text parsing plus SHA-256 file hash, entirely in the browser with no
  upload.

## Limits, honestly

- Data lives only in this browser's localStorage: not encrypted, not synced,
  and the browser may clear it. Export JSON as your backup. Note that
  localStorage is per-origin, so other tools on the same origin could
  technically read it.
- The hash is an internal-consistency checksum: it detects edits only if you
  compare it against a copy kept independently, since anyone can recompute a
  hash after editing. It does not prove the observation itself was true, and
  it is not a formal chain of custody or a signature.
- Confidence weights are transparent heuristics, not calibrated probabilities.
- The install manifest name is static and does not follow the in-app language.
- Pivot queries go from your browser to the public services named above, so
  those services see the query and your IP address. Case data itself stays
  local unless you export it.
- Username checks are limited by CORS and soft-404 behaviour; "unknown" is a
  common and honest result. Verify every candidate manually.
- Offline mode covers the app shell and your saved cases; live pivots need a
  connection.

## Develop

No build step. Open `index.html` or serve the folder. Tests: `node tests/logic.test.js`.

MIT license.
