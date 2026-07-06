# F5 BIG-IP Post-Quantum Cryptography (PQC) Readiness Auditor

A Python CLI application that connects to an F5 BIG-IP device via the
iControl REST API and performs a **read-only** audit of TLS configuration
(client-ssl and server-ssl profiles, cipher configuration, and certificate
metadata) against post-quantum-readiness criteria, producing a per-profile
Posture Score and an executive-facing **HTML report**.

> **Read-Only Guarantee** — This tool issues GET requests only. It never
> creates, modifies, deletes, or applies any configuration on the BIG-IP
> device.

This project was scaffolded from the connection/auth/reporting patterns of
a sibling tool, [`f5_aWAF_Policy_Audit`](../f5_aWAF_Policy_Audit) (an F5
ASM/AWAF policy compliance auditor) — the iControl REST client, retry/token
handling, and the HTML dashboard's visual language (dark navy header,
sidebar nav with swap-in detail panels, tier badges/pills, `table.results`/
`table.findings` styling) are carried over from that tool so reports from
both read as one family. Everything crypto-specific
(`crypto_inventory.py`, `ssl_endpoint_inventory.py`, `pqc_scoring_config.py`,
`pqc_auditor.py`, `html_report.py`) is new.

---

## Primary report: HTML executive dashboard

`--report-format html` (the default) writes a single self-contained HTML
file to `<output_dir>/reports/`. It leads with the **TLS/SSL Endpoint
Inventory** — the table an executive/leadership reviewer actually needs:
every virtual server that terminates or re-encrypts TLS, and what's
serving it.

A single BIG-IP virtual server can carry **multiple client-ssl profiles**
(SNI — several certs/keys served by one VS) and **multiple server-ssl
profiles** (re-encryption to different backend pools); the table expands
that into one row per (virtual server, client-ssl profile, certificate)
combination rather than collapsing a multi-cert VS into one ambiguous row.
Columns: Status, Virtual Server, Partition, Virtual IP, Port, Client SSL
Profile, Client TLS Versions, Client Cipher String, Client Cipher Group,
Client PQC Status, Server SSL Profile(s), Server TLS Versions, Server
Cipher String(s), Server Cipher Group(s), Server PQC Status, Cert Ref,
Certificate Subject, Certificate SAN, Cert Expiration, Days Remaining.

**The leading Status column is a colored compliance ball** (🔴/🟠/🟡/🟢),
joined from the same `PQCResult` the per-profile detail view and PQC
Posture Summary use — not re-derived separately — so it always agrees
with that profile's actual computed tier: 🔴 Vulnerable — Review Now,
🟠 Classical Hygiene Gaps, 🟡 Classically Hardened (no PQC yet), 🟢
PQC-Hybrid Ready. It reflects the row's client-ssl profile (the TLS
termination point most reviewers care about), or the server-ssl profile
for a server-ssl-only row (internal re-encryption path with no
client-side termination). The whole row is also lightly tinted to match,
so a reviewer can scan the full table for red/amber rows without reading
every cell. A ball reads gray/"Not scored" only if the report was built
by calling `build_ssl_endpoint_rows()` without the corresponding
`audit_device()` results — the CLI (`src/main.py`) always supplies both.

**Cipher String and Cipher Group are reported separately, for both
client-ssl and server-ssl**, rather than only whichever one is "active".
TMOS treats them as mutually exclusive in effect (whichever is actually
configured governs; the unused one reads the literal string `"none"`),
but an audit should show both raw settings so a reviewer can see, e.g.,
that a profile relies on a custom Cipher Group named `/Common/PQC` while
its Cipher String is unset — not just a single resolved value.

**Enabled TLS/SSL versions are reported as a positive list** (e.g.
`TLSv1.2, TLSv1.3`) for both sides of the connection, not just a
legacy-protocol yes/no flag — useful for spotting e.g. a server-ssl
profile that has never had its protocol versions restricted at all.

Every row has a **Copy row** button, and the table toolbar has a
**Copy table** button — both copy tab-separated values to the clipboard,
which pastes directly into Excel/Google Sheets as columns (or can be
saved as a `.csv`). Copy uses `navigator.clipboard` where available and
falls back to a hidden-textarea `execCommand('copy')` so it still works
when the report is opened straight from disk (`file://`), where the
Clipboard API's secure-context requirement would otherwise silently fail.
A filter box above the table does client-side substring filtering (VS
name, IP, cert subject/SAN, etc.) without needing a server.

Below the endpoint table: a PQC posture summary (tier counts) and a
per-SSL-profile detail view (sidebar nav — same interaction pattern as
the WAF tool's dashboard) with protocol/cipher findings, certificate
findings, and remediation per profile.

### Partition coverage

Virtual servers, certificates/keys, and client-ssl/server-ssl profiles are
commonly configured in partitions other than `/Common`. A plain iControl
REST collection GET (no partition scoping in the URL) already returns
objects across every partition the authenticated account can see — TMOS
does not restrict collection GETs to a "current partition" the way the
`tmsh` shell prompt does — so this is covered by default with no extra
flags. On top of that, every run:

- Enumerates the device's partitions (`/mgmt/tm/auth/partition`) and
  records exactly which ones were in scope — shown in the report's Run
  Info panel.
- Cross-checks which partitions actually turned up SSL-related objects
  and surfaces a banner (HTML) / note (Markdown) listing any partition
  that came back empty, since that can also mean the account's
  **Partition Access** role is scoped to less than "All Partitions" —
  worth confirming rather than silently under-reporting the fleet.
- Accepts `--partitions Common,AppA` (or `audit.partitions` in
  `config.yaml`) to **restrict** scope to an allowlist when you only want
  a subset audited — mirroring the sibling WAF tool's `partitions` filter.
  You do not need this flag to *reach* non-Common partitions; it only
  narrows scope.

A Markdown report (`--report-format markdown` or `both`) is still
available as a secondary, terminal-friendly/diffable format — useful for
CI logs or PR comments — and includes the same endpoint inventory as a
plain table.

## What it checks

For every `client-ssl` and `server-ssl` profile on the device:

1. **Protocol version** — flags SSLv3/TLS 1.0/TLS 1.1 as enabled (hard
   trigger; these predate PFS-only enforcement and have known practical
   attacks).
2. **Cipher forward secrecy** — flags cipher suites/rules using static RSA
   key exchange (no ECDHE/DHE). This is the primary
   **"harvest now, decrypt later"** exposure: traffic recorded today under
   a non-PFS suite can be decrypted retroactively if the server's
   long-term RSA key is ever compromised, quantum or otherwise. A Cipher
   String of literal `"DEFAULT"` is expanded to the concrete suite list
   for TMOS 17.x/21.x (F5 KB K000134647, gated on the device's actual
   version — see below) instead of being reported as unresolvable; that
   bundle mixes forward-secret and non-forward-secret suites, so most
   unmodified `DEFAULT` profiles will correctly evaluate as "mixed".
3. **PQC-hybrid key exchange** — per F5's PQC configuration guidance
   (K000161408 | K000149577 | K000157923), PQC is never configured via a
   traditional cipher string — it's configured exclusively through a
   **Cipher Rule's `dh-groups`** (e.g. `X25519:X25519MLKEM768`), referenced
   by a **Cipher Group**, in turn assigned to a profile's `cipherGroup`.
   This tool resolves that whole chain (profile → cipher group → cipher
   rule) rather than looking for hybrid group names in the cipher string.
   A hybrid group being *configured* isn't enough to call a profile
   "PQC enabled": PQC requires **TLS 1.3** (incompatible with any earlier
   protocol version), so a profile is only `pqc_hybrid_active` when a
   hybrid group is present **and** TLS 1.3 is enabled — a profile with the
   right cipher group but TLS 1.3 disabled is flagged as configured-but-
   inactive, not counted as ready. `X25519MLKEM768` (NIST FIPS 203 / ML-KEM,
   17.5.1+) is the recommended group; `X25519KYBER768` (pre-standard,
   17.5.0+) is flagged as deprecated. This tool also checks for the known
   **DH-group ordering bug** (K000161411 / Bug ID 2064505): placing the
   hybrid group *before* the classic group in `dh-groups` (e.g.
   `X25519MLKEM768:X25519`, or `X25519MLKEM768:DEFAULT`) breaks TLS 1.2
   handshakes on TMOS versions prior to 21.x when TLS 1.2 is still enabled
   — flagged as a hard trigger in that case. Reaching the top
   (`PQC_READY`) tier requires `pqc_hybrid_active`; classical hygiene alone
   cannot reach it.
4. **Certificate key size** — flags RSA keys under 2048 bits (hard trigger)
   and under the 3072-bit CNSA 2.0 transition baseline (lower-weight
   signal). Sourced from the dedicated `sys/crypto/key` object (more
   authoritative than a cert's own redundant copy — see below).
5. **Certificate signature algorithm** — flags MD5/SHA-1 signatures (hard
   trigger); notes SHA-256+/ECDSA as "strong classical, not yet
   quantum-resistant"; recognizes ML-DSA/SLH-DSA as PQC-ready the moment a
   device reports one. **In practice this is usually `unknown`** — see
   "Confirmed against live device output" below.
6. **Certificate expiration** — reports the expiration date and days
   remaining for every certificate; flags an already-expired certificate
   as a hard trigger, one expiring within 30 days as a moderate finding,
   and — as a low-weight, forward-looking signal — a certificate with more
   than 398 days (the current CA/Browser Forum max for public certs)
   remaining validity, framed around PQC-transition crypto-agility: CA
   guidance is expected to keep shortening maximum validity, and a fleet
   accustomed to long-lived certs will have more/harder rotations to do
   whenever that shift lands. This is about **remaining** validity only —
   see the note on original issued-for duration below.

Scoring model, thresholds, and all classification tables live in
`src/pqc_scoring_config.py` — tune there without touching scorer logic.

## Confirmed against live device output

The field-name/shape assumptions below aren't guesses — they were checked
against real GET responses from a BIG-IP 17.5.1.5 device, which caught
real bugs before this was tested against actual devices:

- **Protocol options live under `tmOptions`, not `options`.** It's a
  tmsh-style curly-brace *string* (`"{ dont-insert-empty-fragments
  no-sslv3 no-tlsv1 no-tlsv1.1 }"`), not a JSON array. A plain JSON
  `options` array is still accepted as a fallback for other TMOS
  versions/endpoints, but every profile on a real 17.5.1.5 device was
  reporting `protocol_detection: unknown` before this fix — `tmOptions` is
  the shape that actually matters.
- **TMOS represents an unset optional reference as the literal string
  `"none"`**, not JSON `null` — seen on `cert`, `key`, `cipherGroup`,
  `chain`, `caFile`, and most other optional string fields. A plain
  truthy check on these fields is wrong in Python (`"none"` is truthy);
  `utils.tmos_is_unset()` centralizes the correct check and is used
  everywhere these fields are read (e.g. a server-ssl profile with
  `cipherGroup: "none"` was previously mislabeled as using a cipher group
  literally named "none" instead of falling through to its real `ciphers`
  value).
- **Certificate/key metadata lives at `/mgmt/tm/sys/crypto/cert` and
  `/mgmt/tm/sys/crypto/key`** — two separate objects, not the single
  `/mgmt/tm/sys/file/ssl-cert` object this tool originally assumed. The
  cert object carries `commonName`/`organization`/`ou`/`state`/`country`/
  `emailAddress` (composed into a Subject DN — there's no single
  pre-composed "subject" string), `subjectAlternativeName`, and
  `expiration`, plus a redundant key-size/type copy under `apiRawValues`;
  the key object (`keySize`/`keyType`/`securityType`) is the more
  authoritative source since a cert's `cert`/`key` certKeyChain references
  can point at differently-named objects. Confirmed: `certKeyChain`
  references match these objects' `fullPath` **exactly**, with no
  `.crt`/`.key` suffix (unlike `sys/file/ssl-cert`, which does use one) —
  `crypto_inventory.lookup_cert()`/`lookup_key()` still try the suffixed
  form defensively, but it wasn't needed on the confirmed device.
- **`sys/crypto/cert` does not expose a signature algorithm field.** On a
  confirmed live device, signature classification is `unknown` for every
  certificate — this is expected behavior on that endpoint, not a bug.
  The classifier still checks a couple of alternate field names in case
  another TMOS version/endpoint exposes one.
- **`sys/crypto/cert` exposes `expiration` (notAfter) but no notBefore
  field at all.** Remaining validity (days until expiration) is fully
  computable and reported precisely; the certificate's *original
  issued-for duration* (notAfter − notBefore) is not derivable from this
  endpoint and is not reported — reporting a guessed value would violate
  this tool's "don't fabricate confidence" principle. If your device
  exposes notBefore some other way, that would let a future version
  report true issuance duration rather than only remaining validity.
- **Partition enumeration lives at `/mgmt/tm/auth/partition`, not
  `/mgmt/tm/sys/partition`** as originally assumed — confirmed via a live
  GET response listing `AWS` and `Common` partitions. That object's own
  `fullPath` is the bare partition name with no leading slash (e.g.
  `"AWS"`, not `"/AWS"`) — doesn't affect `discover_partitions()` (reads
  `name`, not `fullPath`) but is worth knowing if this module's partition
  handling is extended further.
- **`ciphers: "DEFAULT"` is resolved to a concrete cipher list for TMOS
  17.x/21.x** (`pqc_scoring_config.DEFAULT_CIPHER_BUNDLE`), sourced from
  F5 KB K000134647 ("SSL ciphers used in the default SSL profiles
  (17.x)"). The substitution is gated on the profile's own TMOS version —
  parsed from the `?ver=X.Y.Z` query parameter every object's `selfLink`
  carries (confirmed present on client-ssl/server-ssl profiles, certs,
  keys, and partitions) — so it's never silently applied to a device
  running a version with a genuinely different DEFAULT list. On any other/
  undetectable version, `"DEFAULT"` still reports `cipher_evaluation:
  unknown` rather than assuming the 17.x/21.x bundle applies. When the
  substitution *is* used, the report says so explicitly (in the
  per-profile detail view) so a reviewer knows the forward-secrecy finding
  came from a resolved bundle, not the device's literally-configured
  suite list — and to re-verify with `tmm --clientciphers DEFAULT` if the
  device is on a hotfix level where that list has changed.

- **`/mgmt/tm/ltm/cipher/rule` uses `cipher`, `dhGroups`, and
  `signatureAlgorithms`** — all three confirmed via a live capture (e.g.
  `/Common/PQC` returning `"dhGroups": "X25519MLKEM768:DEFAULT"`). Two
  real-data nuances this caught:
  - **A cipher group's `allow` list entries carry a bare `name` + their own
    `partition` field, never a `fullPath`.** Resolving them against the
    fullPath-keyed cipher-rule index requires building the fullPath from
    those two fields first (`_classify_cipher_group` in
    `src/pqc_auditor.py`) — a naive lookup on the bare name would silently
    never match and PQC detection would never fire.
  - **`dh-groups` can legitimately use the literal token `DEFAULT`** to
    stand in for the classic group side (confirmed on the real `/Common/PQC`
    rule) — `CLASSIC_DH_GROUP_NAMES` recognizes `"default"` (and the
    no-hyphen real names `p256`/`p384`/`p521`) as classic-equivalent for
    DH-order-bug detection.
- **Stock TMOS cipher rules use category/macro keywords in `cipher`, not
  literal suite names** — confirmed via live `f5-aes` (`"AES-GCM:AES"`),
  `f5-ecc` (`"ECDHE:ECDHE_ECDSA"`), `f5-cc-stip` (`"CC_STIP"`), and
  `f5-fips` (`"fips"`) rules. These are category tokens, not per-suite
  names, so per-suite forward-secrecy prefix matching can't reliably apply
  to them — `_classify_cipher_string` recognizes these keywords and
  reports `"unknown"` rather than misreading a bare `"ECDHE"` token as a
  non-forward-secret literal suite.

These are locked in as regression tests in `tests/test_pqc_auditor.py`,
`tests/test_crypto_inventory.py`, and `tests/test_ssl_endpoint_inventory.py`
using trimmed real payload fixtures (including the exact cert/key/partition/
cipher-rule/cipher-group JSON captured from a live device).

## Known limitations (read before relying on this for compliance sign-off)

- **Cipher string macros aren't resolved.** TMOS cipher strings like
  `DEFAULT` or `!SSLv3:ECDHE+AES-GCM` are TMOS's own macro language; this
  tool does not reimplement TMOS's cipher resolver, so profiles using
  macros are reported as `cipher_evaluation: unknown` rather than guessed.
  Explicit `:`-joined cipher suite lists are fully evaluated.
- **Cipher group resolution is best-effort.** TMOS cipher groups
  (TMOS 13+) compose via nested allow/exclude/require references; this
  scaffold inspects direct rule-name references only and does not walk
  nested groups. Extend `_classify_cipher_group` in `src/pqc_auditor.py`
  if your fleet uses deeply nested custom cipher groups.
- **Certificate key size / signature algorithm depend on what your TMOS
  version's `sys/crypto/cert`/`sys/crypto/key` endpoints report.** A
  confirmed live device omits signature algorithm entirely; other versions
  may differ. Because this tool is GET-only by design, it does not
  export/download and parse the PEM to fill the gap — profiles with
  missing metadata are flagged `cert_metadata_unknown` for manual
  verification rather than silently passed.
- **Certificate issued-for duration isn't reported, only remaining
  validity.** `sys/crypto/cert` has no notBefore field — see "Confirmed
  against live device output" above.
- **PQC-hybrid group names are a manually maintained set**
  (`PQC_HYBRID_GROUPS` in `pqc_scoring_config.py`) since there's no
  standard registry endpoint on BIG-IP to query supported groups from.
  Update it as your TMOS versions add new hybrid groups.
- **Certificate Subject/SAN composition is best-effort across TMOS
  versions.** `crypto_inventory.compose_cert_subject()`/`extract_cert_san()`
  build the Subject DN from `commonName`/`organization`/`ou`/`state`/
  `country`/`emailAddress` (the confirmed live-device shape) with a
  fallback to a single `subject` field for other versions, and check
  `subjectAlternativeName`/`sanList`/`san`/`alternateNames` for SAN; if
  none are present the cell reads "Unknown — not reported by API" rather
  than a blank or fabricated value.
- **Virtual server destination parsing is best-effort for named virtual
  addresses.** IPv4, IPv6 (BIG-IP's `.`-before-port convention), and
  route-domain (`%id`) destinations are parsed correctly; a destination
  that references a named virtual-address object (rather than a literal
  IP) is shown as-is rather than resolved to its underlying IP.

None of these are silent — every "can't determine" case surfaces in the
report as `unknown` rather than being scored as pass or fail.

## Prerequisites

| Requirement | Details |
|-------------|---------|
| Python | 3.10 or later |
| BIG-IP credentials | Account with read access to LTM SSL profiles and `sys crypto`/`sys file ssl-cert` objects |
| Network access | HTTPS (port 443) to the BIG-IP management interface |

## Installation

```bash
cd f5_pqc_audit_tool
pip install -r requirements.txt
cp config.yaml.example config.yaml
# edit config.yaml with your device host/username
```

## Quick Start

```bash
export BIGIP_PASS='...'
python -m src.main --host 10.1.1.4 --username admin
```

Or with a config file only:

```bash
python -m src.main --config config.yaml
```

Report is written to `<output_dir>/reports/`; the run log to `<output_dir>`
directly (default `output_dir` is `../f5_pqc_audit_output`).

### CLI flags

| Flag | Description |
|------|-------------|
| `--host` | BIG-IP management IP/hostname |
| `--username` | BIG-IP username |
| `--password` | Password (prefer `BIGIP_PASS` env var or the interactive prompt) |
| `--verify-ssl` / `--no-verify-ssl` | Enforce/skip TLS verification to the device itself |
| `--output-dir` | Report/log output directory |
| `--report-format` | `html` (default) \| `markdown` \| `both` |
| `--pass-threshold` | Score lower bound for the PQC-Ready tier (default 85) |
| `--fail-on-tier` | Exit non-zero if any profile is at or below this tier |
| `--no-vs-lookup` | Skip virtual-server cross-reference **and** the TLS/SSL endpoint inventory table (faster) |
| `--partitions` | Comma-separated partition allowlist (e.g. `Common,AppA`); default is every partition the account can see |
| `-v` / `--verbose` | Debug logging |

## Roadmap ideas

- Extend discovery to IPsec/IKE peers (`/mgmt/tm/net/ipsec/ike-peer`) for
  VPN crypto posture, not just TLS.
- Recursive cipher-group graph resolution.
- Optional PEM parsing via the `cryptography` package for devices that
  don't expose `keySize`/`signatureAlgorithm` — would need a
  non-GET export step and an explicit opt-in flag to preserve the
  read-only-by-default guarantee.
- Historical trend tracking (PQC-hybrid adoption % over time), mirroring
  the sibling tool's Git-backed policy-state repo pattern.

## References

- NIST SP 1800-38, *Migration to Post-Quantum Cryptography*
- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)
- NSA CNSA 2.0 algorithm/timeline guidance
- F5 KB K000161408, K000149577, K000157923 — Enabling Post-Quantum
  Cryptography (PQC) on BIG-IP (Cipher Rule → Cipher Group → profile
  workflow, minimum TMOS versions, TLS 1.3 requirement)
- F5 KB K000161411 / Bug ID 2064505 — dh-groups ordering bug (hybrid group
  before classic group breaks TLS 1.2 handshakes on TMOS < 21.x)
- F5 KB K000134647 — SSL ciphers used in the default SSL profiles (17.x)
