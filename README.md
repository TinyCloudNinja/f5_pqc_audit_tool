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
Columns: Virtual Server, Partition, Virtual IP, Port, Client SSL Profile,
Client TLS Versions, Client Cipher String, Client Cipher Group, Server SSL
Profile(s), Server TLS Versions, Server Cipher String(s), Server Cipher
Group(s), Cert Ref, Certificate Subject, Certificate SAN.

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

- Enumerates the device's partitions (`/mgmt/tm/sys/partition`) and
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
   long-term RSA key is ever compromised, quantum or otherwise.
3. **PQC-hybrid key exchange** — checks whether a hybrid post-quantum key
   exchange group (e.g. `X25519MLKEM768`) is configured. Low weight today
   since most fleets won't have this yet — tracked as a forward-looking
   signal, not a failure.
4. **Certificate key size** — flags RSA keys under 2048 bits (hard trigger)
   and under the 3072-bit CNSA 2.0 transition baseline (lower-weight
   signal).
5. **Certificate signature algorithm** — flags MD5/SHA-1 signatures (hard
   trigger); notes SHA-256+/ECDSA as "strong classical, not yet
   quantum-resistant"; recognizes ML-DSA/SLH-DSA as PQC-ready the moment a
   device reports one.

Scoring model, thresholds, and all classification tables live in
`src/pqc_scoring_config.py` — tune there without touching scorer logic.

## Confirmed against live device output

The field-name/shape assumptions below aren't guesses — they were checked
against real GET responses from a BIG-IP 17.5.1.5 device
(`/mgmt/tm/ltm/profile/client-ssl` and `/mgmt/tm/ltm/profile/server-ssl`),
which caught two real bugs before this was tested against actual devices:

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
- **`certKeyChain` cert references may or may not carry a `.crt` suffix**
  relative to the matching `sys/file/ssl-cert` object's `fullPath` —
  `crypto_inventory.lookup_cert()` tries both forms rather than assuming
  one, and falls back to the profile-level `cert`/`key` fields when
  `certKeyChain` is absent entirely (older TMOS versions / simpler
  configs).

These are locked in as regression tests in `tests/test_pqc_auditor.py` and
`tests/test_ssl_endpoint_inventory.py` using trimmed real payload
fixtures. If you have `/mgmt/tm/sys/file/ssl-cert` output handy, sharing
it would let the `.crt`-suffix assumption above be verified directly
rather than defended against on both sides.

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
  version's `/mgmt/tm/sys/file/ssl-cert` endpoint reports.** Some versions
  omit `keySize`/`signatureAlgorithm` metadata entirely. Because this tool
  is GET-only by design, it does not export/download and parse the PEM to
  fill the gap — profiles with missing metadata are flagged
  `cert_metadata_unknown` for manual verification rather than silently
  passed.
- **PQC-hybrid group names are a manually maintained set**
  (`PQC_HYBRID_GROUPS` in `pqc_scoring_config.py`) since there's no
  standard registry endpoint on BIG-IP to query supported groups from.
  Update it as your TMOS versions add new hybrid groups.
- **Certificate Subject/SAN field names are best-effort.** `ssl_endpoint_inventory.py`
  checks several plausible TMOS field names (`subject`/`commonName`,
  `subjectAlternativeName`/`sanList`/`san`) since the exact key varies by
  version; if none are present the cell reads "Unknown — not reported by
  API" rather than a blank or fabricated value.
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
