# F5 BIG-IP Post-Quantum Cryptography (PQC) Readiness Auditor

A Python CLI application that connects to an F5 BIG-IP device via the
iControl REST API and performs a **read-only** audit of TLS configuration
(client-ssl and server-ssl profiles, cipher configuration, and certificate
metadata) against post-quantum-readiness criteria, producing a per-profile
Posture Score and a Markdown report.

> **Read-Only Guarantee** — This tool issues GET requests only. It never
> creates, modifies, deletes, or applies any configuration on the BIG-IP
> device.

This project was scaffolded from the connection/auth/reporting patterns of
a sibling tool, [`f5_aWAF_Policy_Audit`](../f5_aWAF_Policy_Audit) (an F5
ASM/AWAF policy compliance auditor) — the iControl REST client, retry/token
handling, and Markdown report structure are carried over largely as-is;
everything crypto-specific (`crypto_inventory.py`, `pqc_scoring_config.py`,
`pqc_auditor.py`) is new.

---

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

Report and log are written to `audit.output_dir` (default
`../f5_pqc_audit_output`).

### CLI flags

| Flag | Description |
|------|-------------|
| `--host` | BIG-IP management IP/hostname |
| `--username` | BIG-IP username |
| `--password` | Password (prefer `BIGIP_PASS` env var or the interactive prompt) |
| `--verify-ssl` / `--no-verify-ssl` | Enforce/skip TLS verification to the device itself |
| `--output-dir` | Report/log output directory |
| `--pass-threshold` | Score lower bound for the PQC-Ready tier (default 85) |
| `--fail-on-tier` | Exit non-zero if any profile is at or below this tier |
| `--no-vs-lookup` | Skip virtual-server cross-reference (faster) |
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
