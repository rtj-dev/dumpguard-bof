# DumpGuard BOF

A Beacon Object File (BOF) for credential extraction and Kerberos ticket
minting on Credential Guard-enabled Windows hosts. It never touches LSASS:
everything goes through the Remote Credential Guard (RCG) protocol and the
CredIso trustlet channel.

## Disclaimer

This is a dual-use security research tool, released for education and
authorised security testing only. Run it exclusively on systems you own or
hold explicit authorisation to assess. You are solely responsible for compliance with all applicable
laws.

This is a research build: it has been validated in a small lab environment
against specific Windows and KDC versions, and has not been rigorously
tested across the full matrix of supported platforms and configurations.
It is provided as-is, without warranty of any kind (see LICENSE). The
authors and contributors accept no liability for damage or misuse.

This project was vibed into existence with AI assistance, I am not an experienced BOF developer — but it's been validated end-to-end in a lab environment, so it works; just review and test it yourself before you rely on it.

## Credit

- Original research and the C# tool: **[@bytewreck](https://x.com/bytewreck)
  (Valdemar Carøe, SpecterOps)** — [bytewreck/DumpGuard](https://github.com/bytewreck/DumpGuard),
  write-up: [Catching Credential Guard Off Guard](https://specterops.io/blog/2025/10/23/catching-credential-guard-off-guard/)
- Original BOF port: **[0xedh/dumpguard_bof](https://github.com/0xedh/dumpguard_bof)**
  (self-mode NTLMv1 only)

This tree extends the port to the full mode set: `all`/`luid:` identity
targeting, NetNTLMv2, kerbtgs ticket minting, triage, in-place machine
account management, AES key authentication, and a production build profile.

## How it works (short version)

The BOF impersonates a CredSSP/RDP server locally, lets Windows SSPI run a
full Kerberos + CredSSP authentication against it, and receives the caller's
credentials wrapped as `TSRemoteGuardCreds`. It then asks the LSA TSSSP
package to compute an NTLM response for a chosen challenge (dump modes), or
drives the CredIso Kerberos interface to mint a service ticket (kerbtgs).
Credential Guard stays intact; the technique uses the interface CG itself
must expose to function. For the deep dive, read the SpecterOps post above.

## Features

- **NTLMv1 dump** (default): hashcat-ready NTLMv1 line (mode 5500) for the
  current identity, every targeted identity (`all`), or one logon session
  (`luid:0x...`). Works with Credential Guard enabled; no privileges needed
  for your own session.
- **`ntlmv2`**: NetNTLMv2 response (hashcat mode 5600) instead.
- **`rainbow`**: fixed `1122334455667788` challenge for crack.sh-compatible
  NTLMv1.
- **`kerbtgs tgs:<svc/host>`**: mints a service ticket for an arbitrary SPN
  as the targeted identity, printed as base64 kirbi (Rubeus `ptt` /
  `kerberos_ticket_use`). One mint per target account; rewrite the sname
  offline (tgssub-style) for other service classes.
- **`dumpguard-triage`**: logon sessions and Kerberos ticket caches, no
  credentials needed — recon for `luid:` targeting.
- **`dumpguard-addcomputer` / `dumpguard-removecomputer`**: create or delete
  the SPN-enabled machine account in place over LDAPS with the beacon's
  current token (no credentials, no SOCKS).
- **`aes128:<32hex>` / `aes256:<64hex>`**: authenticate with the account's
  precomputed AES key instead of its plaintext password.


No privileges are needed to dump the current identity; other sessions require
SYSTEM (foreign token DACLs grant Administrators query-only, so `all`
rejects non-SYSTEM outright). x64 only.

## Requirements

- Domain-joined Windows target; x64 Cobalt Strike or Havoc beacon.
- Credentials (or an AES key) for an SPN-enabled account you control. This
  account only authenticates the local CredSSP session — the dumped/minted
  identity always follows the beacon's token. See "The CredSSP account"
  below.

## Tested on

Validated end to end (dump, `ntlmv2`, `kerbtgs`, triage, add/removecomputer)
in a lab environment:

- Windows 11 25H2 workstation, Credential Guard enabled, Microsoft Defender
  for Endpoint (Plan 2) with MAPS/cloud-delivered protection disabled
- Windows Server 2025 domain controller / KDC with the Microsoft Defender
  for Identity (MDI) sensor v3

All modes produced zero out-of-box alerts in this configuration — see the
OPSEC section below for what that does and does not mean.

## Building

MinGW cross-compile (`x86_64-w64-mingw32-gcc`):

```bash
make          # -> build/dumpguard.x64.o
```

The prebuilt object in `build/` is the prod build: all debug
instrumentation (verbose tracing, hexdump helpers, experiment knobs) is
compiled out. Run `make` yourself and diff the result against the shipped
object if you want to verify it.

## Usage

### Cobalt Strike

Load `dumpguard.cna`; it loads `build/dumpguard.x64.o` next to the script.

```
dumpguard [domain] <username> <password> [spn] [keywords]
dumpguard-triage
dumpguard-addcomputer [name] [domain] [ldap] [dc:<host>]
dumpguard-removecomputer <name> [domain] [ldap] [dc:<host>]
```

The domain defaults to the current token's DNS domain.

### Havoc (Not tested directly)

`inline-execute` consumes one token before the BOF sees the buffer, so pass a
dummy first argument:

```
inline-execute /path/to/dumpguard.x64.o x <domain> <username> <password> [spn] [keywords]
```

### Keywords (any position)

| Keyword | Effect |
|---|---|
| `all` | Dump every unique domain identity via process-token impersonation (SYSTEM only) |
| `luid:0x...` | Dump one logon session (LUIDs from `dumpguard-triage`; foreign sessions need SYSTEM) |
| `ntlmv2` | NetNTLMv2 output instead of NTLMv1 |
| `rainbow` | Fixed crack.sh-compatible NTLMv1 challenge |
| `kerbtgs tgs:<svc/host>` `[tgsdomain:<d>]` | Mint a service ticket for the SPN |
| `aes128:<32hex>` / `aes256:<64hex>` | Authenticate with the account's AES key (drops the password positional) |
| `kdc:<host>` | KDC override (default: DC locator, then LOGONSERVER) |
| `legacyasreq` | Minimal legacy AS-REQ shape for A/B detection testing |

### Examples

```
# your own identity, no elevation needed
dumpguard CORP.LOCAL EVIL_COMP$ <pass>

# every session on the box (SYSTEM beacon)
dumpguard CORP.LOCAL EVIL_COMP$ <pass> all

# one session picked from triage, straight to a cifs ticket
dumpguard-triage
dumpguard CORP.LOCAL EVIL_COMP$ <pass> luid:0xF971057 kerbtgs tgs:cifs/dc01.corp.local

# with a DCSync'd AES256 key instead of the password
dumpguard CORP.LOCAL EVIL_COMP$ aes256:<64hex>
```

### Sample output

Create a disposable machine account in place over LDAPS (no creds, no SOCKS):

```
beacon> dumpguard-addcomputer
[DGB] addcomputer: target DC: ldaps://dc01.corp.local:636
[DGB] addcomputer: using transport: LDAPS (636)
[DGB] machine account created:
[DGB]   name      XQ7KZT2MWP9$
[DGB]   password  3vN7qRwKzXc2Hb9GpTs4
[DGB]   domain    CORP.LOCAL
[DGB]   dn        CN=XQ7KZT2MWP9,CN=Computers,DC=corp,DC=local
[DGB] paste-ready dumpguard command:
[DGB]   dumpguard CORP.LOCAL XQ7KZT2MWP9$ 3vN7qRwKzXc2Hb9GpTs4 host/XQ7KZT2MWP9.CORP.LOCAL
```

Self dump of the beacon's identity (hashcat mode 5500, works with
Credential Guard enabled):

```
beacon> dumpguard CORP.LOCAL XQ7KZT2MWP9$ 3vN7qRwKzXc2Hb9GpTs4 host/XQ7KZT2MWP9.CORP.LOCAL
[DGB] NTLMv1: CORP.LOCAL\jdoe::WS-01::4A8C3F91D2B7E6059C1A4B8D3F7E2A60B5C4D3E2F1A09687:9D3C7B2A1F4E8D6C
```

## The CredSSP account

The account you pass only authenticates the local CredSSP session; it is not
the identity being dumped or minted. Ways to get one, best first:

1. **`dumpguard-addcomputer`** — create a disposable machine account over
   LDAPS with the beacon's current token. Full AES; nothing existing touched.
2. **Password reset of a machine account you control** (GenericAll /
   Reset-Password).
3. **A user with an SPN you control** — works, but its AS-REQ is
   kerberoast-shaped, which is exactly what detection stacks watch for.
4. **Key material**: `aes256:` / `aes128:` use the account's precomputed AES
   key. There is deliberately no NT-hash/RC4 path: RC4 Kerberos is refused by
   default on patched DCs (CVE-2026-20833 enforcement) and is an instant
   detection wherever it is still allowed. Testing against current KDCs
   confirmed this, so it is not included.

## OPSEC — read this before running it

This tool is **not** stealthy by default, and no build of it is
"undetectable". What you need to know:

- **The loudest signal is inherent to the technique**: a Remote Credential
  Guard delegation *to a workstation*, which produces a
  `TSRemoteGuardCreds` package on a host that has no business receiving one.
  SpecterOps' post above documents detection ideas; assume a mature shop
  alerts on this.
- **`all` is a sweep**: it opens the process token of every process on the
  box (hard-skipping lsass-class processes before any open, since merely
  opening lsass trips the ASR credential-theft rule). Self-mode, or `luid:`
  against a known session, is the quiet option.
- **Kerberos noise**: one AS-REQ per identity (plus one TGS-REQ for
  kerbtgs). Requests are native-shaped (canonicalise kdc-options, native
  etype lists, real ticket end times, TCP retry on
  `KRB_ERR_RESPONSE_TOO_BIG`), and `legacyasreq` exists to A/B the request
  shape against your detection stack.
- **`addcomputer` writes to the DC** over LDAPS (4741/4738);
  `removecomputer` leaves the standard tombstone and 4743/4741 delete
  events.
- What it avoids by design: no LSASS contact (the sweep hard-skips
  lsass-class processes before any open), no embedded certificate (per-run
  self-signed cert with a random CN), and per-run randomness for challenges,
  nonces, GSS sequence numbers, and machine names/passwords.
- **Detection note**: in the development lab (MDE Plan 2 on endpoints, MDI
  on the DC, MAPS/cloud-delivered protection disabled) all modes produced no
  alerts out of the box. This will vary with your environment's thresholds
  and maturity — treat it as a starting point, not a guarantee.

## License

BSD 3-Clause, consistent with the upstream projects. Copyright for the
original DumpGuard tool and research: Valdemar Carøe / SpecterOps (2025);
original BOF port: 0xedh. See [LICENSE](LICENSE).
