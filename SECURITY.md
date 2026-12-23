# Security Policy

## Overview

**Arnika** is a security-critical component designed to supply quantum-resistant Pre-Shared Keys
(PSK) to WireGuard VPN by integrating keys from a Quantum Key Distribution (QKD) Key Management
System (KMS) via ETSI GS QKD 014 or SKIP, and/or Post-Quantum Cryptography (PQC). It is
developed in the scope of the EU **EUROQCI / QCI-CAT** research program.

Arnika installs the derived PSK through a **key writer** adapter. Three are shipped
(see [`KEYCONTROL.md`](KEYCONTROL.md)), and they have different security boundaries:

| Key writer | Build tag | How the PSK reaches WireGuard | Security boundary |
| --- | --- | --- | --- |
| netlink (default) | _(none)_ / `wireguard_netlink` | Local kernel WireGuard interface via Generic Netlink (`NETLINK_GENERIC`) using `wgctrl` | Kernel Netlink socket, `CAP_NET_ADMIN` |
| netlink in a namespace | `wireguard_netlink_netns` | Same, after entering the network namespace at `WIREGUARD_NETNS_PATH` | As netlink, plus `CAP_SYS_ADMIN` for `setns` and a trusted namespace path |
| MikroTik | `wireguard_mikrotik` | REST API call to a remote RouterOS router over HTTPS | Authenticated TLS session to the router |

Both boundaries are treated as core security boundaries throughout this policy. Where a rule
applies to only one writer, it is marked accordingly.

Because Arnika operates at the intersection of cryptographic key material handling, VPN
infrastructure, kernel Netlink communication, and quantum-secure cryptographic protocols, security
vulnerabilities in this project may have serious consequences for the confidentiality and integrity
of protected VPN sessions.

We take security very seriously and encourage responsible disclosure from the community.

---

## Supported Versions

Only the latest stable release receives security fixes. Please ensure you are running the latest
release before reporting a vulnerability.

| Version       | Supported           |
|---------------|---------------------|
| latest (main) | ✅ Yes              |
| v1.x          | ✅ Yes              |
| < v1.x        | ❌ No               |

---

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for security vulnerabilities.**

Report security vulnerabilities via one of the following channels:

- **GitHub Private Security Advisory** (preferred):
  [https://github.com/arnika-project/arnika/security/advisories/new](https://github.com/arnika-project/arnika/security/advisories/new)

- **Email**: Send a detailed report to the maintainers. Contact information is available in the
  repository's contributor profiles or via the
  [arnika-project GitHub organization](https://github.com/arnika-project).

Please include the following in your report:

- A clear description of the vulnerability and its potential impact
- Affected component(s): Arnika core, KMS connector (ETSI014 or SKIP), PQC/QKD key derivation (KDF),
  WireGuard PSK injection (netlink or MikroTik key writer), UDP inter-peer channel, or KMS
  mock/tooling
- Steps to reproduce or a proof-of-concept (PoC) if available
- Affected version(s) and environment (OS, kernel version, Go version, WireGuard version)
- Any suggested mitigations or patches

---

## Disclosure Policy

We follow **coordinated responsible disclosure**:

1. You report the vulnerability privately.
2. The maintainers acknowledge receipt within **5 business days**.
3. We assess severity and triage within **10 business days**.
4. A fix is developed, tested, and released, aiming for resolution within **90 days** of the
   initial report (sooner for critical issues).
5. A public security advisory is issued after the fix is released.
6. Credit is given to the reporter unless anonymity is requested.

---

## Scope

The following are **in scope** for security reports:

### Key Writers / WireGuard PSK Injection

The following apply to the **netlink key writer** (the default):

- **Privilege escalation via Netlink**: Arnika uses `wgctrl` over `NETLINK_GENERIC` to write PSKs
  into the WireGuard kernel interface. Any vulnerability that allows unauthorized processes to
  trigger, spoof, or intercept this Netlink communication is critical.
- **PSK injection into wrong peer**: Incorrect peer public key matching
  (`WIREGUARD_PEER_PUBLIC_KEY`) causing the PSK to be applied to the wrong WireGuard peer.
- **PSK injection failure silently ignored**: Failures in the Netlink call that result in
  WireGuard falling back to an all-zero PSK (no quantum protection) without alerting the operator.
- **Race conditions on Netlink access**: Multiple Arnika instances or external processes racing to
  configure the same WireGuard interface via Netlink simultaneously.
- **Insufficient privilege isolation**: The Arnika process requires sufficient Linux capabilities
  to write to the WireGuard Netlink family (`wireguard` genetlink). Any configuration that
  inadvertently grants broader kernel capabilities (e.g., full `CAP_NET_ADMIN`) beyond what is
  strictly needed is in scope.

The following apply to **remote key writers** such as the MikroTik RouterOS adapter
(`wireguard_mikrotik`, see [`docs/wireguard-mikrotik.md`](docs/wireguard-mikrotik.md)):

- **PSK in transit to the router**: the derived PSK leaves the Arnika host. Weak or absent TLS
  verification (`MIKROTIK_TLS_INSECURE=true` outside a lab, missing
  `MIKROTIK_CA_CERTIFICATE`), or any flaw exposing the PSK on the management network, is in scope.
- **Router credential handling**: leakage or misuse of `MIKROTIK_USERNAME` /
  `MIKROTIK_PASSWORD`, or a router account with privileges beyond writing the peer PSK.
- **PSK written to the wrong peer or interface** on the router, or a failed write that leaves a
  stale PSK in place without alerting the operator.

### Key Material Handling

- Incorrect derivation, leakage, or misuse of QKD or PQC keys in memory
- HKDF/SHA3-256 key derivation (`kdf/` module): implementation flaws in the hybrid QKD+PQC key
  derivation

### KMS Communication

- Authentication bypass, MITM susceptibility, or missing TLS enforcement on the `KMS_URL`
  endpoint (ETSI GS QKD 014 API or SKIP) 

### Inter-Peer Key ID Exchange (UDP Channel)

The peer channel is UDP, authenticated and encrypted with `ARNIKA_PSK` (HMAC-SHA256 signature +
AES-256-GCM payload, see [`CODEFLOW.md`](CODEFLOW.md)):

- Spoofing, replay attacks, or tampering with key IDs transmitted over the Arnika UDP channel
- Weaknesses in packet signing, encryption, timestamp validation (`MAX_CLOCK_SKEW`) or per-IP
  rate limiting (`RATE_LIMIT`, `RATE_WINDOW`)
- Any leakage of `ARNIKA_PSK`, or a code path that accepts packets that fail verification

### Dependencies

- Vulnerabilities in Go modules: `golang.zx2c4.com/wireguard/wgctrl`,
  `github.com/mdlayher/genetlink`, `github.com/mdlayher/netlink`, `github.com/mdlayher/socket`,
  `golang.org/x/crypto` (HKDF, SHA-3), `golang.org/x/net`, `golang.org/x/sys`,
  `github.com/google/uuid`, `github.com/containernetworking/plugins` (netns key writer)

### Mode Downgrade

- Attacks that force a weaker operational mode (e.g., from `QkdAndPqcRequired` to
  `EitherQkdOrPqcRequired`)

## Out of scope

The following are **out of scope**:

- Vulnerabilities in WireGuard itself (report to [WireGuard project](https://www.wireguard.com/))
- Vulnerabilities in the underlying QKD hardware or ETSI014-compliant KMS (report to the
  respective vendor)
- Security issues in the Linux kernel Netlink subsystem or kernel WireGuard driver itself
- Security issues in the underlying OS or hardware
- Theoretical attacks requiring physical access to the QKD optical channel
- The deprecated KMS mock (`tools/mock.go`) is **not** intended for production; misconfigurations in
  development/test environments are out of scope
- Vulnerabilities in an external PQC key provider. Arnika no longer reads PQC key material from a
  file, so the `PQC_PSK_FILE` attack surface described by
  [GHSA-rc6v-5rmx-w5mv](https://github.com/arnika-project/arnika/security/advisories/GHSA-rc6v-5rmx-w5mv)
  no longer exists (see [PQC Key Agreement](#pqc-key-agreement-pqc-hpke))

---

## Security Design Principles

### Netlink Interface & Required Privileges

Arnika uses `wgctrl` to communicate with the Linux kernel WireGuard driver via **Generic Netlink
(`NETLINK_GENERIC`)**, specifically the `wireguard` genetlink family. This is the mechanism by
which the PSK is atomically set on a per-peer basis in the kernel.

Key implications for security:

- **`CAP_NET_ADMIN` is required** for Arnika to write to the WireGuard Netlink interface. In
  production, this capability should be granted **exclusively and minimally** — ideally via a
  systemd service unit with `AmbientCapabilities=CAP_NET_ADMIN` and
  `CapabilityBoundingSet=CAP_NET_ADMIN`, combined with a dedicated unprivileged service user.
  Running Arnika as `root` is acceptable in **testing, demo, or PoC environments**, and may also
  be acceptable in production environments that are sufficiently hardened and isolated (e.g., a
  dedicated node with no untrusted local users, strict MAC enforcement, and full network perimeter
  control). For all other production use, running as root is strongly discouraged in favour of
  capability-scoped service accounts.
- **With the netlink key writer, Arnika and WireGuard MUST run on the same host and kernel
  instance.** The PSK is injected directly into the local kernel interface. Remote PSK injection
  requires a key writer built for it, such as the MikroTik RouterOS adapter, which carries its own
  transport security requirements (see below).
- **The Netlink socket is not authenticated at the application level.** Isolation of the Arnika
  process via Linux namespaces, cgroups, or Mandatory Access Control (e.g., AppArmor, SELinux) is
  strongly recommended to prevent other local processes from interfering with or observing the
  Netlink communication.
- **No PSK is persisted to disk.** Key material is held in memory only during the active rekeying
  window and passed directly to the kernel via Netlink. Any path that causes the PSK to be logged
  or written to disk is a high-severity finding.
- **Two implicit paths to disk are closed at startup, not by policy.** Memory-only is not the same
  as disk-free: a core dump and the swap file both write the heap out. `hardening.Process()`
  (`hardening/hardening_linux.go`) therefore sets `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0` and
  `mlockall(MCL_CURRENT|MCL_FUTURE)` before the configuration is read, so `ARNIKA_PSK` never exists
  in a process that can be dumped, swapped, or `ptrace`d by its own user. Each step is best effort:
  a container without `CAP_IPC_LOCK` logs a warning and keeps running, so **check the startup log**
  if these guarantees matter to your deployment.
- **Swap protection needs `CAP_IPC_LOCK` or `LimitMEMLOCK=infinity`.** A finite `RLIMIT_MEMLOCK`
  does not work and cannot be tuned around: the limit is charged against locked _address space_,
  and the Go runtime reserves roughly 1.2 GB of heap arena, so `mlockall` returns `ENOMEM` for
  anything short of unlimited. Verified in a container on `golang:1.27`: `VmLck` 1261164 kB with
  `CAP_IPC_LOCK`, `ENOMEM` without it even at a 1 GiB limit. A refused lock is safe, not merely
  tolerated, because `MCL_FUTURE` only takes effect once `mlockall` succeeds and so cannot turn a
  later mapping into a fatal out-of-memory. The other two steps still apply.
- **`ARNIKA_PSK` remains visible in `/proc/<pid>/environ` to root.** It is dropped from the Go
  runtime's environment after parsing, so it is not inherited by a child process, but the kernel's
  copy reflects the environment as of `execve` and cannot be rewritten from inside the process.
  `PR_SET_DUMPABLE=0` is what restricts that file to root. Passing the secret via a systemd
  credential or a `LoadCredential=` file rather than the environment removes the exposure entirely;
  a same-uid process cannot read it either way once the process is non-dumpable.

### Inter-Peer Channel Authentication (`ARNIKA_PSK`)

The channel used to exchange QKD key IDs is **UDP**, and its only cryptographic protection is the
shared secret `ARNIKA_PSK`. Packets are signed with HMAC-SHA256 and their payload encrypted with
AES-256-GCM, using two keys derived from that secret with domain separation (`auth/auth.go`).

- **`ARNIKA_PSK` MUST be set, identical on both peers, and secret.** It is not read from a file
  and not negotiated — there is no fallback and no alternative authentication mechanism for this
  channel.
- **Arnika refuses to start without it.** The variable is mandatory and must be at least 32 bytes;
  a shorter or absent value is a startup error, not a warning. This is deliberate: an empty value
  would make both derived keys depend only on the empty string and be trivially computable by
  anyone, so any host able to reach `LISTEN_ADDRESS` could inject or decrypt key IDs.
- **Generate it with a CSPRNG**, at least 32 bytes of entropy, e.g. `openssl rand -base64 32`.
  A human-chosen passphrase does not carry the entropy the security claim assumes. Distribute it
  out of band and rotate it on both peers together.
- **The startup banner redacts it**, printing `(set, N bytes)` rather than the value.
- **Supporting controls on the same channel**: per-IP rate limiting of authenticated packets
  (`RATE_LIMIT`, `RATE_WINDOW`, calculated by default), timestamp replay protection
  (`MAX_CLOCK_SKEW`, default `1m`), which also drops a key_id older than the newest one accepted or
  than the process start, and answers a copy of a processed datagram without processing it again.
  Lowering `MAX_CLOCK_SKEW` reduces the replay window but requires closer clock synchronisation between
  peers.

Mutual TLS is **not** available on this channel. `CERTIFICATE`, `PRIVATE_KEY` and
`CA_CERTIFICATE` do not apply to it — see the next section.

### Fixed Roles (`SERVER_ADDRESS`, `LISTEN_ADDRESS`)

The role is fixed by the configuration (`config/config.go`, `Parse`, `IsPrimary`): the peer given
`SERVER_ADDRESS` is the PRIMARY, the peer given `LISTEN_ADDRESS` the BACKUP. Setting both or
neither is a startup error.

- **Exactly one peer MUST be the PRIMARY.** Two PRIMARYs have nobody to answer them and two
  BACKUPs nobody to start an exchange; either way no key_id is confirmed and no PQC round
  completes, so the tunnel is invalidated: every interval where QKD is required, otherwise once
  the PQC key ages out (`PQC_MAX_KEY_AGE`). A misconfiguration fails closed.
- **The PRIMARY opens no port.** It sends from an unconnected ephemeral socket and accepts only
  replies that pass the same HMAC, direction, type and timestamp checks; a spoofed ICMP error
  cannot fail a send or end its wait. Only the BACKUP's `LISTEN_ADDRESS` is reachable.
- **The BACKUP answers to the source address of each authenticated packet**, which lets the
  PRIMARY sit behind NAT. A copy of a captured packet is answered too but never processed twice
  (see the replay handling in [`CODEFLOW.md`](CODEFLOW.md#security-mechanisms-in-code)).
- **Both peers MUST use the same `INTERVAL`.** The PRIMARY rotates and the BACKUP expects a key ID
  on wall-clock interval boundaries; different lengths make the two drift apart.

### KMS Client Certificates (`CERTIFICATE`, `PRIVATE_KEY`, `CA_CERTIFICATE`)

These three variables configure **client-certificate authentication towards the KMS / Key provider (KP) only**
(`repositories/kms/kms.go` and `repositories/skip/skip.go`, wired in `wire_qkd_kms.go`). They are used for the ETSI GS QKD 014 or SKIP HTTPS
connection and for nothing else — in particular they do not protect the inter-peer channel.

They are **all-or-nothing**: with none of them set, the KMS / KP connection uses server-only validation
against the system root store (TLS 1.2 minimum); setting only some of them is a startup error, so a
half-configured mutual TLS can no longer fall back silently. A `CA_CERTIFICATE` that holds no PEM
certificate also aborts startup. Where the KMS / KP requires mutual TLS, configure all three, keep the
private key `0600` and owned by the Arnika user, and note that `CA_CERTIFICATE` then _replaces_
the system roots for that connection.

The connection prefers TLS 1.3 with an ML-KEM hybrid key exchange (`X25519MLKEM768`,
`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), which protects the delivered QKD keys against "harvest
now, decrypt later". It falls back to TLS 1.2 (no post-quantum key exchange) and accepts a KMS / KP that
offers only classical groups, without a warning, so check the negotiated group on the KMS / KP side (see
[README.md](README.md#tls-to-the-kms--kp-tls-13-with-post-quantum-key-exchange)).

### KMS Endpoint Security

The KMS / KP (ETSI GS QKD 014 or SKIP) endpoint must be accessed over HTTPS
with valid certificates in production. Under SKIP, `KMS_URL` is the KP base URL
without `/key`. Using `http://` for `KMS_URL` in production is a security
misconfiguration.

### Hybrid Key Derivation

Key derivation in hybrid mode (QKD + PQC) uses HKDF with SHA3-256. Any deviation from this
construction or weakness in the implementation is a high-severity finding.

### Operational Modes

Operation modes (`QkdAndPqcRequired`, `AtLeastQkdRequired`, `AtLeastPqcRequired`,
`PqcOnly`, `EitherQkdOrPqcRequired`) define the minimum security level. Downgrade attacks that force a weaker
mode are in scope.

### PQC Key Agreement (`pqc-hpke`)

Arnika agrees the PQC key with its peer using HPKE (RFC 9180) with the MLKEM1024-P384 hybrid KEM,
over the socket it already binds. See [`docs/pqc-hpke.md`](docs/pqc-hpke.md).

**This removes an entire attack surface.** Earlier releases read PQC key material from a file named
by `PQC_PSK_FILE`, whose directory permissions were the subject of
[GHSA-rc6v-5rmx-w5mv](https://github.com/arnika-project/arnika/security/advisories/GHSA-rc6v-5rmx-w5mv):
an attacker able to write to that directory could replace the file or plant a symlink, bypassing
application-level validation. There is now no file, no directory to harden, and no key at rest.

What replaces it, and what to watch:

- **`ARNIKA_PSK` is the sole authentication root of the agreement.** There is no second,
  independent factor: an attacker holding it can MITM the exchange. This is the same trust root
  the QKD key-id exchange already depends on, so the PQC path is no weaker than the path beside
  it — but it is not stronger either.
- **Key confirmation is load-bearing and must not be removed.** FIPS 203 ML-KEM decapsulation
  never fails: a malformed encapsulation yields a _pseudorandom_ shared secret rather than an
  error. Without the mandatory confirmation exchange the two peers would hold different keys
  silently, poisoning the WireGuard PSK an interval later. Any change that weakens or skips it is
  a high-severity finding.
- **Quantum confidentiality rests on ML-KEM-1024 alone.** The P-384 half falls to Shor; it is
  there to cover an ML-KEM _implementation_ flaw exploited classically (the KyberSlash/Clangover
  scenario), and to satisfy the hybrid requirement in the German and EU positions. QKD, when
  present, is the only non-computational hedge.
- **No new listener.** PQC frames ride the BACKUP's existing port as one additional packet type.
  The PRIMARY sends from an unconnected socket to its pinned `SERVER_ADDRESS`; the BACKUP replies
  only to the source of an authenticated frame, and a copy of a processed frame draws no reply,
  so there is no reflection primitive.
- **`draft-ietf-hpke-pq` is not yet an RFC.** Pin the Go version and re-verify interoperability on
  upgrade.

### FIPS 140-3 Mode

All of Arnika's cryptography comes from the Go standard library: AES-GCM and HMAC-SHA256 on the
inter-peer channel, HPKE with ML-KEM-1024 + P-384 for the PQC key, HKDF-SHA3-256 for the hybrid key,
TLS to the KMS / KP and to a MikroTik router, and the random number generator.

The `arnika-fips` release (`make build-fips`, or any build with `GOFIPS140=v1.0.0`) is built
against the **CMVP-validated Go Cryptographic Module v1.0.0** and runs it in **FIPS 140-3 approved
mode** (`fips140=on` by default). The startup configuration says which:

```text
FIPS 140-3 Mode:          on, Go Cryptographic Module v1.0.0
```

| Build and setting | Startup line | Meaning |
| --- | --- | --- |
| `arnika-fips` | `on, Go Cryptographic Module v1.0.0` | the validated module in approved mode |
| `arnika-fips` with `GODEBUG=fips140=only` | `…, enforced (GODEBUG=fips140=only)` | as above, and any non-approved algorithm fails instead of running |
| any other build with `GODEBUG=fips140=on` | `on, Go Cryptographic Module latest: NOT the validated module, …` | approved mode, but unvalidated module code: not FIPS 140-3 |
| any other build | `off` | — |

CI runs every test with `GOFIPS140=v1.0.0 GODEBUG=fips140=only`, so a code path that needs an
algorithm outside the module's approved mode fails the build. Operators who want that guarantee at
run time set `GODEBUG=fips140=only` on `arnika-fips`.

In FIPS mode, TLS to the KMS / KP keeps the ML-KEM hybrid groups (`X25519MLKEM768`, `SecP256r1MLKEM768`,
`SecP384r1MLKEM1024`) and P-256/P-384, and refuses plain `X25519`. TLS 1.2 still works, with
approved ECDHE groups and AES-GCM.

What this claim covers, and what it does not:

- **It covers** Arnika's cryptographic operations: `arnika-fips` performs all its cryptographic
  operations with the CMVP-validated Go Cryptographic Module v1.0.0, running in FIPS 140-3 approved
  mode. Arnika itself is not a validated module and implements no cryptography of its own, and the
  module's validation applies to the operating environments named on its CMVP certificate.
- **WireGuard is outside it.** WireGuard's own cryptography (Curve25519, ChaCha20-Poly1305, BLAKE2s)
  is not FIPS-approved. Arnika supplies its pre-shared key, so a tunnel protected by Arnika is not a
  FIPS 140-3 VPN.
- **Two inter-peer key derivations are approved hash functions, not an approved KDF construction:**
  the AES-GCM key is SHA-256(`ARNIKA_PSK`) and the HMAC key is SHA-256(label ‖ `ARNIKA_PSK`). Strict
  mode does not flag them. Moving them to HKDF changes the wire format, so it needs a release in
  which both peers switch together.
- **ML-DSA certificates** cannot be used: module v1.0.0 has no ML-DSA, and `arnika-fips` fails to
  load an ML-DSA `CERTIFICATE`/`PRIVATE_KEY` at startup.
- **The inter-peer AES-GCM** uses the module's random-nonce construction
  (`cipher.NewGCMWithRandomNonce`), the only GCM mode strict FIPS mode accepts. Its wire format
  (12-byte nonce ‖ ciphertext ‖ tag) is the one older Arnika releases use, so mixed versions still
  interoperate.


### SKIP Key Provider (`KMS_PROTOCOL=skip`)

SKIP is an alternative managed key source with its own trust path. Each peer
talks to its co-located Key Provider (KP) over HTTPS configured by `KMS_URL`.
The primary obtains a key and sends its `keyId` to the peer; the backup uses its
own KP to retrieve the same key by `keyId`.

- **Both peers MUST use the same `KMS_PROTOCOL`** (`skip` on both sides, or
  `etsi014` on both sides). A mixed pair fails every rotation interval.
- **`SKIP_REMOTE_SYSTEM_ID` is the peer's KP identifier**, not a local
  identifier. It is sent as `remoteSystemID` to the KP for both `/key` and
  `/key/{keyId}` requests.
- **`keyId` values are untrusted peer input.** A key ID from the peer must be
  exactly 128 bits, i.e. exactly 32 hexadecimal characters, and is escaped
  before being placed in a URL path. Key IDs returned by the KP are validated
  the same way.
- **Keys MUST be exactly 256 bits (32 bytes).** The hexadecimal key field is
  decoded under `runtime/secret`; a key of any other length is rejected before
  it can reach the KDF or WireGuard. This check matters in hybrid mode because
  HKDF would otherwise stretch a short key into a well-formed 32-byte PSK and
  hide the weakness.
- **No key caching.** A fresh key is requested on each rotation interval. The
  KP is responsible for zeroizing its local copy after delivery.
- **Only the key endpoints are used.** Arnika does not query `/capabilities`
  and does not verify `localSystemID` or `remoteSystemID` against the KP;
  `/entropy` and the `size=` parameter are not used. Arnika always expects
  256-bit keys.
- **Certificate-based TLS only.** Go's `crypto/tls` does not implement the
  `TLS_DHE_PSK_*` authentication suites recommended by the SKIP draft, so the
  KP-to-Arnika link uses certificate mode only and is classically protected.
  TLS 1.3 with a hybrid ML-KEM group is used when the KP offers one; TLS 1.2
  falls back to classical key exchange. `CERTIFICATE`, `PRIVATE_KEY` and
  `CA_CERTIFICATE` are all-or-nothing and apply to the SKIP connection as
  described in [KMS Client Certificates](#kms-client-certificates-certificate-private_key-ca_certificate).
- **`KMS_URL` is the KP base URL under SKIP**, without `/key`, and MUST use
  `https://` in production. Using `http://` exposes key material and the
  authentication of the KP link.

The draft's own mitigations for the certificate-only link apply: co-locate the
KP and Arnika on the same secure host or network segment, or use network
segmentation / a dedicated VPN for the KP-to-Arnika link.


### `ARNIKA_PSK` Rotation

`auth.Encrypt` uses a random 96-bit nonce under the static key `SHA-256(ARNIKA_PSK)`. NIST
SP 800-38D bounds random-IV AES-GCM near 2^32 invocations per key. Arnika sends a handful of
packets per interval per direction, so a 120-second interval stays many orders of magnitude below
that bound — but the limit is real, and long-lived deployments should rotate `ARNIKA_PSK`
periodically. Rotation is a coordinated restart of both peers with the new value; there is no
in-band rotation protocol.

### Unscannable Is Not Unfingerprintable

Every authentication failure in the read loop is a bare drop: no reply, no ICMP, no error. A
scanner receives nothing, and the port is dark.

Passive classification is a different matter. The envelope's type byte and 8-byte Unix timestamp
are authenticated but **not encrypted**, so deep packet inspection can
still recognise Arnika traffic and distinguish its packet types. WireGuard has the same property
with its cleartext message-type byte. The PQC agreement adds one new type value and a short burst
of larger datagrams once per `PQC_ROUND_INTERVAL`. Claims about this port should say _unscannable_, not
_unfingerprintable_.

---

## Secure Deployment Checklist

- [ ] Arnika runs as a **dedicated, unprivileged service user** (not root)
  > **Note:** Running Arnika as `root` is acceptable in testing, demo, or proof-of-concept
  > environments, and may be acceptable in production if the host is sufficiently hardened and
  > isolated (e.g., dedicated bare-metal node, strict MAC policy, no untrusted local users). In
  > all other production deployments, a dedicated service user with
  > `AmbientCapabilities=CAP_NET_ADMIN` is strongly preferred.
- [ ] `CAP_NET_ADMIN` is granted **only** via `AmbientCapabilities` in the systemd unit — no
  broader root or wildcard capability grants
- [ ] Arnika and WireGuard run on the **same hardened Linux host** (netlink key writer); for a
  remote key writer, the management path to the target device is trusted and TLS-verified
- [ ] Host is hardened with MAC (AppArmor or SELinux) to restrict Arnika's Netlink access to the
  `wireguard` genetlink family only
- [ ] `KMS_URL` uses `https://` with a trusted, validated certificate
- [ ] `ARNIKA_PSK` is set to at least 32 bytes of CSPRNG output, **identical on both peers**, and
  never left unset
- [ ] Exactly one peer sets `SERVER_ADDRESS` (the PRIMARY) and the other `LISTEN_ADDRESS` (the
  BACKUP); only the BACKUP's UDP port is reachable
- [ ] Both peers use the **same `INTERVAL`**
- [ ] Both peers use the same `KMS_PROTOCOL` (`etsi014` or `skip`)
- [ ] When `KMS_PROTOCOL=skip`, `SKIP_REMOTE_SYSTEM_ID` is set to the peer's KP identifier
- [ ] When `KMS_PROTOCOL=skip`, `KMS_URL` is the KP base URL and uses `https://`
- [ ] `CERTIFICATE`, `PRIVATE_KEY`, and `CA_CERTIFICATE` are configured where the **KMS / KP** requires
  client-certificate authentication (these do not apply to the inter-peer channel)
- [ ] For the MikroTik key writer: `MIKROTIK_CA_CERTIFICATE` is set, `MIKROTIK_TLS_INSECURE` is
  **not** enabled, and the router account is restricted to writing the peer PSK
- [ ] The PQC key agreement is on by default: `PQC_ENABLED`, `PQC_ROUND_INTERVAL` and `MODE` are
  identical on both peers, and `PQC_ROUND_TIMEOUT` is shorter than `PQC_ROUND_INTERVAL`. Disabling
  it with `PQC_ENABLED=false` leaves the PSK dependent on QKD alone
- [ ] `ARNIKA_PSK` rotation is scheduled for long-lived deployments
- [ ] The deprecated KMS mock (`tools/mock.go`) is **not** deployed or reachable in production
- [ ] WireGuard `INTERVAL` and Arnika `INTERVAL` are aligned (recommended: `120s`)
- [ ] Go version `>= 1.27.4` (the `go.mod` minimum) is used, with `GOEXPERIMENT=runtimesecret` set for every `go` command
  (required by the `runtime/secret` memory hardening; the `Makefile` sets it already)
- [ ] Where FIPS 140-3 is required: `arnika-fips` is deployed and its startup line reads `FIPS 140-3 Mode: on, Go Cryptographic Module v1.0.0`
- [ ] Dependency integrity is verified via `go.sum` before building from source
- [ ] Arnika logs are monitored for `level=ERROR` lines, in particular
  `configuring a random PSK to invalidate the WireGuard session` (the tunnel was cut on purpose)
  and `failed to configure the PSK on the WireGuard interface`, and for the `level=WARN`
  fallback lines (`falling back to the PQC key`, `falling back to the QKD key`) that mean one
  key source is missing. Arnika never installs an all-zero PSK; `wg show <iface> preshared-keys`
  printing `(none)` means it never installed one at all
- [ ] The startup log shows no `process hardening incomplete` warning (otherwise grant
  `CAP_IPC_LOCK` or `LimitMEMLOCK=infinity`, see above)
- [ ] Process is isolated with `ProtectSystem=strict`, `PrivateTmp=true`, and
  `NoNewPrivileges=true` in the systemd unit

### Example Minimal systemd Hardening Snippet

For the default netlink key writer. The MikroTik writer needs no capability (drop both
`CAP_NET_ADMIN` lines and `AF_NETLINK`); the namespaced netlink writer also needs
`CAP_SYS_ADMIN` and must not set `RestrictNamespaces=true`, which blocks `setns`.

```ini
[Service]
User=arnika
Group=arnika
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
# keeps key material out of swap (mlockall); no capability needed
LimitMEMLOCK=infinity
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
RestrictNamespaces=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK
SystemCallFilter=@system-service @network-io
```
