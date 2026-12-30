<!--
# Arnika - Quantum secure VPN
![Arnika](img/ARNIKA-logo_128_2x.png)
-->

<div align="center">
    <img src="img/ARNIKA_banner.png" alt="Arnika banner">
    <h1> Arnika - Quantum secure VPN</h1>
</div>

> [!IMPORTANT]
> The `main` branch is Arnika **v2.x**, which includes the native PQC key agreement (pqc-hpke).
> v2.x is **not wire-compatible** with v1.x: upgrade both peers together, see
> [Upgrading from v1.x](#upgrading-from-v1x). For classic Arnika, use the `v1.x` branch.

**Arnika** is a compact, **lightweight external extension for Wireguard VPN**, engineered to incorporate symmetric keys as Pre-Shared Keys (**PSK**) into Wireguard. This integration ensures the establishment of a quantum-secure VPN (safeguarding against compromise of session keys).

It gathers a 256-bit symmetric encryption key from a Key Management System (**KMS**) within a Quantum Key Distribution (**QKD**) infrastructure, shares the associated key ID with an Arnika peer, and configures an additional Pre-Shared Key (**PSK**) for Wireguard using the obtained key material.

Arnika offers an additional security layer for cryptography enthusiasts. It integrates Post-Quantum Cryptography (**PQC**) by agreeing a PQC key directly with its Arnika peer (HPKE with ML-KEM-1024, no external PQC provider). This key is then used to create an even stronger Preshared Key (PSK) for WireGuard. This PSK benefits from both **PQC** and **QKD**, offering enhanced protection against potential security threats.

Arnika integrates with WireGuard to establish quantum-resistant VPN connections, adding a significant layer of security to your communication

Arnika v1.x has been developed in scope of EU **EUROQCI** / **QCI-CAT** research program for the Use-Case **HSM BACKUP USING QKD** - <https://qci-cat.at/hsm-backup-using-qkd>

**Arnika** is an independent open-source project, maintained by individual maintainers and the community.

Since Q2/2026, [XBC Digital GmbH](https://xbc-digital.com/quantum-communication) has been one of the contributors to **Arnika**. Releases and roadmap are decided by the maintainers.

For commercial support or custom extensions for **Arnika**, please contact [XBC Digital GmbH](https://xbc-digital.com/quantum-communication) - <quantum@xbc-digital.com>.


## Contact

If you want to contact us, feel free to join the public **Matrix** room `#arnika:matrix.org` ([https://matrix.to/#/#arnika:matrix.org](https://matrix.to/#/#arnika:matrix.org)) or `arnika` channel on **IRC** `irc.oftc.net` or send us an email at <arnika@unbox.at> .

## Quantum secure VPN

<table border="0" cellpadding="0" cellspacing="0">
  <tr>
    <td align="center">
        <a href="img/Arnika-Encapsulations-pipe.png"><img src="img/Arnika-Encapsulations-pipe.png" alt="Arnika Encapsulation Pipe, Figure 1" width="500"/></a>
        <br/><em>Figure 1</em>
    </td>
    <td align="center">
        <a href="img/Arnika-Wireguard-PSK.png"><img src="img/Arnika-Wireguard-PSK.png" alt="Arnika Wireguard PSK, Figure 2" width="500"/></a>
        <br/><em>Figure 2</em>
    </td>
  </tr>
</table>

## Wireguard + PQC + Arnika

SAE (Secure Application Entity) = Wireguard + PQC + Arnika

### QKD and PQC to achieve quantum resistance

The approach of combining symmetric keys from Quantum Key Distribution (QKD) and/or Post-Quantum Cryptography (PQC) with [WireGuard](https://www.wireguard.com/) as preshared key (PSK) has been used to enhance the security to achieve a post-quantum secure VPN.

### QKD | PQC key handling

The setup supports these operational modes:

* (A) ... QKD mode
* (B) ... PQC mode
* (C) ... QKD+PQC hybrid mode

At runtime the mode is selected with the `MODE` environment variable, which expresses what Arnika
is allowed to fall back to if one key source fails:

| Mode | `MODE` value | Key sources | Behaviour |
| --- | --- | --- | --- |
| (A) QKD | `AtLeastQkdRequired` | QKD, PQC optional | QKD key is mandatory; PQC is mixed in unless `PQC_ENABLED=false` |
| (B) PQC | `AtLeastPqcRequired` | PQC, QKD optional | PQC key is mandatory, so `PQC_ENABLED` must stay enabled |
| (B-only) PQC only | `PqcOnly` | PQC only | PQC key is mandatory; QKD is disabled and no KMS request is attempted, even if the KMS reader is compiled in |
| (C) hybrid | `QkdAndPqcRequired` _(default)_ | QKD **and** PQC | Both keys mandatory — no fallback, the strictest mode |
| — | `EitherQkdOrPqcRequired` | QKD **or** PQC | Either source alone is accepted; the weakest mode |

When a source that the mode treats as **mandatory** cannot deliver, the interval fails and the tunnel is
invalidated with a random PSK, so a failed rotation never extends the life of the key it was meant to
replace. When a source the mode treats as **optional** cannot deliver, rotation carries on from the
other one: without QKD the two peers install the PQC-only PSK on an instant they both derive from the
wall clock, because the `key_id` message that normally puts them on the same key is exactly what a KMS
outage takes away. This only lands both peers on the same instant if their clocks are kept in sync
(e.g. via NTP, see [INSTALL.md](INSTALL.md)).

Regardless of the selected mode, WireGuard always receives a single 256bit (32byte) key as PSK which is used for WireGuard internal `MixKeyAndHash()` using **HKDF**.

_Figure 3_ shows the key path of 2 interconnected sites for the hybrid mode (C) (QKD+PQC). In this scenario, the **KEY-CONTROL function** serves as a control entity, responsible for obtaining a **key** and transferring it to the encryption function (WireGuard).

<table border="0" cellpadding="0" cellspacing="0" width="100%">
  <tr>
    <td align="center">
        <a href="img/QKD-PQC-functions_post-quantum-secure-VPN.png"><img src="img/QKD-PQC-functions_post-quantum-secure-VPN.png" alt="QKD | PQC functions post-quantum secure VPN, Figure 3" width="100%"/></a>
        <br/><em>Figure 3</em>
    </td>
  </tr>
</table>

The QKD key is obtained via ETSI014 from the QKDs embedded KMS. The PQC key is agreed by Arnika itself with its peer, using HPKE (RFC 9180) with the MLKEM1024-P384 hybrid KEM over the existing Arnika socket — see [`docs/pqc-hpke.md`](docs/pqc-hpke.md). Earlier releases read it from a file written by an external PQC provider; that mechanism has been replaced.

Subsequently, the **KEY-CONTROL function** uses the **QKD key** and **PQC key** by using a **HKDF HMAC Key Derivation Function** with SHA3-256 as the hash function, to derive a single key from the two input keys (QKD, PQC).
The specific derivation function, whether **HKDF** or an alternative, is a topic open for discussion among cryptographic experts.

## Portability

Arnika, as of v2.x, is based on hexagonal architecture (Ports and Adapters) and provides the capability to develop custom key-reader and key-writer adapters. See [`KEYCONTROL.md`](KEYCONTROL.md) for details.

<table border="0" cellpadding="0" cellspacing="0" width="100%">
  <tr>
    <td align="center">
        <a href="img/Arnika-keycontrol.png"><img src="img/Arnika-keycontrol.png" alt="Arnika Key Control Architecture, Figure 4" width="100%"/></a>
        <br/><em>Figure 4</em>
    </td>
  </tr>
</table>

# Advantages

QKD/PQC operation on **Layer 3** offers several notable advantages:

* Very low keyrate -> 1key per 120seconds (Rekey-After-Time, Rekey-After-Messages)
* PQC/QKD keys can be injected as preshared key at runtime by design
* no change in existing WireGuard setups
* L3 based VPN can go over any existing, affortable, foreign infrastructure over the internet
* PQC crypto agility
* unaffected by patent "Method of integrating QKD with IPSec" (US7602919B2,CN101142779A,...)

# Improvements since v2.x (>v1.x)

* Hexagonal Architecture (Ports & Adapters) provides capability to develop own key-reader and key-writer adapters - see [`KEYCONTROL.md`](KEYCONTROL.md) for details.
* In-band PQC key agreement (**pqc-hpke**) - Arnika negotiates the PQC key directly with its peer using HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html)) with the MLKEM1024-P384 hybrid KEM, carried inside the existing authenticated UDP envelope. No external PQC provider, no PQC key on disk, no additional port, and no third-party dependency - the whole cryptographic path is the Go standard library. A fresh key pair every round gives forward secrecy, and a mandatory key-confirmation step catches ML-KEM implicit rejection before anything is published - see [`docs/pqc-hpke.md`](docs/pqc-hpke.md) for details.
* Fixed roles from the configuration: the peer that knows the other's address (`SERVER_ADDRESS`) is the PRIMARY and starts every exchange, the other one (`LISTEN_ADDRESS`) is the BACKUP and only answers. The PRIMARY opens no port at all and may sit behind NAT
* The PRIMARY installs a QKD key only after the peer confirms it installed the same key, so both ends switch within one packet of each other and a failed lookup on one side never leaves the other on a key it does not share
* symmetric-PSK based (_quantum secure_) mutual authentication of Arnika peers - (HMAC-SHA256 + AES-256-GCM authenticated UDP protocol), with per-direction key separation so a reflected packet fails at its own sender
* Arnika listening port (on the BACKUP) is undetectable and unscannable, like wireguard
* Per-IP rate limiting of authenticated UDP packets; spoofed junk fails the HMAC check, and copies of an already-processed datagram share one separate budget, so neither can spend a peer's budget. A copy is answered but never processed twice, and a key_id older than the last one accepted, or than the process start, is dropped
* Memory hardening — key material is explicitly zeroed after use (`runtime/secret`)
* KMS request retry with exponential backoff for resilience

# Live Demo

A public, interactive demo using Arnika end to end is available at **[PQC-QKD Hybrid PoC](https://pqc-qkd-hybrid.daemons.jp/)**, built and operated by **Amon Koike**.

The **PQC-QKD Hybrid PoC** implements a three-layer hybrid QKD-PQC key model:

1. **QKD layer** — a `bb84-kme` simulator delivers QKD keys over an ETSI GS QKD 014 interface.
2. **PQC layer** — a PQC sidecar on each node produces post-quantum keys (Classic McEliece 460896 + Kyber512).
3. **Transport layer** — Arnika fuses both key sources with `HKDF-SHA3-256` (QKD ‖ PQC) and installs the result through its key-writer adapters.

Two VPN lanes consume the fused key in parallel:

* **WireGuard**, where the key is installed as a preshared key and enters the `Noise_IKpsk2` chaining key (ChaCha20-Poly1305).
* **IPsec/IKEv2** via strongSwan's VICI socket, where the key is used as an RFC 8784 Post-quantum Preshared Key alongside RFC 9370 ML-KEM-768 (AES-GCM-256).

The **Console** section exposes live views of the layered architecture, container status, BB84 key generation, key flow, network topology, benchmarks, physics parameters, a PQC validator, verification runs and hardware-in-the-loop tests. Key rotation is configured at 30 seconds.

---

# Requirements

The `Secure Application Entity` consists of following components running on a secure and hardened linux system:

* WireGuard
* Arnika
* A QKD KMS with an ETSI GS QKD 014 interface (not needed for `MODE=PqcOnly` or `qkd_none` builds)

## WireGuard

WireGuard must be installed/setup separately before Arnika can be used. For further installation instructions, refer to the [WireGuard](https://www.wireguard.com/) homepage.

## PQC

Nothing to install: the PQC key is agreed by Arnika itself (pqc-hpke) and is **on by default**.
To run QKD-only, set `PQC_ENABLED=false` **and** a `MODE` that does not require PQC
(`AtLeastQkdRequired`); the default `MODE=QkdAndPqcRequired` refuses to start without PQC.

## golang version

Go **1.27.5 or newer** is required (see `go.mod`).

> [!IMPORTANT]
> Arnika uses the `runtime/secret` package for memory hardening, which is gated behind a Go
> experiment. **Every `go` command must be run with `GOEXPERIMENT=runtimesecret`:**
>
> ```bash
> GOEXPERIMENT=runtimesecret go build .
> GOEXPERIMENT=runtimesecret go test ./...
> ```
>
> `make build` sets it for you. Building without it fails on the `runtime/secret` import.

# Limitations for version v1.x (<v2.x)

> [!IMPORTANT]
> This section describes **v1.x** only. In v2.x the key writer is an adapter (see
> [`KEYCONTROL.md`](KEYCONTROL.md)), so the same-host restriction applies to the default netlink
> key writer, not to Arnika as a whole, the MikroTik key writer can install the PSK on a **remote** or **local**
> RouterOS router over the REST API.

<!-- -->

> [!IMPORTANT]
> **ARNIKA** is intended to supply a **PSK** exclusively to a local WireGuard instance.
>
> As a result, **WireGuard** and **ARNIKA** are required to operate on the same host and kernel instance.
>
> A race condition may occur if **ARNIKA** is started in development environments on the same host at _exactly_ the same time.
> This is intentional and a consequence of the simple yet robust state mechanism.
> This will be changed in an upcoming major release and it has no impact on production and can be avoided by starting both with a random delay and using the recommended interval values.
>
> v2.x removes this race: the roles are fixed by the configuration (`SERVER_ADDRESS` / `LISTEN_ADDRESS`).

---

# Quick start

**[QUICKSTART.md](QUICKSTART.md)**: two hosts with WireGuard to a rotating pre-shared key, first with PQC only (`MODE=PqcOnly`: no QKD, no KMS, usable right away), then with QKD and PQC (`QkdAndPqcRequired`, the default) against the [doronicum](https://github.com/arnika-project/doronicum) QKD KMS simulator, with `qkdpki` for the secrets and certificates.

Each [release](https://github.com/arnika-project/arnika/releases) ships static binaries, checksums in `SHA256SUMS`:

| Archive | Build |
| --- | --- |
| `arnika-<version>-<os>-<arch>.tar.gz` | QKD (ETSI GS QKD 014) and PQC, WireGuard on this host: the default |
| `arnika-pqc-only-<version>-<os>-<arch>.tar.gz` | PQC only, without the QKD key reader (build tag `qkd_none`) |
| `arnika-mikrotik-<version>-linux-arm64.tar.gz` | QKD and PQC, WireGuard on a MikroTik router (build tag `wireguard_mikrotik`, [docs/wireguard-mikrotik.md](docs/wireguard-mikrotik.md)) |
| `arnika-fips-<version>-<os>-<arch>.tar.gz` | the default build with the CMVP-validated Go Cryptographic Module v1.0.0 in FIPS 140-3 mode (`GOFIPS140=v1.0.0`, `make build-fips`, [SECURITY.md](SECURITY.md#fips-140-3-mode)) |

`<os>-<arch>`: `linux-amd64`, `linux-arm64`, `darwin-amd64`, `darwin-arm64`. There is no FreeBSD build: the WireGuard library's FreeBSD backend needs cgo, and every release binary is a static build. [`ci/release.sh`](ci/release.sh) builds the same archives locally.

Releases after v2.0.0 also ship a CycloneDX SBOM for each archive, under the same name with `.cdx.json` instead of `.tar.gz`: the Go modules in that binary, their licenses and the Go standard library version. Archives and SBOMs carry a signed build provenance attestation; check a downloaded file with the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify arnika-<version>-<os>-<arch>.tar.gz --repo arnika-project/arnika
```

---

# Documentation

| Document | Contents |
| --- | --- |
| [`QUICKSTART.md`](QUICKSTART.md) | From two hosts to a rotating key: PQC only, then QKD and PQC |
| [Project website](https://arnika-project.github.io/arnika/) | Overview and interactive architecture diagrams ([`docs/archify/`](docs/archify/)) |
| [`KEYCONTROL.md`](KEYCONTROL.md) | Developer guide for the key reader / key writer layer |
| [`docs/pqc-hpke.md`](docs/pqc-hpke.md) | The PQC key agreement (HPKE) that replaces the external PQC provider |
| [`docs/`](docs/) | One document per key reader / key writer backend |
| [`CODEFLOW.md`](CODEFLOW.md) | The inter-peer key exchange protocol, step by step |
| [`KMS.md`](KMS.md) | KMS simulators: doronicum, and the deprecated bundled one |
| [`docs/skip.md`](docs/skip.md) | The SKIP key reader (`draft-singh-skip-00`) |
| [`SECURITY.md`](SECURITY.md) | Security policy, threat scope, deployment checklist |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Contribution guidelines |
| [`INSTALL.md`](INSTALL.md) | Step-by-step deployment guide: Ubuntu, build from source, systemd, two peers |
| [`ci/local-darwin/README.md`](ci/local-darwin/README.md) | Two-peer lab on one macOS host, used to check rotation across all modes |

---

# Install golang

Arnika requires **Go 1.27.5+** (the `go` directive in `go.mod`). Distribution packages are usually older than that, so install the
official toolchain from [go.dev/dl](https://go.dev/dl/):

## Ubuntu / Debian (amd64)

```bash
GOVER=1.27.5            # or any newer release
curl -fsSLO https://go.dev/dl/go${GOVER}.linux-amd64.tar.gz
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go${GOVER}.linux-amd64.tar.gz
export PATH=/usr/local/go/bin:$PATH
```

```shell
$ go version
go version go1.27.5 linux/amd64
```

> [!CAUTION]
> The golang version shipped by older distributions does not meet the requirements. Building with
> a too-old toolchain fails while reading `go.mod`:
>
> ```shell
> $ go version
> go version go1.18.1 linux/amd64
> $ make build
> /home/arnika/arnika/go.mod:3: invalid go version '1.27.5': must match format 1.23
> ```

---

# Build binaries from source

> [!NOTE]
> Prebuilt release archives are listed under [Quick start](#quick-start). There is no KMS simulator
> archive: use [doronicum](https://github.com/arnika-project/doronicum). To build from source:

Following steps are required to build the binaries from source.

The binaries can be copied to the target system (matching architecture) or directory and executed.
No further dependencies are required, all necessary libraries are statically linked, and the binaries are self-contained.

The configuration for **Arnika** is done via environment variables.

# compile Arnika

```bash
git clone git@github.com:arnika-project/arnika.git
cd arnika
go mod tidy
make build
```

```shell
nean@qcicat01:~/arnika$ make build
Building arnika
CGO_ENABLED=0 GOEXPERIMENT=runtimesecret GOFIPS140=off go build -trimpath -ldflags "-w -s -extldflags=-Wl,-Bsymbolic -X 'main.Version=v2.0.0-45-g9da5031' -X 'main.APPName=arnika'"  -o build/arnika .
```

The result is a single binary `arnika` located in the new created subdirecory `build` (`build/arnika`).

`make build` selects the **netlink** key writer plus the QKD key reader, both chosen at
compile time via build tags, one tag per family:

```bash
make build                                             # all defaults: netlink + kms + pqc-hpke
make build-netlink                                     # netlink writer (explicit)
make build-mikrotik                                    # MikroTik RouterOS REST API writer
make build-pqc-only                                    # qkd_none: no QKD client, 40 % smaller
make build-fips                                        # FIPS 140-3 mode, validated Go Cryptographic Module v1.0.0
make build BUILD_TAGS="wireguard_mikrotik qkd_none"    # long form, any combination
```

The full tag list, including the namespaced netlink writer
(`wireguard_netlink_netns`), is the build tag reference in
[`KEYCONTROL.md`](KEYCONTROL.md#build-tag-reference); see [`docs/`](docs/) for
the individual backends.

```shell
./build/arnika
=== Arnika Configuration ===
Arnika Mode:              QkdAndPqcRequired
FIPS 140-3 Mode:          off
Arnika Interval:          2m0s
Arnika Role:              primary
Arnika PSK:               (set, 44 bytes)
Arnika Peer Address:      127.0.0.1:9999
Arnika Peer Timeout:      500ms
KMS URL:                  http://localhost:8080/api/v1/keys/CONSB
KMS HTTP Timeout:         10s
KMS Backoff Max Retries:  5
KMS Backoff Base Delay:   100ms
KMS Retry Interval:       1m0s
Client Certificate:       (not configured)
Private Key:              (not configured)
CA Certificate:           (not configured)
PQC key agreement:        ENABLED (pqc-hpke)
PQC round interval:       2m0s
PQC round timeout:        30s
PQC max key age:          4m0s (2.0 x round interval)
WireGuard Interface:      qcicat0
WireGuard Peer PublicKey: ****************=
Max Clock Skew:           1m0s
============================
time=2026-11-20T15:11:12.464+01:00 level=INFO msg="requesting a new QKD key" role=primary kms=http://localhost:8080/api/v1/keys/CONSB
time=2026-11-20T15:11:12.466+01:00 level=INFO msg="serving this interval" role=primary interval=359036774
time=2026-11-20T15:11:12.573+01:00 level=INFO msg="round agreed a fresh PQC key" role=primary component=pqc-hpke round=359036774 as=initiator
time=2026-11-20T15:11:13.001+01:00 level=INFO msg="HKDF derivation completed for the QKD+PQC key" role=primary
time=2026-11-20T15:11:13.001+01:00 level=INFO msg="sending the key_id to the peer" role=primary key_id=ffffffff-97f0-4522-a54f-f56abbb4a579 peer=127.0.0.1:9999
```

The backup, started with `LISTEN_ADDRESS`, prints `Arnika Role: backup`, its listen address and
the rate limit instead of the peer address, and logs the other half of each exchange:

```shell
time=2026-11-20T15:11:12.154+01:00 level=INFO msg="UDP server started" role=backup address=127.0.0.1:9999
time=2026-11-20T15:11:12.573+01:00 level=INFO msg="round agreed a fresh PQC key" role=backup component=pqc-hpke round=359036774 as=responder
time=2026-11-20T15:11:13.001+01:00 level=INFO msg="received a key_id from the peer" role=backup key_id=ffffffff-97f0-4522-a54f-f56abbb4a579 peer=127.0.0.1:60303
time=2026-11-20T15:11:13.001+01:00 level=INFO msg="requesting the QKD key for the peer's key_id" role=backup key_id=ffffffff-97f0-4522-a54f-f56abbb4a579 kms=http://localhost:8080/api/v1/keys/CONSA
```

> [!NOTE]
> The startup banner redacts `ARNIKA_PSK`, printing only its length.

## QKD KMS simulator

> [!IMPORTANT]
> **[doronicum](https://github.com/arnika-project/doronicum) is the KMS simulator for Arnika from now on**: ETSI GS QKD 014 strict, with built-in (mutual) TLS, and `qkdpki` for the certificates. Start it with Docker or from a [release binary](https://github.com/arnika-project/doronicum/releases):
>
> ```bash
> docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/arnika-project/doronicum:latest
> LISTEN=127.0.0.1:8080 doronicum
> ```
>
> The bundled simulator below (`tools/mock.go`) is **deprecated**, kept for backwards compatibility, and will be removed in a future release.

### compile the deprecated bundled simulator

```bash
git clone git@github.com:arnika-project/arnika.git
cd arnika
go build -o build/kms ./tools
```

The result is a single binary `kms` located in the `build` subdirectory (`build/kms`). The
simulator does not use `runtime/secret`, so `GOEXPERIMENT` is not required to build it.

> [!Note]
> **kms** aka `mock` was originally designed to test **Arnika** and not intended to be a certified ETSI014 Simulator.
>
> Since v2.x it follows the ETSI014 request formats, but not every rule: [ci/test-kms.sh](ci/test-kms.sh) finds it re-delivering keys, not checking the SAE and answering 404 where ETSI014 asks for 400 (see [`KMS.md`](KMS.md#known-simulator-limitations)); doronicum passes every check.
> It has been sucessfully tested with commercial security appliances from various vendors such as **Palo Alto** or **MikroTik**. For more details contact <quantum@xbc-digital.com>
>
>
> pseudo values are used:
>
> * `http` only, no TLS
> * `CONSA` and `CONSB` as **SAE**
> * `key` and `key_ID`
> * key `size=256`
> * key `number=1`
>
> The listen address, debug logging and an outage simulation are configurable — `LISTEN=host:port`
> (default `:8080`), `DEBUG=true` and `FREEZE=CONSA|CONSB|both`. Everything else requires a source change.
> Its key material is `SHA-256(key_ID)`, so it is never secret: test use only. See [`KMS.md`](KMS.md) for the full
> endpoint matrix, ETSI GS QKD 014 compliance notes and test requests.

---

# Start Dev Environment

## Start QKD KMS Simulator

With doronicum (preferred):

```bash
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/arnika-project/doronicum:latest
```

To start the deprecated bundled simulator using Go instead:

```bash
go run tools/mock.go
```

Or, if you have already compiled the binary:

```bash
build/kms
```

The QKD KMS simulator is now accessible at `http://127.0.0.1:8080`.

## Start Arnika #1 (backup)

```bash
LISTEN_ADDRESS=127.0.0.1:9999 \
ARNIKA_PSK="<same shared secret on both peers>" \
INTERVAL=120s \
KMS_URL="http://localhost:8080/api/v1/keys/CONSA" \
WIREGUARD_INTERFACE=qcicat0 \
WIREGUARD_PEER_PUBLIC_KEY="****************=" \
build/arnika
```

## Start Arnika #2 (primary)

```bash
SERVER_ADDRESS=127.0.0.1:9999 \
ARNIKA_PSK="<same shared secret on both peers>" \
INTERVAL=120s \
KMS_URL="http://localhost:8080/api/v1/keys/CONSB" \
WIREGUARD_INTERFACE=qcicat0 \
WIREGUARD_PEER_PUBLIC_KEY="****************=" \
build/arnika
```

# Configuration

Arnika must be configured via environment variables. Defaults below are the values from
[`config/config.go`](config/config.go); variables marked ✅ have no default and Arnika refuses to
start without them.

## Peer roles and inter-peer channel

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `SERVER_ADDRESS` | one of the two | none | Set **only on the PRIMARY**: `host:port` of the BACKUP, its `LISTEN_ADDRESS`. Setting it makes this node the PRIMARY, which fetches each QKD key (`enc_keys`), sends the key ID, initiates every PQC round and opens no port |
| `LISTEN_ADDRESS` | one of the two | none | Set **only on the BACKUP**: `host:port` it listens on for the peer channel (UDP), e.g. `0.0.0.0:9999`. Setting it makes this node the BACKUP, which resolves each key ID (`dec_keys`), ACKs it and answers every PQC round. Setting both or neither is a startup error |
| `ARNIKA_PSK` | ✅ | — | Shared secret authenticating and encrypting the peer channel, minimum 32 bytes. **Must be identical on both peers** — see the warning below |
| `ARNIKA_PEER_TIMEOUT` | ➖ | `500ms` | PRIMARY only. Wait before the first resend of the key ID, doubled for each further resend; after the third send the PRIMARY resends every 15s, which keeps a NAT mapping in front of it open. The PRIMARY waits for the peer's ACK, which confirms the peer installed the key, until the end of the current `INTERVAL` |
| `INTERVAL` | ➖ | `10s` | Interval between key rotations, aligned to the wall clock (multiples of `INTERVAL` since the Unix epoch), so peer clocks must agree to well under a second. **Must be the same on both peers**; align with the WireGuard rekey interval (`120s`) |
| `RATE_LIMIT` | ➖ | calculated | BACKUP only. Max authenticated packets per source IP per `RATE_WINDOW`. Unset, Arnika sizes it from `RATE_WINDOW`, `INTERVAL`, `PQC_ROUND_INTERVAL` and the protocol's own frame and retry counts (137 at `INTERVAL=5s` with PQC on and a one-minute window). Setting it is an operator override, and a value below the calculated budget starts with a warning naming both numbers |
| `RATE_WINDOW` | ➖ | `1m` | Window for the per-IP rate limit. Must be positive |
| `MAX_CLOCK_SKEW` | ➖ | `1m` | Accepted timestamp deviation (replay protection), at least `1s` because timestamps are whole seconds. Requires clocks in sync between peers |
| `LOG_LEVEL` | ➖ | `info` | `debug`, `info`, `warn` or `error`. Read before the rest of the configuration, because process hardening logs first. `debug` includes one line per rejected datagram, which flood traffic can drive: raise it only while diagnosing |

> [!WARNING]
> `ARNIKA_PSK` is mandatory and has **no default**: Arnika refuses to start if it is unset or
> shorter than 32 bytes. An empty value would derive both the HMAC and AES keys of the peer
> channel from the empty string, making them computable by anyone able to reach
> `LISTEN_ADDRESS`. Generate it with `openssl rand -base64 32`, distribute it out of band, and
> set the same value on both peers. A chosen passphrase is not acceptable.

> [!NOTE]
> Only the BACKUP needs to be reachable: the PRIMARY starts every exchange and the BACKUP answers
> to the source address of each authenticated packet, so the PRIMARY may sit behind NAT. Arnika
> keeps its own NAT mapping open while it waits for an ACK; the WireGuard tunnel behind that NAT
> still needs `PersistentKeepalive` on the PRIMARY's side.

## Key reader — QKD / KMS (ETSI GS QKD 014 or SKIP)

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `KMS_PROTOCOL` | ➖ | `etsi014` | `etsi014` or `skip` (case-insensitive). Must match on both peers |
| `SKIP_REMOTE_SYSTEM_ID` | Conditional | — | Required when `KMS_PROTOCOL=skip` and QKD is active. The peer's KP identifier. Ignored for `etsi014` and `MODE=PqcOnly` |
| `KMS_URL` | Conditional | — | Required when QKD is active. For ETSI GS QKD 014, the endpoint naming the **other** peer's SAE, e.g. `https://kms.example:8443/api/v1/keys/CONSB`. For SKIP, the KP **base URL without `/key`**, e.g. `https://kp.example.com:8200`. Use HTTPS in production. Ignored in `MODE=PqcOnly`; in `qkd_none` builds it must be unset unless that mode is used |
| `KMS_HTTP_TIMEOUT` | ➖ | `10s` | HTTP timeout for one KMS / KP request attempt. Must be positive. A request including all its retries is also capped at `INTERVAL` |
| `KMS_BACKOFF_MAX_RETRIES` | ➖ | `5` | Retry attempts per failed KMS / KP request. Must not be negative; `0` means a single attempt |
| `KMS_BACKOFF_BASE_DELAY` | ➖ | `100ms` | First backoff delay; must be positive; grows exponentially per retry |
| `KMS_RETRY_INTERVAL` | ➖ | `INTERVAL / 2` | Wait before the PRIMARY asks the KMS / KP again after a failed request, within the same `INTERVAL` |
| `CERTIFICATE` | ➖* | _(none)_ | Client certificate presented to the **KMS / KP** |
| `PRIVATE_KEY` | ➖* | _(none)_ | Private key for `CERTIFICATE` |
| `CA_CERTIFICATE` | ➖* | _(none)_ | CA bundle used to verify the **KMS / KP** certificate |

> [!NOTE]
> \* These three are **all-or-nothing**: set all three for client-certificate authentication, or
> none of them for a plain HTTPS client that validates the KMS / KP against the system root store
> (TLS 1.2 minimum). Setting only some of them is a startup error. When all three are set,
> `CA_CERTIFICATE` _replaces_ the system roots, so the KMS / KP certificate must be issued by that CA.
> Unreadable files, or a `CA_CERTIFICATE` without a PEM certificate, abort startup.
>
> They apply to the KMS / KP connection **only** — the inter-peer channel is not TLS and does not use
> them; it is protected by `ARNIKA_PSK`.
>
> The KMS / KP client honours the standard `http_proxy` / `https_proxy` / `no_proxy` environment
> variables.

### TLS to the KMS / KP: TLS 1.3 with post-quantum key exchange

The KMS / KP client uses Go's TLS defaults with TLS 1.2 as the minimum, so nothing needs configuring:

- **TLS 1.3 first**, with a post-quantum hybrid key exchange (ML-KEM, FIPS 203) whenever the KMS / KP
  offers one: `X25519MLKEM768` (offered first), `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`
  (CNSA 2.0). These are the groups [doronicum](https://github.com/arnika-project/doronicum)
  offers, and against doronicum Arnika negotiates `TLS 1.3 TLS_AES_128_GCM_SHA256 X25519MLKEM768`.
- **TLS 1.2 fallback** for a KMS / KP without TLS 1.3, with ECDHE. TLS 1.2 has no post-quantum key
  exchange.
- **ML-DSA client certificates** (FIPS 204, e.g. `qkdpki setup … --key mldsa65`) work with TLS 1.3
  only; a TLS 1.2 KMS / KP fails the handshake. The FIPS build cannot load them (see
  [SECURITY.md](SECURITY.md#fips-140-3-mode)).
- Not offered: pure `MLKEM1024`; a KMS / KP that accepts only that group fails the handshake.
- A KMS / KP that offers only classical groups (`X25519`, `P-256`, `P-384`) or only TLS 1.2 is accepted
  without a warning. To see what was negotiated, check the KMS / KP side: doronicum logs it in each
  `[DEBUG] [TLS]` line with `DEBUG=true`, and `qkdpki check` prints it.

## Key reader — PQC

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `PQC_ENABLED` | ➖ | `true` | The **pqc-hpke** key agreement: Arnika negotiates the PQC key with its peer over the existing socket, using HPKE (RFC 9180) with MLKEM1024-P384. No external daemon, no key on disk, no new port. **On by default** — set `false` to run QKD-only |
| `PQC_ROUND_INTERVAL` | ➖ | `INTERVAL` | Period of one agreement round |
| `PQC_MAX_KEY_AGE` | ➖ | `2 × PQC_ROUND_INTERVAL` | Staleness threshold for the agreed key. **Must be longer than `PQC_ROUND_INTERVAL`**, or the key is stale for part of every healthy round; this is rejected at startup with both values in the error |
| `PQC_ROUND_TIMEOUT` | ➖ | `INTERVAL / 4` | Per-round deadline; must be shorter than `PQC_ROUND_INTERVAL` |
| `MODE` | ➖ | `QkdAndPqcRequired` | `QkdAndPqcRequired`, `AtLeastQkdRequired`, `AtLeastPqcRequired`, `PqcOnly` or `EitherQkdOrPqcRequired` — see the mode table above. `PqcOnly` disables QKD at runtime, independent of build tags |

These settings choose between the readers **compiled into** the binary. The QKD
reader is selected by build tag (`qkd_kms` / `qkd_none`), and a `MODE` that
demands a reader the binary does not have is rejected at startup. A `qkd_none` build carries no KMS / KP client at all, which
makes it about 40 % smaller, exchanges no `key_id`, and rotates the PSK once per
PQC round instead. See [`KEYCONTROL.md`](KEYCONTROL.md).

`PQC_ENABLED`, `PQC_ROUND_INTERVAL` and `MODE` must be identical on both peers.
Because the agreement is on by default, a peer that runs with it disabled while
its partner does not will never contribute PQC material, and the outcome then
depends on `MODE`. See [`docs/pqc-hpke.md`](docs/pqc-hpke.md) for the full
module document.

## Key writer — WireGuard

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `WIREGUARD_INTERFACE` | ✅ | — | WireGuard interface whose peer PSK is rotated, e.g. `qcicat0`. With the MikroTik key writer this is the interface **on the router** |
| `WIREGUARD_PEER_PUBLIC_KEY` | ✅ | — | Public key of the WireGuard peer whose PSK is rotated |

The MikroTik key writer (`wireguard_mikrotik` build tag) adds `MIKROTIK_URL`,
`MIKROTIK_USERNAME`, `MIKROTIK_PASSWORD`, `MIKROTIK_CA_CERTIFICATE`, `MIKROTIK_TLS_INSECURE` and
`MIKROTIK_HTTP_TIMEOUT` — documented in [`docs/wireguard-mikrotik.md`](docs/wireguard-mikrotik.md).
The namespaced netlink writer (`wireguard_netlink_netns`) adds `WIREGUARD_NETNS_PATH` — documented in
[`docs/wireguard-netlink-netns.md`](docs/wireguard-netlink-netns.md).

## Command line

Every setting is an environment variable; the only flags are informational:

| Flag | Effect |
| --- | --- |
| `-version`, `-v` | prints the version (e.g. `arnika version v2.0.0`) and exits |
| `-help`, `-h` | prints the usage and exits |

An unknown flag prints the usage and exits with status 2. The version comes from the build:
`git describe` in the `Makefile`, the tag in `ci/release.sh`, `dev` for a plain `go build`.

---

# Upgrading from v1.x

v2.x does not interoperate with v1.x: the peer channel moved from TCP to an authenticated,
encrypted UDP protocol. Stop both peers, upgrade both, then start them again. Configuration
changes:

| v1.x | v2.x |
| --- | --- |
| Both peers set `LISTEN_ADDRESS` **and** `SERVER_ADDRESS`, optional `ARNIKA_ID` | Exactly one per peer: `SERVER_ADDRESS` on the PRIMARY, `LISTEN_ADDRESS` on the BACKUP. `ARNIKA_ID` is ignored with a warning |
| Plain, unauthenticated TCP between peers | `ARNIKA_PSK` is mandatory, identical on both peers, at least 32 bytes |
| PQC key read from `PQC_PSK_FILE` (external provider) | PQC key agreed in-band (`PQC_ENABLED`, on by default); `PQC_PSK_FILE` is no longer read |
| Default `MODE=AtLeastQkdRequired` | Default `MODE=QkdAndPqcRequired`: both keys mandatory. Set `MODE=AtLeastQkdRequired` to keep the v1 behaviour |
| `KMS_URL` always required | Not needed for `MODE=PqcOnly`; in `qkd_none` builds it must be unset unless `MODE=PqcOnly` |
| — | New optional settings: `ARNIKA_PEER_TIMEOUT`, `RATE_LIMIT`, `RATE_WINDOW`, `MAX_CLOCK_SKEW`, `LOG_LEVEL`, `PQC_ROUND_INTERVAL`, `PQC_ROUND_TIMEOUT`, `PQC_MAX_KEY_AGE` |

Logs are now structured (`log/slog` text format, e.g. `level=INFO msg="..." role=primary`); update
any log-scraping rules accordingly.

---

# Credits

## CANCOM Converged Services GmbH (CCS)

The initial **Arnika** prototype and earlier versions were developed within the research activities of [CANCOM Converged Services GmbH](https://www.cancom.at/en/industry-focus/provider) as part of the [QCI-CAT](https://qci-cat.at/) project, and the source code was released under the [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) license.

## XBC Digital GmbH (XBC)

In Q2 2026, some of the people behind **Arnika** moved to [XBC Digital GmbH](https://xbc-digital.com/quantum-communication), which has contributed to the project since then.

## WireGuard project

[WireGuard](https://www.wireguard.com/) is an extremely simple fast and modern VPN that utilizes state-of-the-art cryptography.

[WireGuard](https://www.wireguard.com/) is designed as a general purpose VPN for running on embedded interfaces and super computers alike, fit for many different circumstances.

[WireGuard](https://www.wireguard.com/) uses state-of-the-art cryptography, like the Noise protocol framework, Curve25519, ChaCha20, Poly1305, BLAKE2, SipHash24, HKDF, and secure trusted constructions. It makes conservative and reasonable choices and has been reviewed by cryptographers.

[WireGuard](https://www.wireguard.com/) supports the use of an optional 256-bit (32-byte) preshared key (PSK) as an additional layer of security. The preshared key (PSK) is combined with the ephemeral keys generated during the initial handshake using the HKDF (HMAC-based Key Derivation Function). When a preshared key (PSK) is not used, the preshared key value used internally is an all-zero string of 32 bytes.

To ensure perfect forward secrecy (**PFS**) and minimizing the impact of key compromise [WireGuard](https://www.wireguard.com/) re-keying timer is **120 seconds** or **2^60 messages**.

Refer to [WireGuard](https://www.wireguard.com/) Homepage [https://www.wireguard.com/protocol/] and Whitepaper [https://www.wireguard.com/papers/wireguard.pdf] for more technical details.

[WireGuard Source Code Repositories and Official Projects](https://www.wireguard.com/repositories/)

[WireGuard](https://www.wireguard.com/) is free and open-source software (FOSS) and licensed under GPLv2.

[WireGuard](https://www.wireguard.com/) and the [WireGuard](https://www.wireguard.com/) **logo** are registered trademarks of Jason A. Donenfeld.

## Rosenpass

Many thanks to the [**Rosenpass**](https://github.com/rosenpass/rosenpass) project.

## QCI-CAT

Building on the long research experience of Austrian institutions in the field of quantum technologies, the project [QCI-CAT](https://qci-cat.at/) aims at an adoption of modern encryption technology based on QKD for highly secure communication between public authorities.

[QCI-CAT](https://qci-cat.at/) will investigate and verify new security applications for public authorities, such as secret sharing and message authentication.

Additionally, [QCI-CAT](https://qci-cat.at/) will also leverage a research testbed for new technological approaches such as the combination of post-quantum encryption with QKD, long-distance QKD with secured trusted nodes and field trials of quantum repeaters.
<br/>

This project has received funding from the [DIGITAL-2021-QCI-01 Digital European Program](https://ec.europa.eu/info/funding-tenders/opportunities/portal/screen/opportunities/topic-details/digital-2021-qci-01-deploy-national) under Project number No 101091642 and the [National Foundation for Research, Technology and Development](https://www.stiftung-fte.at/).

## AIT Austrian Institute of Technology

[AIT Austrian Institute of Technology (AIT)](https://www.ait.ac.at/) is Austria’s largest research and technology organization.
The institute takes a leading position in the Austrian innovation system and a key role in Europe.
With its expertise of handling large EU quantum communication projects such as [OPENQKD](https://openqkd.eu/), [AIT](https://www.ait.ac.at/) will coordinate [QCI-CAT](https://qci-cat.at/) from an administrative point, as well as act as the technical manager and project lead.

## Amon Koike

Special thanks to **Amon Koike** for:

* building, hosting and maintaining a live demo page **[PQC-QKD Hybrid PoC](https://pqc-qkd-hybrid.daemons.jp/)**,
* extensive testing of Arnika against real WireGuard and strongSwan deployments,
* and his collaboration on the Arnika project.

## Status

[![CI](https://github.com/arnika-project/arnika/actions/workflows/ci.yml/badge.svg)](https://github.com/arnika-project/arnika/actions/workflows/ci.yml)
[![Release (Go 1.27)](https://github.com/arnika-project/arnika/actions/workflows/release-go127.yml/badge.svg)](https://github.com/arnika-project/arnika/actions/workflows/release-go127.yml)
[![Dependency Graph](https://github.com/arnika-project/arnika/actions/workflows/dependabot/update-graph/badge.svg)](https://github.com/arnika-project/arnika/actions/workflows/dependabot/update-graph)
[![Dependabot Updates](https://github.com/arnika-project/arnika/actions/workflows/dependabot/dependabot-updates/badge.svg)](https://github.com/arnika-project/arnika/actions/workflows/dependabot/dependabot-updates)



# License

**Arnika** is licensed under the [Apache License 2.0](LICENSE). Copyright 2024-2025 CANCOM Converged Services GmbH and 2025-2026 [XBC-Digital GmbH], the Arnika Project contributors. Redistributions, modified or not, must keep the attribution in [NOTICE](NOTICE) (Apache-2.0 §4(d)).

**XBC brand.** The XBC name and logo and the XBC corporate design of the PDF manuals (layout, colours, typography) are © 2026 XBC-Digital GmbH, all rights reserved. They are not part of this repository and are not licensed under the Apache License 2.0. The published manuals may be passed on unmodified. Forks and derived works build their documentation without them (Apache-2.0 §6 grants no rights in names, trademarks or logos). Device integration know-how (XBC-Digital intellectual property) is not part of this repository or its releases; it is available through XBC-Digital's commercial services.

If you use **Arnika** in a product, a publication, research or a proof of concept, please credit the **Arnika Project**; [CITATION.cff](CITATION.cff) has the citation (GitHub: "Cite this repository").
