# Arnika quick start

From two hosts with WireGuard to a pre-shared key that Arnika rotates on both ends, in two steps:

1. **[PQC only](#part-1-pqc-only-no-qkd-needed)** (`MODE=PqcOnly`): Arnika agrees a post-quantum key with its peer (HPKE with ML-KEM-1024 and P-384) and installs it as the WireGuard pre-shared key. Nothing else is needed: no QKD, no KMS. Anyone can run this right away.
2. **[QKD and PQC](#part-2-qkd-and-pqc-the-default-mode)** (`MODE=QkdAndPqcRequired`, the default): Arnika also fetches a QKD key over ETSI GS QKD 014 and mixes both keys (HKDF-SHA3-256), so the tunnel stays secure if either source is broken. Here [doronicum](https://github.com/arnika-project/doronicum) simulates the QKD key management system (KMS); a real KMS takes its place later with a different URL and certificates.

The commands are copy and paste. Placeholders in angle brackets (`<BOB_IP>`) are values you fill in. For services, every setting and production use, see [INSTALL.md](INSTALL.md) and the [configuration table](README.md#configuration).

| Host | Role | WireGuard address | Listens on |
| --- | --- | --- | --- |
| **Alice** | PRIMARY: starts every key exchange | `10.10.0.1` | UDP 51820 (WireGuard) |
| **Bob** | BACKUP: answers | `10.10.0.2` | UDP 51820 (WireGuard), UDP 9999 (Arnika) |

**What you need:** two Linux hosts (amd64 or arm64; macOS works too) with root access, `wireguard-tools` (`wg`, `wg-quick`), `curl`, and clocks in sync (NTP): Arnika rotates on the wall clock. Alice must reach Bob on UDP 9999, and the hosts each other on UDP 51820.

**Tools for secrets and certificates:** [`qkdpki`](https://github.com/arnika-project/doronicum/blob/main/docs/QKDPKI.md), doronicum's PKI tool, makes the shared secret (Part 1) and the certificates (Part 2). Every step also shows the `openssl` command that does the same.

---

## Part 1: PQC only, no QKD needed

### 1. Install Arnika and qkdpki (both hosts)

The latest release for this host, checked against the release's checksums:

```bash
mkdir -p ~/arnika-lab && cd ~/arnika-lab
ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
OS=$(uname -s | tr A-Z a-z)
V=$(curl -fsSL -o /dev/null -w '%{url_effective}' https://github.com/arnika-project/arnika/releases/latest | sed 's#.*/##')
curl -fsSLO "https://github.com/arnika-project/arnika/releases/download/$V/arnika-$V-$OS-$ARCH.tar.gz"
curl -fsSLO "https://github.com/arnika-project/arnika/releases/download/$V/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf "arnika-$V-$OS-$ARCH.tar.gz"
sudo install -m 0755 "arnika-$OS-$ARCH" /usr/local/bin/arnika
```

And `qkdpki`, from the latest [doronicum release](https://github.com/arnika-project/doronicum/releases):

```bash
D=$(curl -fsSL -o /dev/null -w '%{url_effective}' https://github.com/arnika-project/doronicum/releases/latest | sed 's#.*/##')
curl -fsSLO "https://github.com/arnika-project/doronicum/releases/download/$D/qkdpki-$D-$OS-$ARCH.tar.gz"
curl -fsSL -o SHA256SUMS.doronicum "https://github.com/arnika-project/doronicum/releases/download/$D/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS.doronicum
tar -xzf "qkdpki-$D-$OS-$ARCH.tar.gz" "qkdpki-$OS-$ARCH"
sudo install -m 0755 "qkdpki-$OS-$ARCH" /usr/local/bin/qkdpki
```

The Arnika archive is the default build: QKD and PQC, so Part 2 needs no other Arnika binary. For setups that never use QKD, `arnika-pqc-only-<version>-<os>-<arch>.tar.gz` leaves the QKD key reader out. To rotate the key on a MikroTik router instead, use `arnika-mikrotik-<version>-linux-arm64.tar.gz` and [docs/wireguard-mikrotik.md](docs/wireguard-mikrotik.md).

### 2. A WireGuard tunnel (both hosts)

Skip this step if the two hosts already have a WireGuard tunnel; use its interface name and the peer's public key below.

Each host makes its key pair:

```bash
wg genkey | tee wg.key | wg pubkey > wg.pub
cat wg.pub      # give this public key to the other host
```

On **Alice**, `/etc/wireguard/wg0.conf` (`sudo tee /etc/wireguard/wg0.conf`):

```ini
[Interface]
PrivateKey = <ALICE_PRIVATE_KEY>
Address = 10.10.0.1/24
ListenPort = 51820

[Peer]
PublicKey = <BOB_PUBLIC_KEY>
AllowedIPs = 10.10.0.2/32
Endpoint = <BOB_IP>:51820
PersistentKeepalive = 25
PresharedKey = <ALICE_DUMMY_PSK>
```

On **Bob**, the same with his own private key, `Address = 10.10.0.2/24`, Alice's public key, `AllowedIPs = 10.10.0.1/32`, `Endpoint = <ALICE_IP>:51820` and his own dummy PSK.

The `PresharedKey` is a placeholder that Arnika replaces. Each host makes its own with `wg genpsk`, so the two never match:

```bash
wg genpsk      # a different dummy PSK on each host; never copy it to the other one
```

> [!IMPORTANT]
> Always configure a non-matching dummy PSK up front. Without one, WireGuard handshakes without a PSK and the tunnel carries data with classical keys only, before Arnika has set a post-quantum one. With non-matching PSKs, the handshake fails and no data goes through the tunnel until Arnika installs the same post-quantum PSK on both hosts. Arnika talks to its peer over the underlay network (`<BOB_IP>:9999`), not through the tunnel, so the dummy PSK doesn't block it.

Bring it up on both:

```bash
sudo wg-quick up wg0
```

The tunnel is up, but `ping 10.10.0.2` fails for now: the PSKs don't match yet. It starts working in step 6.

### 3. The shared secret (once)

Arnika authenticates and encrypts its own peer channel with a secret both hosts share, `ARNIKA_PSK` (at least 32 bytes). Make it once and copy it to the other host over a secure channel:

```bash
qkdpki rand              # 32 random bytes in base64
openssl rand -base64 32  # or the same with openssl
```

### 4. Configure Arnika

The settings go into a file, so the secret never shows up in a process list.

On **Bob** (BACKUP), `~/arnika-lab/arnika.env`:

```bash
LISTEN_ADDRESS="0.0.0.0:9999"
MODE="PqcOnly"
INTERVAL="30s"
ARNIKA_PSK="<ARNIKA_PSK>"
WIREGUARD_INTERFACE="wg0"
WIREGUARD_PEER_PUBLIC_KEY="<ALICE_PUBLIC_KEY>"
```

On **Alice** (PRIMARY), `~/arnika-lab/arnika.env`:

```bash
SERVER_ADDRESS="<BOB_IP>:9999"
MODE="PqcOnly"
INTERVAL="30s"
ARNIKA_PSK="<ARNIKA_PSK>"
WIREGUARD_INTERFACE="wg0"
WIREGUARD_PEER_PUBLIC_KEY="<BOB_PUBLIC_KEY>"
```

On both: `chmod 600 ~/arnika-lab/arnika.env`.

| Setting | Why |
| --- | --- |
| `LISTEN_ADDRESS` / `SERVER_ADDRESS` | the role: exactly one host listens (BACKUP), the other one names it (PRIMARY) |
| `MODE="PqcOnly"` | the PQC key only, no QKD and no KMS |
| `INTERVAL` | how often the key changes, the same on both hosts. 30 seconds shows it quickly; in production match WireGuard's rekey time, `120s` |
| `ARNIKA_PSK` | the shared secret from step 3, identical on both hosts |
| `WIREGUARD_INTERFACE`, `WIREGUARD_PEER_PUBLIC_KEY` | which WireGuard peer gets the key |

### 5. Start Arnika (Bob first, then Alice)

```bash
cd ~/arnika-lab
sudo sh -c 'set -a; . ./arnika.env; set +a; exec arnika'
```

Root is needed to set the WireGuard key. Arnika prints its settings (the secret only as its length) and then logs every exchange. Leave it running.

### 6. Check

Every 30 seconds both hosts install the same new key. Compare a fingerprint of it on both, rather than the key itself:

```bash
sudo wg show wg0 preshared-keys | awk '{print $2}' | sha256sum | cut -c1-16
```

The two fingerprints are the same and change every interval. Now data goes through the tunnel, and it keeps working through every change: `ping 10.10.0.2` on Alice. If a rotation fails, Arnika sets a random PSK and the tunnel stops carrying data again. If you stop Arnika, the last key stays in place. Alice's log shows each interval as:

```text
level=INFO msg="round agreed a fresh PQC key" role=primary component=pqc-hpke round=… as=initiator
level=INFO msg="HKDF derivation completed for the PQC-only key" role=primary
level=INFO msg="PSK configured on WireGuard interface" role=primary iface=wg0 peer=…
```

Done: the WireGuard tunnel is protected by a post-quantum key that changes every 30 seconds.

---

## Part 2: QKD and PQC, the default mode

The same two hosts, now with a QKD key as well. Each host gets a KMS (here doronicum), the way QKD hardware comes as a pair: **kme-a** on Alice serves SAE `sae-a`, **kme-b** on Bob serves `sae-b`. Like the two ends of a real QKD link, they share a secret and compute the same keys from it, so they need no connection to each other. Arnika talks to its KMS over HTTPS with client certificates, as with a real KMS.

### 1. Install doronicum (both hosts)

From the same doronicum release as `qkdpki` ([Part 1, step 1](#1-install-arnika-and-qkdpki-both-hosts), which also set `OS`, `ARCH` and `D`):

```bash
cd ~/arnika-lab
curl -fsSLO "https://github.com/arnika-project/doronicum/releases/download/$D/doronicum-$D-$OS-$ARCH.tar.gz"
sha256sum -c --ignore-missing SHA256SUMS.doronicum
tar -xzf "doronicum-$D-$OS-$ARCH.tar.gz" "doronicum-$OS-$ARCH"
sudo install -m 0755 "doronicum-$OS-$ARCH" /usr/local/bin/doronicum
```

Or with Docker: `ghcr.io/arnika-project/doronicum:latest` holds doronicum and qkdpki.

### 2. The link secret and the certificates (on Alice, once)

The two KMEs share a secret, `KEY_SEED`:

```bash
doronicum seed > seed.txt     # or: openssl rand -hex 32 > seed.txt
```

The certificates: a CA, a server certificate for each KME (valid for `localhost` and `127.0.0.1`, where Arnika reaches it) and a client certificate for each SAE (its common name is the SAE ID):

```bash
qkdpki setup kme-a kme-b client:sae-a client:sae-b
```

It writes them to `pki/certs/`, where doronicum looks by default. Copy the seed and Bob's files to Bob, into the same paths under `~/arnika-lab`: `seed.txt`, `pki/certs/ca.crt`, `pki/certs/server-kme-b.crt`, `pki/certs/server-kme-b.key`, `pki/certs/client-sae-b.crt`, `pki/certs/client-sae-b.key`. `ca.key` stays on Alice.

<details>
<summary>The same certificates with openssl</summary>

```bash
mkdir -p pki/certs && cd pki/certs
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
  -keyout ca.key -out ca.crt -subj "/CN=Arnika lab CA"
for kme in kme-a kme-b; do
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout server-$kme.key -subj "/CN=$kme" |
    openssl x509 -req -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 -out server-$kme.crt \
      -extfile <(printf 'subjectAltName=DNS:%s,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n' $kme)
done
for sae in sae-a sae-b; do
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout client-$sae.key -subj "/CN=$sae" |
    openssl x509 -req -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 -out client-$sae.crt \
      -extfile <(printf 'extendedKeyUsage=clientAuth\n')
done
cd ../..
```

</details>

### 3. Start the KMS

On **Alice** (kme-a):

```bash
cd ~/arnika-lab
NODE=a KEY_SEED=$(cat seed.txt) TLS_LISTEN=127.0.0.1:8444 doronicum
```

On **Bob** (kme-b), the same with `NODE=b`. Leave both running (or add `&`).

`NODE` picks the end of the link; `TLS_LISTEN` is the HTTPS port for the SAEs, with client certificates. The certificates come from `pki/certs/` by default. Check it from Alice, as SAE `sae-a` asking about its peer `sae-b`:

```bash
curl -s --cacert pki/certs/ca.crt --cert pki/certs/client-sae-a.crt --key pki/certs/client-sae-a.key \
  https://127.0.0.1:8444/api/v1/keys/sae-b/status; echo
# or: qkdpki check 127.0.0.1:8444 --client sae-a --get /api/v1/keys/sae-b/status
```

### 4. Configure Arnika for QKD

In `arnika.env` on both hosts, remove the `MODE="PqcOnly"` line (the default, `QkdAndPqcRequired`, needs both keys) and add the KMS. `KMS_URL` names the **other** host's SAE, as ETSI GS QKD 014 defines it.

On **Alice**:

```bash
KMS_URL="https://127.0.0.1:8444/api/v1/keys/sae-b"
CERTIFICATE="pki/certs/client-sae-a.crt"
PRIVATE_KEY="pki/certs/client-sae-a.key"
CA_CERTIFICATE="pki/certs/ca.crt"
```

On **Bob**:

```bash
KMS_URL="https://127.0.0.1:8444/api/v1/keys/sae-a"
CERTIFICATE="pki/certs/client-sae-b.crt"
PRIVATE_KEY="pki/certs/client-sae-b.key"
CA_CERTIFICATE="pki/certs/ca.crt"
```

### 5. Restart Arnika and check

Stop Arnika on both hosts (Ctrl-C) and start it again as in [Part 1, step 5](#5-start-arnika-bob-first-then-alice), Bob first. Its settings now show the KMS and `QkdAndPqcRequired`. Each interval, Alice asks kme-a for a QKD key and sends Bob its key ID, Bob fetches the same key from kme-b, and both mix it with the PQC key. The fingerprints from [Part 1, step 6](#6-check) are the same on both hosts again, and the doronicum terminals show one request per interval each. Alice's log now shows each interval as:

```text
level=INFO msg="requesting a new QKD key" role=primary kms=https://127.0.0.1:8444/api/v1/keys/sae-b
level=INFO msg="serving this interval" role=primary interval=…
level=INFO msg="HKDF derivation completed for the QKD+PQC key" role=primary
level=INFO msg="sending the key_id to the peer" role=primary key_id=… peer=<BOB_IP>:9999
level=INFO msg="HKDF derivation completed for the QKD+PQC key" role=primary
level=INFO msg="PSK configured on WireGuard interface" role=primary iface=wg0 peer=…
```

The first derivation checks the mode before Alice sends the key ID; the second builds the key she installs once Bob confirms it. The PQC round (`round agreed a fresh PQC key`) runs on its own schedule, so its line can appear anywhere in between.

Done: the tunnel's key now needs both QKD and PQC.

### From the simulator to real QKD

Replace doronicum with your QKD system: `KMS_URL` points at your KME, with the SAE IDs your QKD vendor configured, and `CERTIFICATE`, `PRIVATE_KEY` and `CA_CERTIFICATE` are the files it issued (or let it sign a CSR, `qkdpki sign`). Nothing else changes. To check what a KME presents before connecting Arnika: `qkdpki check <kme>:<port> --ca ca.crt --client <your certificate> --get /api/v1/keys/<peer SAE>/status`.

## Next

| To | Read |
| --- | --- |
| run Arnika and the KMS as services | [INSTALL.md](INSTALL.md) |
| every setting, the modes and their failure behaviour | [README.md](README.md#configuration) |
| the PQC agreement in detail | [docs/pqc-hpke.md](docs/pqc-hpke.md) |
| MikroTik routers | [docs/wireguard-mikrotik.md](docs/wireguard-mikrotik.md) |
| doronicum and qkdpki | [doronicum](https://github.com/arnika-project/doronicum), [KMS.md](KMS.md) |
