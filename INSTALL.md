# Arnika Quantum-Secure VPN Installation Guide

Manual installation of Arnika and its dependencies on Ubuntu, for a pair of peers named **Alice**
and **Bob** joined by a single WireGuard tunnel.

## Table of Contents

- [Arnika Quantum-Secure VPN Installation Guide](#arnika-quantum-secure-vpn-installation-guide)
  - [Table of Contents](#table-of-contents)
  - [Prerequisites](#prerequisites)
  - [Ubuntu System Configuration](#ubuntu-system-configuration)
  - [Wireguard Installation](#wireguard-installation)
  - [PQC key provider Installation](#pqc-key-provider-installation)
  - [Build from Source](#build-from-source)
  - [KMS Installation](#kms-installation)
  - [Arnika Installation](#arnika-installation)
  - [Tools Installation](#tools-installation)
  - [Service Management](#service-management)
  - [Verification](#verification)

## Prerequisites

- Ubuntu operating system
- Root or sudo access
- Internet connectivity
- Pre-generated Wireguard keys for both hosts (private keys, public keys, and PSK)
- A shared Arnika peer secret (`ARNIKA_PSK`) — one value used on **both** hosts, generated with
  `openssl rand -base64 32`. It is mandatory and must be at least 32 bytes: Arnika refuses to
  start otherwise, and a chosen passphrase is not acceptable
- (Optional) KMS client certificates, if your KMS requires mutual TLS
- Clocks synchronised by NTP on both hosts (set up below): rotation runs on wall-clock interval
  boundaries
- Build tools to compile Arnika from source: `git`, `make` and a **Go 1.27.4+** toolchain — see
  [Build from Source](#build-from-source)

> [!NOTE]
> This guide installs the default **netlink** key writer, which requires Arnika and WireGuard on
> the same host. To rotate the PSK on a remote MikroTik router instead, build with the
> `wireguard_mikrotik` tag and follow
> [`docs/wireguard-mikrotik.md`](docs/wireguard-mikrotik.md). Building from source requires
> **Go 1.27.4+** and `GOEXPERIMENT=runtimesecret` — see [`KEYCONTROL.md`](KEYCONTROL.md).

## Ubuntu System Configuration

Run on both Alice and Bob:

- Update the package repositories and upgrade installed packages:

  ```bash
  sudo apt update
  sudo apt upgrade -y
  ```

- Install required packages:

  ```bash
  sudo apt install -y net-tools iputils-ping dnsutils socat less vim tmux lsof traceroute tcptraceroute fping htop bash-completion jq iotop apt-transport-https ca-certificates curl
  ```

- Set the timezone:

  ```bash
  sudo timedatectl set-timezone Europe/Vienna
  ```

- Configure time synchronization:

  ```bash
  # Create timesyncd configuration file
  sudo tee /etc/systemd/timesyncd.conf > /dev/null << EOF
  [Time]
  NTP=ntp.ubuntu.com
  FallbackNTP=0.ubuntu.pool.ntp.org 1.ubuntu.pool.ntp.org 2.ubuntu.pool.ntp.org 3.ubuntu.pool.ntp.org
  EOF

  # Enable and restart the timesyncd service
  sudo systemctl restart systemd-timesyncd.service
  sudo timedatectl set-ntp true
  ```

- Configure locale:

  ```bash
  sudo tee /etc/default/locale > /dev/null << EOF
  LANG="en_US.UTF-8"
  LC_TIME="en_US.UTF-8"
  EOF

  sudo localectl set-locale LANG="en_US.UTF-8" LC_TIME="en_US.UTF-8"
  ```

## Wireguard Installation

Run on both Alice and Bob:

- Enable IP forwarding:

  ```bash
  sudo tee /etc/sysctl.d/99-wireguard.conf > /dev/null << EOF
  net.ipv4.ip_forward = 1
  net.ipv4.conf.all.forwarding = 1
  EOF

  sudo sysctl -p /etc/sysctl.d/99-wireguard.conf
  ```

- Install Wireguard:

  ```bash
  sudo apt install -y wireguard wireguard-tools
  ```

- Create the Wireguard configuration files for each host:

  ```bash
  # Create the wireguard directory if it doesn't exist
  sudo mkdir -p /etc/wireguard
  ```

  **For Alice**:

  ```bash
  sudo tee /etc/wireguard/qcicat0.conf > /dev/null << EOF
  [Interface]
  Address = 10.127.254.9/30, fdac::1/64
  ListenPort = 44222
  PrivateKey = <ALICE_PRIVATE_KEY>

  [Peer]
  PublicKey = <BOB_PUBLIC_KEY>
  PresharedKey = <ALICE_DUMMY_PSK>
  AllowedIPs = 100.127.255.210/32, 100.127.255.211/32, 10.127.254.10/32, fdac::/64
  Endpoint = <BOB_IP>:53991
  EOF
  ```

  **For Bob**:

  ```bash
  sudo tee /etc/wireguard/qcicat0.conf > /dev/null << EOF
  [Interface]
  Address = 10.127.254.10/30, fdac::2/64
  ListenPort = 53991
  PrivateKey = <BOB_PRIVATE_KEY>

  [Peer]
  PublicKey = <ALICE_PUBLIC_KEY>
  PresharedKey = <BOB_DUMMY_PSK>
  AllowedIPs = 100.127.255.82/32, 100.127.255.83/32, 10.127.254.9/32, fdac::/64
  Endpoint = <ALICE_IP>:44222
  EOF
  ```

  `<ALICE_DUMMY_PSK>` and `<BOB_DUMMY_PSK>` are placeholders that Arnika replaces: make each on its own host with
  `wg genpsk`, so they never match. With non-matching PSKs no data goes through the tunnel until Arnika
  installs the same post-quantum PSK on both hosts. Without a `PresharedKey`, or with a matching one, the
  tunnel would carry data before that, with classical keys only.

- Set proper permissions and secure the configuration file:

  ```bash
  sudo chmod 600 /etc/wireguard/qcicat0.conf
  ```

- Enable and start the Wireguard service:

  ```bash
  sudo systemctl enable wg-quick@qcicat0
  sudo systemctl start wg-quick@qcicat0
  ```

## PQC key provider Installation

**Nothing to install — no external PQC provider is required.** Arnika agrees the PQC key with its peer itself, using
HPKE (RFC 9180) over the socket it already binds: no daemon to install, no key on disk, no extra
port. It is **enabled by default** on both peers — see
[`docs/pqc-hpke.md`](docs/pqc-hpke.md). To run QKD-only, set `PQC_ENABLED="false"` together with
`MODE="AtLeastQkdRequired"`; the default `MODE=QkdAndPqcRequired` refuses to start without PQC.

Earlier releases read the key via file from an external PQC provider, configured with
`PQC_PSK_FILE`. That mechanism has been removed; the variable is ignored.

## Build from Source

Releases from v2.x on ship prebuilt, statically linked binaries for Linux and macOS (amd64,
arm64): `arnika-<version>-<os>-<arch>.tar.gz`, the PQC-only build `arnika-pqc-only-…`, the FIPS 140-3
build `arnika-fips-…` ([SECURITY.md](SECURITY.md#fips-140-3-mode)) and the MikroTik build
`arnika-mikrotik-<version>-linux-arm64.tar.gz`, with `SHA256SUMS`
([QUICKSTART.md, step 1](QUICKSTART.md#1-install-arnika-and-qkdpki-both-hosts) installs one). To
build from source instead: the binary is self-contained, so build once per architecture and copy
it to both hosts, or repeat these steps on Alice and Bob.

- Install the build dependencies. Go **1.27.4 or newer** is required and distribution packages are
  usually older, so install the official toolchain:

  ```bash
  sudo apt install -y git make curl

  GOVER=1.27.4        # or any newer release from https://go.dev/dl/
  curl -fsSLO https://go.dev/dl/go${GOVER}.linux-amd64.tar.gz
  sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go${GOVER}.linux-amd64.tar.gz
  export PATH=/usr/local/go/bin:$PATH
  ```

  ```shell
  $ go version
  go version go1.27.4 linux/amd64
  ```

- Clone the repository:

  ```bash
  git clone https://github.com/arnika-project/arnika.git ~/arnika
  cd ~/arnika
  ```

- Build Arnika:

  ```bash
  make build
  ```

  The result is `~/arnika/build/arnika`, built with the default **netlink** key writer — the PSK
  is written into a local kernel WireGuard interface, which is what the rest of this guide
  assumes.

  > [!IMPORTANT]
  > Arnika needs `GOEXPERIMENT=runtimesecret` for its `runtime/secret` memory hardening.
  > `make build` sets it; a plain `go build .` fails. To rotate the PSK on a remote MikroTik
  > router instead, build with `make build-mikrotik` and follow
  > [`docs/wireguard-mikrotik.md`](docs/wireguard-mikrotik.md) rather than the steps below.

- Confirm the binary is present and self-contained:

  ```bash
  ls -l build/
  file build/arnika      # "statically linked"
  ```

  To cross-build for another architecture (e.g. on an amd64 workstation for an arm64 host):

  ```bash
  GOOS=linux GOARCH=arm64 make build BINARY_NAME=arnika-linux-arm64
  ```

## KMS Installation

> [!NOTE]
> Only required if you test without a real ETSI GS QKD 014 KMS.
> [doronicum](https://github.com/arnika-project/doronicum) simulates one: one KME on each host,
> **kme-a** on Alice (SAE `sae-a`) and **kme-b** on Bob (SAE `sae-b`), the two ends of one simulated
> QKD link. Like the two devices of a real QKD link, they share a secret, `KEY_SEED`, and each
> computes the same keys from it: nothing is sent between them, so Alice's and Bob's KME need no
> connection to each other. Its keys are pseudo-random and held in memory: test use only.
>
> The bundled simulator (`tools/mock.go`) is deprecated and will be removed in a future release. It
> cannot do this: two separate instances do not share keys, so it only works with both peers on
> one simulator. See [`KMS.md`](KMS.md).

- Once, on either host: make the link secret and copy it to the other host over a secure channel:

  ```bash
  openssl rand -hex 32      # or: doronicum seed
  ```

Run on both Alice and Bob:

- Install the latest doronicum release (pick `linux-amd64` or `linux-arm64`), checksum verified:

  ```bash
  P=linux-amd64
  V=$(curl -fsSL -o /dev/null -w '%{url_effective}' https://github.com/arnika-project/doronicum/releases/latest | sed 's#.*/##')
  curl -fsSLO "https://github.com/arnika-project/doronicum/releases/download/$V/doronicum-$V-$P.tar.gz"
  curl -fsSLO "https://github.com/arnika-project/doronicum/releases/download/$V/SHA256SUMS"
  sha256sum -c --ignore-missing SHA256SUMS
  tar -xzf "doronicum-$V-$P.tar.gz" "doronicum-$P"

  sudo mkdir -p /opt/kms
  sudo install -o root -g root -m 0755 "doronicum-$P" /opt/kms/doronicum
  sudo ln -sf /opt/kms/doronicum /usr/local/sbin/doronicum
  ```

- Create the KME's settings. `NODE` picks the end of the link, `KEY_SEED` is the secret from above
  (the same on both hosts), and `LISTEN` keeps the plain HTTP port on this host:

  **For Alice** (kme-a, SAE `sae-a`):

  ```bash
  sudo tee /opt/kms/kms.env > /dev/null << EOF
  NODE="a"
  KEY_SEED="<SHARED_KEY_SEED>"
  LISTEN="127.0.0.1:8080"
  EOF

  sudo chmod 600 /opt/kms/kms.env
  ```

  **For Bob** (kme-b, SAE `sae-b`): the same with `NODE="b"`.

- Create a systemd service for the KME:

  ```bash
  sudo tee /etc/systemd/system/kms.service > /dev/null << EOF
  # /etc/systemd/system/kms.service
  [Unit]
  Description=doronicum KMS simulator (ETSI GS QKD 014) on http://127.0.0.1:8080

  [Service]
  Type=simple
  EnvironmentFile=/opt/kms/kms.env
  ExecStart=/opt/kms/doronicum
  DynamicUser=yes
  Restart=on-failure

  [Install]
  WantedBy=multi-user.target
  EOF
  ```

- Enable and start the KMS service:

  ```bash
  sudo systemctl daemon-reload
  sudo systemctl enable kms.service
  sudo systemctl start kms.service
  ```

- Check it, as the local SAE asking about the peer's (on Alice `sae-b`, on Bob `sae-a`):

  ```bash
  curl -s http://127.0.0.1:8080/api/v1/keys/sae-b/status; echo     # Alice
  curl -s http://127.0.0.1:8080/api/v1/keys/sae-a/status; echo     # Bob
  ```

> [!TIP]
> To test the KMS connection as with a real KMS, over HTTPS with client certificates (the
> `CERTIFICATE`, `PRIVATE_KEY` and `CA_CERTIFICATE` settings below), make the certificates with
> `qkdpki` (in the same release) and add `TLS_LISTEN`: see doronicum's
> [quick start](https://github.com/arnika-project/doronicum/blob/main/docs/QUICKSTART.md) and
> [manual §3, §4 and §8](https://github.com/arnika-project/doronicum/blob/main/docs/DORONICUM.md#4-a-pair-over-mutual-tls).

## Arnika Installation

Run on both Alice and Bob:

- Create required directories:

  ```bash
  sudo mkdir -p /opt/arnika
  sudo mkdir -p /opt/arnika/kms_certs
  ```

- Install the Arnika binary built in [Build from Source](#build-from-source):

  ```bash
  sudo install -o root -g root -m 0755 ~/arnika/build/arnika /opt/arnika/arnika
  ```

  To upgrade later: `git pull` in `~/arnika`, run `make build` again, then stop the service,
  re-run this `install` command and start the service.

- Create a symlink to the binary:

  ```bash
  sudo ln -sf /opt/arnika/arnika /usr/local/sbin/arnika
  ```

- Copy certificates for KMS (if using KMS mode):

  **For Alice**:

  ```bash
  sudo cp <CA_CERT_FILE> /opt/arnika/kms_certs/ca.crt
  sudo cp <ALICE_CERT_FILE> /opt/arnika/kms_certs/arnika-alice.crt
  sudo cp <ALICE_KEY_FILE> /opt/arnika/kms_certs/arnika-alice.key

  sudo chmod 644 /opt/arnika/kms_certs/*.crt
  sudo chmod 600 /opt/arnika/kms_certs/*.key
  ```

  **For Bob**:

  ```bash
  sudo cp <CA_CERT_FILE> /opt/arnika/kms_certs/ca.crt
  sudo cp <BOB_CERT_FILE> /opt/arnika/kms_certs/arnika-bob.crt
  sudo cp <BOB_KEY_FILE> /opt/arnika/kms_certs/arnika-bob.key

  sudo chmod 644 /opt/arnika/kms_certs/*.crt
  sudo chmod 600 /opt/arnika/kms_certs/*.key
  ```

- Create an environment file for Arnika:

  **For Alice** (PRIMARY: she knows Bob's address, so she starts every exchange and opens no port):

  ```bash
  sudo tee /opt/arnika/arnika.env > /dev/null << EOF
  INTERVAL="120s"
  SERVER_ADDRESS="<BOB_IP>:9999"
  ARNIKA_PSK="<SHARED_ARNIKA_PSK>"
  # KMS client certificate (KMS connection only - not the peer channel):
  CERTIFICATE="/opt/arnika/kms_certs/arnika-alice.crt"
  PRIVATE_KEY="/opt/arnika/kms_certs/arnika-alice.key"
  CA_CERTIFICATE="/opt/arnika/kms_certs/ca.crt"
  KMS_URL="https://<ALICE_KMS_SERVER>:7000/api/v1/keys/arnika-bob"
  WIREGUARD_INTERFACE="qcicat0"
  WIREGUARD_PEER_PUBLIC_KEY="<BOB_WIREGUARD_PUBLIC_KEY>"
  # The PQC key agreement is on by default; uncomment both to run QKD-only
  # (must match on both peers):
  #PQC_ENABLED="false"
  #MODE="AtLeastQkdRequired"
  EOF

  sudo chmod 600 /opt/arnika/arnika.env
  ```

  **For Bob** (BACKUP: he only listens and answers, so UDP port 9999 must reach him):

  ```bash
  sudo tee /opt/arnika/arnika.env > /dev/null << EOF
  INTERVAL="120s"
  LISTEN_ADDRESS="<BOB_IP>:9999"
  ARNIKA_PSK="<SHARED_ARNIKA_PSK>"
  # KMS client certificate (KMS connection only - not the peer channel):
  CERTIFICATE="/opt/arnika/kms_certs/arnika-bob.crt"
  PRIVATE_KEY="/opt/arnika/kms_certs/arnika-bob.key"
  CA_CERTIFICATE="/opt/arnika/kms_certs/ca.crt"
  KMS_URL="https://<BOB_KMS_SERVER>:7000/api/v1/keys/arnika-alice"
  WIREGUARD_INTERFACE="qcicat0"
  WIREGUARD_PEER_PUBLIC_KEY="<ALICE_WIREGUARD_PUBLIC_KEY>"
  # The PQC key agreement is on by default; uncomment both to run QKD-only
  # (must match on both peers):
  #PQC_ENABLED="false"
  #MODE="AtLeastQkdRequired"
  EOF

  sudo chmod 600 /opt/arnika/arnika.env
  ```

  > [!IMPORTANT]
  > Three things must line up between the two peers, or key rotation fails:
  >
  > - **`ARNIKA_PSK` must be identical.** It authenticates and encrypts the peer channel; Arnika
  >   refuses to start without it.
  > - **Exactly one peer sets `SERVER_ADDRESS`, the other `LISTEN_ADDRESS`.** The address a peer
  >   is given decides its role. Two PRIMARYs have nobody to answer them, two BACKUPs nobody to
  >   start an exchange, and both ends then invalidate the tunnel every interval.
  > - **`INTERVAL` must be identical.** Rotations and the BACKUP's wait for a key ID follow the
  >   wall clock in multiples of `INTERVAL`, so different lengths drift the two peers apart.

  <!-- -->

  > [!NOTE]
  > The `KMS_URL` above points at a real KMS. With doronicum from [KMS Installation](#kms-installation)
  > instead, use `http://127.0.0.1:8080/api/v1/keys/sae-b` on Alice and `.../sae-a` on Bob: as with a
  > real KMS, the path names the other SAE (ETSI GS QKD 014). Leave `CERTIFICATE`, `PRIVATE_KEY` and
  > `CA_CERTIFICATE` unset while doronicum serves plain HTTP on `127.0.0.1`.

- Create a systemd service for Arnika:

  ```bash
  sudo tee /etc/systemd/system/arnika.service > /dev/null << EOF
  # /etc/systemd/system/arnika.service
  [Unit]
  Description=Arnika Quantum Secure VPN
  After=wg-quick.target
  Requires=wg-quick.target

  [Service]
  Type=simple
  ExecStart=/opt/arnika/arnika
  EnvironmentFile=/opt/arnika/arnika.env
  Restart=on-failure

  [Install]
  WantedBy=multi-user.target
  EOF
  ```

  > [!NOTE]
  > This unit runs Arnika as `root`, which is acceptable for a lab or PoC. For production, add a
  > dedicated service user with `AmbientCapabilities=CAP_NET_ADMIN`, `LimitMEMLOCK=infinity` (so
  > key material stays out of swap) and the isolation directives from the hardening snippet in
  > [`SECURITY.md`](SECURITY.md).

- Enable and start the Arnika service:

  ```bash
  sudo systemctl daemon-reload
  sudo systemctl enable arnika.service
  sudo systemctl start arnika.service
  ```

## Tools Installation

Run on both Alice and Bob:

- Install required packages for tools:

  ```bash
  sudo apt install -y tmux fping curl iperf3 iftop mtr
  ```

- Create a directory for the tools:

  ```bash
  sudo mkdir -p /opt/arnika-tools
  ```

- Create utility scripts:

  **KMS key request script** (for retrieving and managing keys from the KMS server):

  ```bash
  sudo tee /opt/arnika-tools/keyreq.sh > /dev/null << EOF
  #!/bin/bash

  INPUT="\$1"

  KMS=https://<KMS_SERVER>:7000
  SAE_ID="arnika-bob"  # Use "arnika-alice" on Bob's server

  CACERT="/opt/arnika/kms_certs/ca.crt"
  CERT="/opt/arnika/kms_certs/arnika-alice.crt"  # Use "arnika-bob.crt" on Bob's server
  KEY="/opt/arnika/kms_certs/arnika-alice.key"   # Use "arnika-bob.key" on Bob's server

  if [[ ! -n "\$INPUT" ]]
  then
      echo "Usage: \$0 status, new, <keyid>"
      exit 1
  fi

  if [[ "\$INPUT" == "status" ]]
  then
      echo "STATUS:"
      curl --url \$KMS/api/v1/keys/\$SAE_ID/status --cacert \$CACERT --cert \$CERT --key \$KEY --header "Content-Type: application/json"
  elif [[ "\$INPUT" == "new" ]]
  then
      echo "NEW KEY:"
      curl --url \$KMS/api/v1/keys/\$SAE_ID/enc_keys --cacert \$CACERT --cert \$CERT --key \$KEY --header "Content-Type: application/json"
  else
      echo "KEY_ID:"
      curl --url \$KMS/api/v1/keys/\$SAE_ID/dec_keys?key_ID=\$INPUT --cacert \$CACERT --cert \$CERT --key \$KEY --header "Content-Type: application/json"
  fi
  EOF
  ```

  **Arnika service management script** (for starting/stopping all services):

  ```bash
  sudo tee /opt/arnika-tools/init_arnika.sh > /dev/null << EOF
  #!/bin/bash

  INPUT="\$1"

  if [[ ! -n "\$INPUT" ]]
  then
      echo "Usage: \$0 start, stop, status"
      exit 1
  fi

  if [[ "\$INPUT" == "start" ]]
  then
      echo "start: systemctl start wg-quick@qcicat0 kms arnika"
      systemctl start wg-quick@qcicat0 kms arnika
  elif [[ "\$INPUT" == "stop" ]]
  then
      echo "stop: systemctl stop wg-quick@qcicat0 kms arnika"
      systemctl stop wg-quick@qcicat0 kms arnika
  else
      echo "status: systemctl status wg-quick@qcicat0 kms arnika"
      systemctl status wg-quick@qcicat0 kms arnika
  fi

  echo
  echo "journalctl -f -u wg-quick@qcicat0 -u arnika -u kms"
  echo
  EOF
  ```

  **Wireguard show script** (displays the current Wireguard status):

  ```bash
  sudo tee /opt/arnika-tools/wg-show.sh > /dev/null << EOF
  #!/bin/bash
  wg show
  EOF
  ```

  **Wireguard watch script** (continuously monitors Wireguard status):

  ```bash
  sudo tee /opt/arnika-tools/wg-watch.sh > /dev/null << EOF
  #!/bin/bash
  watch -n 1 wg show
  EOF
  ```

  **Tmux init script** (for starting all services in tmux sessions):

  ```bash
  sudo tee /opt/arnika-tools/init_tmux.sh > /dev/null << EOF
  #!/bin/sh

  wg-quick up qcicat0

  wg showconf qcicat0

  # For KMS mode
  tmux new -d -s kms 'set -a; . /opt/kms/kms.env; set +a; exec /opt/kms/doronicum' \;

  # Arnika: source the env file, so ARNIKA_PSK never appears in a process's command line
  tmux new -d -s arnika 'set -a; . /opt/arnika/arnika.env; set +a; exec /opt/arnika/arnika' \;

  # WG watch
  tmux new -d -s wg 'wg-watch.sh' \;

  # Ping
  # For Alice
  tmux new -d -s ping 'fping -l -D -e -o -s fdac::2' \;
  # For Bob, uncomment:
  # tmux new -d -s ping 'fping -l -D -e -o -s fdac::1' \;
  EOF
  ```

  **Fping init script** (for monitoring connectivity):

  ```bash
  sudo tee /opt/arnika-tools/init_fping.sh > /dev/null << EOF
  #!/bin/bash

  # On Alice:
  fping -l -D -e -o -s fdac::2

  # On Bob (uncomment):
  # fping -l -D -e -o -s fdac::1
  EOF
  ```

  **Iperf init script** (for testing network performance):

  ```bash
  sudo tee /opt/arnika-tools/init_iperf.sh > /dev/null << EOF
  #!/bin/bash

  # On Alice (server):
  iperf3 -s

  # On Bob (client, uncomment):
  # iperf3 -c 10.127.254.9
  EOF
  ```

  **Tcpdump init script** (for capturing and analyzing packets):

  ```bash
  sudo tee /opt/arnika-tools/init_tcpdump.sh > /dev/null << EOF
  #!/bin/bash

  tcpdump -i qcicat0 -n
  EOF
  ```

- Make the scripts executable and create symlinks:

  ```bash
  sudo chmod 750 /opt/arnika-tools/*.sh

  sudo ln -sf /opt/arnika-tools/keyreq.sh /usr/local/sbin/keyreq.sh
  sudo ln -sf /opt/arnika-tools/wg-show.sh /usr/local/sbin/wg-show.sh
  sudo ln -sf /opt/arnika-tools/wg-watch.sh /usr/local/sbin/wg-watch.sh
  sudo ln -sf /opt/arnika-tools/init_arnika.sh /usr/local/sbin/init_arnika.sh
  sudo ln -sf /opt/arnika-tools/init_tmux.sh /usr/local/sbin/init_tmux.sh
  sudo ln -sf /opt/arnika-tools/init_fping.sh /usr/local/sbin/init_fping.sh
  sudo ln -sf /opt/arnika-tools/init_iperf.sh /usr/local/sbin/init_iperf.sh
  sudo ln -sf /opt/arnika-tools/init_tcpdump.sh /usr/local/sbin/init_tcpdump.sh
  ```

## Service Management

Manage all services with the `init_arnika.sh` script:

```bash
# Start all services
init_arnika.sh start

# Check status of all services
init_arnika.sh status

# Stop all services
init_arnika.sh stop
```

Or individually with `systemctl`:

```bash
# Wireguard
sudo systemctl status wg-quick@qcicat0
sudo systemctl start wg-quick@qcicat0
sudo systemctl stop wg-quick@qcicat0

# KMS (KMS mode)
sudo systemctl status kms
sudo systemctl start kms
sudo systemctl stop kms

# Arnika
sudo systemctl status arnika
sudo systemctl start arnika
sudo systemctl stop arnika
```

To run the services in separate tmux sessions instead:

```bash
init_tmux.sh
```

Attach to a session with:

```bash
tmux attach -t <session>   # kms, arnika, wg or ping
```

## Verification

- Check that all services are running:

  ```bash
  init_arnika.sh status
  ```

- Verify Wireguard configuration:

  ```bash
  wg-show.sh
  ```

- If using KMS, check key status:

  ```bash
  keyreq.sh status
  ```

- Check logs for any issues:

  ```bash
  journalctl -u wg-quick@qcicat0
  journalctl -u kms
  journalctl -u arnika
  ```

  > [!NOTE]
  > The startup banner redacts `ARNIKA_PSK`, printing only its length.

- Verify that key rotation works:

  ```bash
  journalctl -u arnika -f | grep -E 'role=(primary|backup)'
  ```

  Alice must log `role=primary` and `msg="sending the key_id to the peer"`, Bob `role=backup`
  and `msg="received a key_id from the peer"`, and both must log
  `msg="PSK configured on WireGuard interface"` every interval. If Bob never receives a key ID,
  check that `ARNIKA_PSK` and `INTERVAL` are identical and that UDP port 9999 reaches Bob.

- Confirm WireGuard is actually receiving a PSK:

  ```bash
  sudo wg show qcicat0 preshared-keys
  ```

  `(none)` means the PSK was never installed — the tunnel is running without quantum
  protection. The value must change every interval; compare a digest of it on both hosts rather
  than the key itself (see [`docs/wireguard-netlink.md`](docs/wireguard-netlink.md#confirm-the-psk-is-rotating)).

- Test connectivity between Alice and Bob:

  **On Alice**:

  ```bash
  # Ping Bob's IPv6 address
  ping fdac::2

  # Ping Bob's IPv4 address
  ping 10.127.254.10
  ```

  **On Bob**:

  ```bash
  # Ping Alice's IPv6 address
  ping fdac::1

  # Ping Alice's IPv4 address
  ping 10.127.254.9
  ```

- Test network performance (optional):

  **On Alice**:

  ```bash
  init_iperf.sh
  ```

  **On Bob**:

  ```bash
  # Edit the script first to uncomment the client line
  init_iperf.sh
  ```

Installation is complete on both hosts. Before going to production, work through the deployment
checklist in [`SECURITY.md`](SECURITY.md) — it covers service users and capabilities, the
`ARNIKA_PSK` handling, certificate validation and log sensitivity.
