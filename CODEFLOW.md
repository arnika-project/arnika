# CODEFLOW.md

## Arnika Key Exchange Protocol – Code Flow

This document describes the step-by-step code flow of the Arnika key exchange protocol, including a flow diagram and references to the relevant code sections.

The exchange runs over **UDP** from the PRIMARY to the BACKUP's `LISTEN_ADDRESS`, which the PRIMARY
knows as its `SERVER_ADDRESS` (`transport/server.go`). The BACKUP answers to the source address of
each authenticated packet, so only the BACKUP needs to be reachable. Every packet is signed and encrypted with keys derived from the shared secret
`ARNIKA_PSK`, which therefore must be identical on both peers — see
[`SECURITY.md`](SECURITY.md#inter-peer-channel-authentication-arnika_psk).

---

## Flow Diagram

```mermaid
sequenceDiagram
    participant KA as KMS (PRIMARY site)
    participant P as Arnika PRIMARY
    participant B as Arnika BACKUP
    participant KB as KMS (BACKUP site)

    Note over P,B: 1. Fixed roles from the configuration<br/>SERVER_ADDRESS set: PRIMARY; LISTEN_ADDRESS set: BACKUP
    P->>KA: 2. GetNewKey
    KA-->>P: 3. key_id + key
    P->>B: 4. DATA(key_id), signed + AES-256-GCM encrypted
    B->>B: 5. HMAC → timestamp → type → copy check → rate limit → decrypt → key_id checks
    Note over P,B: 5a. every path on which the QKD key does not arrive is handed to MODE:<br/>invalidate where QKD is required, else leave the PSK to the PQC timer
    B->>B: 6. enqueue on the bounded QKD queue (8 slots), no ACK yet<br/>a full queue drops the key_id unanswered and the PRIMARY resends
    B->>KB: 7. GetKeyByID(key_id)
    alt key available
        KB-->>B: 8. key
        B->>B: 9. setPSK = buildPSK + writePSK<br/>the new PSK is now live on the BACKUP
        B-->>P: 10. ACK(key_id, PQC round), signed + encrypted, means "installed from this round"
        P->>P: 11. accept only an ACK that verifies and names this key_id,<br/>then buildPSK from the same PQC round and writePSK
        Note over P,B: both ends switch within one packet of each other,<br/>not a whole KMS request apart
    else KMS error or unknown key_id
        KB-->>B: 8. error
        B->>B: 9. no PSK is installed
        B--xP: 10. no ACK is sent
        P->>P: 11. no ACK by the end of INTERVAL → 5a (nothing to clear: the probe PSK was discarded before sending)
        Note over P,B: neither end moved to the new key
    end
    opt ACK lost, PRIMARY resends
        P->>B: 4. DATA(same key_id) after ARNIKA_PEER_TIMEOUT, then after twice that<br/>then every 15s until the end of INTERVAL, which keeps a NAT mapping open
        B-->>P: 10. ACK to every sender of the current key_id once it is installed<br/>no second KMS request, only a new key_id is enqueued
    end
    Note over P,B: a BACKUP interval that ends with no key_id at all takes the 5a path too
```

---

## Step-by-Step Code Flow

### 1. **Fixed Roles**

- **Where:** `config/config.go` (`Parse`, `IsPrimary()`), `main.go` (`runPrimary`, `runBackupWatchdog`)
- **What:** The role follows from the configuration: the node with `SERVER_ADDRESS` is the PRIMARY, the node with `LISTEN_ADDRESS` the BACKUP, and setting both or neither is a startup error. The PRIMARY runs no listener; the BACKUP runs no client.
- **Why:** Only one node can start an exchange, so there is nothing to elect and no race between two PRIMARYs. The PRIMARY talks only to the address it is given and the BACKUP only answers to the source of an authenticated packet, so the PRIMARY can sit behind NAT and opens no port.
- **Requires:** the same `ARNIKA_PSK` and the same `INTERVAL` on both peers, and clocks in sync to well under a second: the PRIMARY rotates and the BACKUP expects a key ID on interval boundaries taken from the wall clock (`intervalAt`), and the PQC fallback below installs on a wall-clock instant too.

### 2. **PRIMARY Requests Key from KMS**

- **Where:** `main.go`, via `services.KeyReaderService` (`repositories/kms/kms.go`)
- **What:** PRIMARY node requests a new key from the Key Management Server (KMS).
- **Why:** Only PRIMARY initiates key rotation.

### 3. **KMS Returns Key**

- **Where:** `repositories/kms/kms.go`
- **What:** KMS responds with the new key.
- **Why:** PRIMARY needs the key to start the exchange.

### 4. **PRIMARY Sends DATA Packet**

- **Where:** `transport/server.go` (`transport.SendKeyID`), `auth/auth.go` (`PacketData`, `Encrypt`, `Packet.Marshal`)
- **What:** PRIMARY encrypts the key ID with AES-256-GCM, signs the packet with HMAC-SHA256, and sends it to BACKUP.
- **Why:** Single roundtrip. Only the key *identifier* crosses the peer link — the key itself never does, each side fetches it from its own KMS.

### 5. **BACKUP Verifies DATA, Decrypts Key**

- **Where:** `transport/server.go` (`Serve`'s read loop), `auth/auth.go` (`UnmarshalPacket`, `Verify`, `Decrypt`)
- **What:** BACKUP verifies the HMAC signature, checks the timestamp, drops any type other than DATA and PQC, recognises a copy of a datagram it already processed, charges the rate limit, decrypts the payload, then drops an empty key_id or a replayed older one.
- **Why:** Layered security: decryption only after authentication passes, and the rate limit only after it too, because the source IP is forgeable and spoofed junk must not spend the peer's budget.

### 5a. **A Failing Key Source Reaches `MODE`**

- **Where:** `main.go` (`shouldSetPSKOnQKDFailure`, `setPSK`)
- **What:** Every path on which the QKD key does not arrive is handed to `setPSK` with a nil QKD key so `MODE` decides: invalidate the tunnel where QKD is mandatory, carry on from the PQC key where it is optional. That covers the PRIMARY's KMS request failing, an empty `key_id`, a PRIMARY that gets no ACK for its `key_id` (step 11), a failing lookup by `key_id`, and a **BACKUP interval that ends without a `key_id` from the peer** - checked once at the end of the interval, which is why the `gotKeyID` flag (`runBackupWatchdog`) is taken with an atomic `Swap(false)`: reading and consuming in one step is what keeps a single signal from being counted twice.
- **Why:** These paths used to return to the interval ticker instead, which left the whole fallback and fail-closed logic in `setPSK` unreachable and the superseded PSK installed. In a QKD-optional mode the local tick deliberately does *not* set a new PSK: a separate backup timer owns the PSK there, on the instant both peers derive from the wall clock (`nextPQCSetPSKAt`), because setting one on a local tick as well put the two peers on different keys. That timer arms itself only after `2 x INTERVAL` without a QKD key and then renews every `PQC_ROUND_INTERVAL` until the KMS returns — two intervals and not one, because a single late or lost key usually reaches only one of the two peers, and switching on it would leave them on different PSKs. This relies on both peers' clocks being synchronized closely enough (see "PQC Key Agreement Round" below).

### 6. **BACKUP Enqueues the Key ID**

- **Where:** `transport/server.go` (`transport.QKDQueueDepth`), `main.go` (`result` channel)
- **What:** The read loop hands a new decrypted key ID to a bounded queue with a non-blocking send, together with the reply that later carries the ACK. A full queue drops the identifier unanswered, logs a throttled warning without key material, and lets the sender resend it.
- **Why:** The worker below performs the KMS request and the key-writer operation synchronously. A blocking hand-off stalled the read loop for the length of a KMS outage, and with it every PQC frame arriving on the same socket - far longer than `PQC_ROUND_TIMEOUT`. The queue is bounded because unbounded buffering would only accumulate identifiers whose keys are superseded by the time they are served.

### 7. **Worker Requests Key from KMS**

- **Where:** `transport/server.go` (`transport.RunKeyIDWorker`), `main.go`, `repositories/kms/kms.go`
- **What:** One worker drains the queue and requests the key from KMS using the key ID.
- **Why:** Ensures both nodes have the same key. One worker and not a pool: the channel is FIFO, so a single consumer is what keeps the PSK writes in the order the peer sent the identifiers. It returns on the server's `done` channel, so it cannot outlive the listener.

### 8. **KMS Returns Key**

- **Where:** `repositories/kms/kms.go`
- **What:** KMS responds with the key.
- **Why:** Synchronizes key material.

### 9. **BACKUP Sets New Key in WireGuard**

- **Where:** `main.go` (`setPSK`), via `services.KeyWriterService` and the selected key writer adapter ([`repositories/wgnetlink/`](repositories/wgnetlink/), [`repositories/wgmikrotik/`](repositories/wgmikrotik/))
- **What:** The worker updates the WireGuard PSK; the PRIMARY does the same in step 11 once the ACK arrives. In hybrid mode the QKD key is first combined with the PQC key via `kdf.DeriveKey` (HKDF-SHA3-256). The adapter port is a **single** method, `SetPSK(psk []byte)`. Everything that holds for every writer lives in the service: it serialises the writes, and `InvalidateTunnel` generates the fresh random 32-byte key that tears the session down.
- **Why:** Secure VPN communication. Three details are deliberate. The port takes bytes and not a base64 string, so the PSK never becomes an immutable Go string that could not be cleared afterwards; the one adapter whose transport needs a string encodes at its own boundary, where RouterOS' JSON body makes it unavoidable. `InvalidateTunnel` is in the service and not in each adapter because "a fresh random 32-byte key" is the same rule for all of them, and three copies of it had already drifted onto two different random sources. The write lock is in the service for the same reason: the QKD rotation and the wall-clock fallback timer both reach it from their own goroutines, and an adapter that needs two requests to get there - the RouterOS one resolves the peer, then patches it - could otherwise resolve for one call and write for the other.

### 10. **BACKUP Sends ACK Packet**

- **Where:** `transport/server.go` (`transport.RunKeyIDWorker`, `KeyIDRequest.Ack`)
- **What:** The worker sends the ACK **only after** the PSK from step 9 is configured. The ACK carries the key ID and the PQC round the BACKUP derived its PSK from (none when it used no PQC key), encrypted like the DATA packet. A failed KMS request or PSK write sends no ACK. Only a new key ID is enqueued. Every sender of the current key ID, the PRIMARY's resend or a raced copy, is answered from that outcome: acknowledged once it is installed, ignored if it failed, never a second KMS request.
- **Why:** The PRIMARY installs its own PSK only on the ACK, so the two ends switch within one packet of each other instead of the BACKUP's whole KMS request apart. That matters for key writers without their own session handshake, and it keeps a failed lookup on the BACKUP from leaving the PRIMARY on a key the BACKUP does not have. The key ID in the ACK keeps a stale or replayed ACK from confirming a different key.

### 11. **PRIMARY Verifies ACK and Sets New Key**

- **Where:** `transport/server.go` (`transport.SendKeyID`), `main.go` (`setPSK`)
- **What:** PRIMARY accepts only an ACK that verifies and names its key ID, and only then builds its PSK (`buildPSK`) from the QKD key and the PQC round the ACK names, and writes it (`writePSK`). It derives from the BACKUP's round rather than its own latest one, so a PQC round published between the two derivations cannot leave the two ends on different PSKs; the PRIMARY holds that round because, as the initiator, it publishes every round before the BACKUP does, and it keeps the previous round next to the latest. Before it sends, it builds a probe PSK from its own latest round and discards it: a failure on its own side, such as a missing PQC key, takes the 5a decision then and sends nothing, so the BACKUP never installs a key the PRIMARY cannot match. It skips the interval when the KMS answers with less than `ARNIKA_PEER_TIMEOUT` left, and `SendKeyID` sends nothing once the end of the interval has passed, so the peer never installs a key this side has given up on. It resends the DATA packet after `ARNIKA_PEER_TIMEOUT`, then after twice that, and after the last of `udpClientMaxAttempts` quick sends every 15s (`natKeepalive`) until the end of the current `INTERVAL`. Without an ACK by then it takes the failure path of step 5a. It sends from an unconnected socket, so a spoofed ICMP error cannot fail a send or end the wait.
- **Why:** A lost DATA packet is resent quickly, while a BACKUP still waiting for its KMS gets the rest of the interval. The 15s resends keep a NAT mapping in front of the PRIMARY open for the ACK, and `keyIDSendsPerInterval` counts them into the rate-limit budget.

---

## Security Mechanisms in Code

- **HMAC-SHA256:** Used for all packet signatures (`Sign`, `Verify`), keyed by `ARNIKA_PSK` with domain separation (`deriveHMACKey`). The domain is the sender's role: `auth.DirectionFor` gives the PRIMARY `DirPrimary` to sign with and `DirBackup` to verify against, and the BACKUP the reverse. The two directions are therefore keyed differently, so a peer cannot be made to accept its own packet reflected back at it, and swapping the two surfaces as an authentication failure rather than as silent acceptance.
- **AES-256-GCM:** Used for encrypting key material (`Encrypt`, `Decrypt`), keyed by `ARNIKA_PSK` (`deriveKey`).
- **Rate Limiting:** Per-IP sliding window charged only after the HMAC and timestamp checks; copies of an already-processed datagram share one separate budget, `RATE_LIMIT` packets per `RATE_WINDOW`. The default is calculated, not static: `transport/budget.go` sizes it from `RATE_WINDOW`, `INTERVAL`, `PQC_ROUND_INTERVAL`, whether PQC is enabled, and the transport's own frame and retry counts, since the BACKUP receives every key ID send and every PQC round. A static 30 per minute was below what a healthy pair exchanges at `INTERVAL=5s`, where the budget is 137, so the limiter rejected legitimate frames. An explicit `RATE_LIMIT` remains an operator override and a value below the calculated budget starts with a warning naming both numbers. Unauthenticated traffic costs one HMAC check and never reaches the limiter, nor does a peer's ACK that verifies at this listener, so a spoofed source IP cannot spend the peer's budget; authentication failures are logged at most once per 10s.
- **Timestamp Validation:** Replay protection over a ±`MAX_CLOCK_SKEW` window, default ±1m, at least 1s; the check compares bounds, so no timestamp can overflow it. The BACKUP also drops DATA stamped before its current wall-clock interval, so a key ID captured before a restart is not taken again after it, even from a PRIMARY whose clock leads.
- **One PSK writer at a time:** every build-then-write of the PSK on a node holds `pskMu`, and the PQC fallback re-checks whether it is still due under that lock, so a QKD install and a PQC-only install cannot interleave.
- **Key_id Replay:** the listener drops a packet stamped before it started, and a key_id that differs from the newest one but carries an older timestamp, since the PRIMARY sends a newer key_id on a later whole second. Every legitimate send re-encrypts under a fresh GCM nonce, so a repeated HMAC tag is a copy: it is answered but never processed twice. A sender of the current key_id, the real one or a raced copy, gets an ACK once it is installed; a copy of a PQC frame is dropped before the handler.
- **Startup validation:** `cfg.ValidateKeySources(qkdCompiled)` runs directly after `Parse`, before any key is due, and rejects a configuration the compiled-in readers cannot serve: `KMS_URL` missing while a QKD reader is active, `KMS_URL` set in a `qkd_none` build outside `PqcOnly`, or a `MODE`/`PQC_ENABLED` pair naming key material this binary cannot produce. `PqcOnly` disables QKD regardless of build tag. Readers are chosen by build tag ([`KEYCONTROL.md`](KEYCONTROL.md)), so without this a mismatch would surface as an invalidated tunnel every single interval instead of one error at startup.
- **Zeroization:** All sensitive key material is handled inside `runtime/secret.Do` blocks to minimize memory exposure. This requires `GOEXPERIMENT=runtimesecret` at build time. `secret.Do` erases registers, stack and unreachable heap allocations **only on `linux/amd64` and `linux/arm64`**; on every other platform it just calls its function. `main()` probes this at startup (`secret.Enabled()` from inside a `Do` block, since it reports the nesting depth) and logs a warning when the erasure is inert, so a build for an unsupported `GOARCH` cannot silently look hardened. The WireGuard PSK additionally never becomes a Go string on the netlink path: the key writer port takes `[]byte` precisely so that the buffer stays clearable, for the same reason `ARNIKA_PSK` is held as `[]byte` on `config.Config`.
- **Process hardening:** `hardening.Process()` (`hardening/hardening_linux.go`) runs before the configuration is read, so `ARNIKA_PSK` never exists in an exposed process. It sets `PR_SET_DUMPABLE=0` (no core dump; `/proc/<pid>/{mem,environ,maps}` become root-owned and `ptrace` attach needs `CAP_SYS_PTRACE`), `RLIMIT_CORE=0` (a piped `kernel.core_pattern` ignores the dumpable flag), and `mlockall(MCL_CURRENT|MCL_FUTURE)` to keep key material out of swap. Each step is best effort and failures are logged, not fatal: a container without `CAP_IPC_LOCK` must still rekey its tunnel. `mlockall` needs `CAP_IPC_LOCK` or `LimitMEMLOCK=infinity`, since the limit is charged against locked address space and Go reserves ~1.2 GB of arena; a refused lock is safe because `MCL_FUTURE` only takes effect once `mlockall` succeeds.
- **Secret lifetime:** `ARNIKA_PSK` is held as `[]byte` on `config.Config`, not `string`: Go strings are immutable, so a secret held as one cannot be overwritten and every consumer needing bytes would leave a fresh unclearable heap copy behind on each interval and each PQC round. `main()` drops the variable from the environment with `os.Unsetenv` after parsing and wipes the field via `cfg.ZeroSecrets()` on shutdown. `os.Unsetenv` prevents inheritance by a child process but does **not** scrub `/proc/<pid>/environ`, which reflects the environment as of `execve`; `PR_SET_DUMPABLE=0` is what makes that unreadable.

---

## PQC Key Agreement Round (`pqc-hpke`)

Unless `PQC_ENABLED=false`, a second exchange runs over the same socket as one
additional packet type (`PacketPQC`), producing the PQC half of the PSK. It is
independent of the QKD flow above: `setPSK()` simply consumes whichever key is
current.

In a binary built with `qkd_none` this exchange is the *only* key source: there
is no `key_id` to send; a `key_id` that arrives anyway, from a peer built with a QKD reader or running a different `MODE`, is drained and logged as a warning rather than left to fill the shared queue. `main()` sets the
PSK once per round, at the midpoint of the window in which `Run` never
publishes, which is `nextPQCSetPSKAt`. Both peers derive that instant from the
wall clock alone, with no message between them to confirm it, so unlike the
QKD rekey instant it is the same on both sides only if their clocks are kept
in sync (see [INSTALL.md](INSTALL.md) for NTP setup); a clock drifting too
far apart can shift a peer onto a different round or have it straddle a
publish. See [`KEYCONTROL.md`](KEYCONTROL.md) for the reader build tags.

Three messages, two round trips, in the same send-and-wait-for-the-reply shape
`transport.SendKeyID` uses for the key id. The initiator owns the schedule, the retries and
the timeout; the responder is driven entirely by the messages it receives.

```mermaid
stateDiagram-v2
  state "Initiator" as I {
    [*] --> AwaitReply: round due - keypair generated, public key sent
    AwaitReply --> Deriving: enc + responder tag received
    AwaitReply --> Failed: no reply after three attempts
    Deriving --> Confirming: Export succeeded, 32 bytes
    Deriving --> Failed: NewRecipient or Export error
    Confirming --> Publishing: responder tag matches (constant-time), own tag sent
    Confirming --> Failed: tag mismatch - divergent keys
    Publishing --> [*]: publish, zero the exported key and enc
    Failed --> [*]: log, keep the previous key until PQC_MAX_KEY_AGE
  }
  state "Responder" as R {
    [*] --> Encapsulating: public key received
    Encapsulating --> AwaitTag: enc + own tag sent, reply stored for retries
    Encapsulating --> Dropped: malformed public key
    AwaitTag --> Published: initiator tag matches (constant-time)
    AwaitTag --> Dropped: tag mismatch - nothing published
    AwaitTag --> AwaitTag: public key retried - stored reply resent
  }
```

Following properties are worth stating explicitly:

- **Nothing is published before confirmation succeeds.** ML-KEM decapsulation
  never fails - a malformed encapsulation returns a pseudorandom key rather than
  an error - so the confirmation tags are the only thing standing between a
  corrupted message and a silently divergent PSK. Each tag is bound to its
  sender's role, so neither direction can be satisfied by echoing back the tag
  it just received.
- **The PRIMARY initiates every round** and the BACKUP only answers, the same
  fixed roles as for the key ID, so exactly one of them initiates.
- **The register keeps the highest round, not the last publish.** At startup the
  round for the current index and the round for the next boundary are both due,
  and the two publishes need not land in the same order on both peers. Keeping
  the last one could leave them on different keys and two different PSKs;
  keeping the highest round is order-independent.
- **Unless the published key is stale, in which case a confirmed lower round
  becomes the new baseline.** Round numbers come from wall time, so a backward
  clock step across a boundary leaves every newly confirmed round below the
  published one: without this the old key aged out, `GetNewKey()` began failing,
  and no lower round could replace it until wall time caught up or the process
  restarted. Staleness is read from the monotonic clock (`time.Since`), so the
  step that caused the problem cannot hide it, and the reset zeroes the
  superseded key under the same write lock as any other publication. Nothing
  else is relaxed: confirmation, the timestamp check and the
  `[current-1, current+1]` round window still apply, so a malformed,
  unauthenticated, out-of-window or unconfirmed lower round is never published.
  `HandleFrame` also abandons a round in flight once it falls outside that
  window, since its confirmation tag could no longer be accepted.
- **A failed round publishes nothing.** The previous key stays live until
  `PQC_MAX_KEY_AGE` (`2 x PQC_ROUND_INTERVAL` by default, and required to be
  longer than one round interval), after which `GetNewKey()` errors and the existing `Mode`
  logic decides. No new fail-closed policy is introduced.
- **A retried public key is answered from the stored reply**, never by
  encapsulating again. A second encapsulation would agree a second key for the
  same round, and whichever reply reached the initiator first would decide which
  key it confirmed while the responder kept the other.
- **The HPKE private key is not zeroed, because it cannot be.** The round zeroes
  the exported 32-byte key and the encapsulation, and `publish` zeroes the key it
  supersedes. The per-round decapsulation key is not zeroable: `hpke.PrivateKey`
  exposes only `KEM()`, `Bytes()` and `PublicKey()`, with no destroy method, so
  it stays in the heap until the GC reclaims it. Recovering it would additionally
  require the round's encapsulation off the wire, and an attacker who can read
  Arnika's heap can read the published key directly, so this widens no realistic
  attack. See [Security Mechanisms in Code](#security-mechanisms-in-code) for the
  process hardening that keeps the heap unreadable in the first place.

See [`docs/pqc-hpke.md`](docs/pqc-hpke.md) for the full module document.

---

## References

- **Packet Structure & Marshalling:**
  See `auth/auth.go` (`Packet`, `Marshal`, `UnmarshalPacket`)
- **Encryption/Decryption:**
  See `auth/auth.go` (`Encrypt`, `Decrypt`)
- **Signature Handling:**
  See `auth/auth.go` (`Sign`, `Verify`)
- **Key Derivation (peer channel):**
  See `auth/auth.go` (`deriveKey`, `deriveHMACKey`)
- **Key Derivation (hybrid QKD+PQC PSK):**
  See `kdf/kdf.go` (`DeriveKey`, HKDF-SHA3-256)
- **Configuration and roles:**
  See `config/config.go` (`Parse`, `IsPrimary`) and [`README.md`](README.md#configuration)
- **Key reader / key writer adapters:**
  See [`KEYCONTROL.md`](KEYCONTROL.md)

---
