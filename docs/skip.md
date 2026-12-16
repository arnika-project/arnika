# SKIP Protocol Integration

SKIP (Secure Key Integration Protocol) provides an alternative key management
interface for Arnika. This adapter implements **draft-singh-skip-00** and
integrates a SKIP-compatible Key Provider (KP) as a managed key reader. It
implements both `services.KeyReader` and `services.KeyResolver`, so keys carry
an identifier that the peer can use to retrieve the same key from its own KP.

SKIP is selected at runtime with `KMS_PROTOCOL=skip`. The default is
`KMS_PROTOCOL=etsi014` (ETSI GS QKD 014).

## Configuration

To use SKIP instead of ETSI GS QKD 014, configure:

| Environment Variable | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `KMS_PROTOCOL` | ➖ | `etsi014` | `etsi014` or `skip` (case-insensitive). Must match on both peers. |
| `KMS_URL` | ✅ | — | SKIP KP **base URL**, without `/key`, e.g. `https://kp.example.com:8200`. Use HTTPS in production. |
| `SKIP_REMOTE_SYSTEM_ID` | Conditional | — | Required when `KMS_PROTOCOL=skip` and QKD is active. The **peer's KP identifier**. Ignored for `etsi014` and in `MODE=PqcOnly`. |
| `KMS_HTTP_TIMEOUT` | ➖ | `10s` | HTTP timeout for one request attempt. Must be positive. |
| `KMS_BACKOFF_MAX_RETRIES` | ➖ | `5` | Retry attempts per failed SKIP request. Must not be negative; `0` means a single attempt. |
| `KMS_BACKOFF_BASE_DELAY` | ➖ | `100ms` | First retry delay. Must be positive; grows exponentially per retry. |
| `KMS_RETRY_INTERVAL` | ➖ | `INTERVAL / 2` | Wait before the PRIMARY asks the KP again after a failed fetch, within the same `INTERVAL`. |
| `CERTIFICATE` | ➖* | _(none)_ | Client certificate for mutual TLS to the KP. |
| `PRIVATE_KEY` | ➖* | _(none)_ | Private key for `CERTIFICATE`. |
| `CA_CERTIFICATE` | ➖* | _(none)_ | CA bundle used to verify the KP certificate. Replaces the system roots. |

> [!NOTE]
> \* `CERTIFICATE`, `PRIVATE_KEY` and `CA_CERTIFICATE` are **all-or-nothing**:
> set all three for client-certificate authentication, or none of them for
> server-only validation against the system root store (TLS 1.2 minimum).
> Setting only some of them is a startup error. Unreadable files, or a
> `CA_CERTIFICATE` without a PEM certificate, abort startup.

`SKIP_REMOTE_SYSTEM_ID` names the **other** peer's KP. For example, on the peer
whose KP is `Alice`, set `SKIP_REMOTE_SYSTEM_ID=Bob`; on the peer whose KP is
`Bob`, set `SKIP_REMOTE_SYSTEM_ID=Alice`.

## Protocol Specification

- **Specification**: [draft-singh-skip-00](https://datatracker.ietf.org/doc/draft-singh-skip/)
- **Transport**: HTTPS, TLS 1.2 minimum; TLS 1.3 preferred with hybrid
  post-quantum key exchange when the KP offers it
- **Authentication**: certificate-based TLS (see [Security Limitations](#security-limitations))
- **Endpoints used by Arnika**:
  - `GET /key?remoteSystemID=...` — obtain a new key
  - `GET /key/{keyId}?remoteSystemID=...` — retrieve a key by ID
- **SKIP features not used by Arnika**:
  - `GET /capabilities` — Arnika does not query KP capabilities or verify
    `localSystemID` / `remoteSystemID` against them
  - `GET /entropy` — not used
  - `size=` parameter — Arnika always requires a 256-bit key
- **Key Format**: exactly 256 bits (32 bytes), hex-encoded in the `key` field
- **Key ID Format**: 128 bits, i.e. **exactly 32 hex characters**, in the
  `keyId` field. The adapter validates both key IDs received from the peer and
  key IDs returned by the KP, and escapes them before use in a URL.

## Security Limitations

**Important**: Go's `crypto/tls` does not implement the `TLS_DHE_PSK_*` suites
recommended by the SKIP draft for quantum-safe authentication. This
implementation uses certificate-based TLS only, providing **classical
(non-quantum) security** on the KP-to-Arnika link. The key material itself
benefits from the KP's post-quantum key generation, and TLS 1.3 hybrid ML-KEM
groups are used when the KP offers them, but the certificate-authenticated
channel itself is classically protected.

`draft-singh-skip-00` explicitly allows hybrid and post-quantum TLS key
exchange groups (for example `X25519MLKEM768`, `SecP256r1MLKEM768`,
`SecP384r1MLKEM1024`, ML-KEM-512/768/1024). Go's TLS implementation negotiates
the hybrid groups it supports when the KP offers them; it does not support the
TLS-PSK authentication mode.

**Mitigation strategies**:
- Co-locate the KP and Arnika on the same secure host or network segment
- Use network segmentation or a dedicated VPN for the KP-to-Arnika link
- Consider running the KP as a co-process or hosted application on the same host as Arnika

## Trust Path

1. **Arnika peer** → **local KP** (configured `KMS_URL`) via HTTPS → obtains key
2. **Remote peer** → **remote KP** (via SKIP protocol) → obtains same key using `keyId`
3. Key validated: exactly 32 bytes, valid hex format
4. Key mixed into the WireGuard PSK via HKDF-SHA3-256 (together with the PQC key when PQC is enabled)

The KP zeroizes its local copy after delivering the key. Arnika does not cache
keys; a fresh key is requested each rotation interval.

## Operational Notes

- **`KMS_PROTOCOL` must match on both peers**: set `skip` on both sides, or
  both sides must use `etsi014` (the default). A mixed pair fails every interval.
- **`SKIP_REMOTE_SYSTEM_ID` is the peer's KP identifier**: used in both
  `GetNewKey` (`/key?remoteSystemID=...`) and `GetKeyByID`
  (`/key/{keyId}?remoteSystemID=...`).
- **`MODE=PqcOnly`** disables QKD and SKIP entirely; no KMS / KP requests are made.
- **`qkd_none` builds** do not compile the QKD/SKIP reader, so SKIP cannot be
  used there.
- **Key IDs are validated**: key IDs from the peer must be exactly 32 hex
  characters and are escaped before use in URLs.
- **No key caching**: keys are requested fresh each rotation interval; stale
  keys are not stored.
- **Retries**: transient transport errors and 5xx responses are retried with
  exponential backoff. A `400` response to `GetKeyByID` is retried until the
  request's `INTERVAL` bound expires, because the peer KP may not have received
  the key yet. A `400` response to `GetNewKey` is final, as are other 4xx
  responses.

## Example Configuration

Peer with KP `Alice`, requesting keys shared with `Bob`:

```bash
export KMS_PROTOCOL=skip
export KMS_URL=https://kp.local:8200
export SKIP_REMOTE_SYSTEM_ID=Bob
export CERTIFICATE=/etc/arnika/client.crt
export PRIVATE_KEY=/etc/arnika/client.key
export CA_CERTIFICATE=/etc/arnika/ca.crt
export INTERVAL=120s
export ARNIKA_PSK="<shared secret between peers>"
```

On the other peer (KP `Bob`), set:

```bash
export SKIP_REMOTE_SYSTEM_ID=Alice
```

## Testing

Unit tests:

```bash
GOEXPERIMENT=runtimesecret go test ./repositories/skip/
```

End-to-end against [doronicum](https://github.com/arnika-project/doronicum):

```bash
E2E_KMS=doronicum E2E_PROTOCOL=skip make test-e2e
```

The CI e2e matrix runs ETSI and SKIP against doronicum.

## Troubleshooting

| Error | Cause | Solution |
| :--- | :--- | :--- |
| `SKIP_REMOTE_SYSTEM_ID is not set but KMS_PROTOCOL=skip` | SKIP selected without the peer KP ID | Set `SKIP_REMOTE_SYSTEM_ID` to the peer's KP ID |
| `keyID is empty` | Empty key ID passed to lookup | Verify the peer sent a key ID |
| `keyID must be 32 hex characters (128 bits)` | Key ID from the peer is not 128 bits | Verify the peer is running a compliant implementation |
| `keyID is not a valid hex string` | Key ID is not hexadecimal | Verify the peer is trusted and running a compliant implementation |
| `SKIP response has an invalid keyID` | KP returned a malformed `keyId` | Verify the KP follows `draft-singh-skip-00` |
| `invalid key length: got X bytes, expected 32` | KP returned wrong key size | Verify the KP returns 256-bit keys |
| `decode hex key` | KP returned a non-hex `key` | Verify the KP follows `draft-singh-skip-00` |
| `parse SKIP response` | KP returned invalid JSON | Check the KP response format |
| `SKIP key provider returned status ...` | KP returned an HTTP error | Check KP availability and request parameters |
| `SKIP request failed` | Transport error or unreachable KP | Check `KMS_URL`, network connectivity, firewall rules |
| `SKIP key provider did not answer within ...` | Request exceeded `INTERVAL` bound | Check KP latency and `KMS_HTTP_TIMEOUT` |

## References

- [SKIP Protocol Specification](https://datatracker.ietf.org/doc/draft-singh-skip/) (`draft-singh-skip-00`)
- [RFC 8784 - IKEv2 Post-Quantum Pre-Shared Keys](https://www.rfc-editor.org/rfc/rfc8784)
- [doronicum - SKIP-capable QKD KMS simulator](https://github.com/arnika-project/doronicum)
