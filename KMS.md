# QKD KMS simulators

> [!IMPORTANT]
> **[doronicum](https://github.com/arnika-project/doronicum) is the KMS simulator for Arnika**: a dedicated, ETSI GS QKD 014 strict simulator with built-in (mutual) TLS, SKIP and ETSI GS QKD 020, and `qkdpki` for the certificates. The CI labs use its image `ghcr.io/arnika-project/doronicum` ([ci/Dockerfile.simulator](ci/Dockerfile.simulator)).
>
> ```bash
> docker run --rm -p 8080:8080 ghcr.io/arnika-project/doronicum:latest   # or a release binary: LISTEN=:8080 doronicum
> ```
>
> The bundled simulator described below (`tools/mock.go`) is **deprecated**. It is kept for backwards compatibility (`E2E_KMS=mock make test-e2e`, [ci/Dockerfile.mock](ci/Dockerfile.mock)) and will be removed in a future release.
>
> Configure Arnika as ETSI GS QKD 014 defines the paths: `KMS_URL` names the **other** SAE. In the labs node-a (SAE `CONSA`) uses `…/api/v1/keys/CONSB` and node-b (SAE `CONSB`) uses `…/api/v1/keys/CONSA`. doronicum enforces this; the deprecated simulator accepts any SAE path.

The deprecated bundled simulator (`tools/mock.go`) provides a lightweight key management endpoint with the ETSI GS QKD 014 v1.1.1 API (not every rule of it: see [Known Simulator Limitations](#known-simulator-limitations)) for testing [Arnika](README.md). It is **not** a production KMS — it generates pseudo-random keys for development, integration testing, and interoperability validation.

---

## Quick Start

```bash
# compile
go build -o build/kms ./tools

# run (default *:8080)
./build/kms

# run on a specific address and port
LISTEN=192.168.3.151:8080 ./build/kms

# run with debug logging
DEBUG=true ./build/kms
```

---

## ETSI GS QKD 014 v1.1.1 Compliance

### Endpoint & Method Matrix (Table 2)

| # | Method | URL | Access Method | Supported |
| --- | -------- | ----- | --------------- | ----------- |
| 1 | Get status | `/api/v1/keys/{slave_SAE_ID}/status` | GET | **Yes** |
| 2 | Get key | `/api/v1/keys/{slave_SAE_ID}/enc_keys` | POST (or GET) | **Yes** |
| 3 | Get key with key IDs | `/api/v1/keys/{master_SAE_ID}/dec_keys` | POST (or GET) | **Yes** |

### Registered SAE Paths

| SAE ID | enc_keys                      | dec_keys                      | status                      |
| ------ | ----------------------------- | ----------------------------- | --------------------------- |
| CONSA  | `/api/v1/keys/CONSA/enc_keys` | `/api/v1/keys/CONSA/dec_keys` | `/api/v1/keys/CONSA/status` |
| CONSB  | `/api/v1/keys/CONSB/enc_keys` | `/api/v1/keys/CONSB/dec_keys` | `/api/v1/keys/CONSB/status` |

---

### Status Response (Section 6.1, Table 9)

| Field | Type | Value | Compliant |
| ------- | ------ | ------- | ----------- |
| `source_KME_ID` | string | SAE ID from path | Yes |
| `target_KME_ID` | string | Paired SAE ID | Yes |
| `master_SAE_ID` | string | SAE ID from path | Yes |
| `slave_SAE_ID` | string | Paired SAE ID | Yes |
| `key_size` | integer | 256 | Yes |
| `stored_key_count` | integer | Dummy (10–10000) | Yes |
| `max_key_count` | integer | Dummy (10–10000) | Yes |
| `max_key_per_request` | integer | 1 | Yes |
| `max_key_size` | integer | 256 | Yes |
| `min_key_size` | integer | 256 | Yes |
| `max_SAE_ID_count` | integer | 0 (no multicast) | Yes |
| `status_extension` | object | Omitted (optional) | Yes |

### Key Container Response (Section 6.3, Table 11)

| Field | Type | Present | Compliant |
| ------- | ------ | --------- | ----------- |
| `keys` | array | Yes (always 1 element) | Yes |
| `key_ID` | string (UUID) | Yes | Yes |
| `key` | string (base64) | Yes | Yes |
| `key_ID_extension` | object | Omitted (optional) | Yes |
| `key_extension` | object | Omitted (optional) | Yes |
| `key_container_extension` | object | Omitted (optional) | Yes |

### Error Response (Section 6.5, Table 13)

| Field     | Type   | Present            | Compliant |
| --------- | ------ | ------------------ | --------- |
| `message` | string | Yes                | Yes       |
| `details` | array  | Omitted (optional) | Yes       |

Content-Type for errors is `application/json`.

### Key Request Parameters (Section 6.2, Table 10)

| Parameter | Supported | Notes |
| ----------- | ----------- | ------- |
| `number` | Yes | Only `1` accepted; other values return 400 |
| `size` | Yes | Only `256` accepted; other values return 400 |
| `additional_slave_SAE_IDs` | No | `max_SAE_ID_count=0` advertised in status |
| `extension_mandatory` | No | Not yet implemented |
| `extension_optional` | No | Not yet implemented |

### HTTP Status Codes

| Code | When |
| ------ | ------ |
| 200 | Successful key operation or status query |
| 400 | Bad request (invalid params, unsupported number/size, missing key_ID) |
| 404 | Key not found (dec_keys with unknown key_ID) |
| 405 | Method not allowed (e.g. POST on /status) |

---

## Known Simulator Limitations

| Feature | ETSI-014 Spec | Simulator Behavior |
| --------- | --------------- | -------------------- |
| Multiple keys per request | Supported via `number` param | Only `number=1` supported |
| Variable key sizes | Supported via `size` param | Only `size=256` supported |
| Key multicast | Optional (`additional_slave_SAE_IDs`) | Not supported (`max_SAE_ID_count=0`) |
| Extension parameters | Optional (`extension_mandatory`/`extension_optional`) | Not supported |
| Persistent key storage | Implementation-defined | In-memory only; keys lost on restart |
| TLS / mTLS | Required by spec (HTTPS) | HTTP only; use reverse proxy for TLS offloading |
| `status_extension` | Optional | Not included in response |
| `key_ID_extension`, `key_extension`, `key_container_extension` | Optional | Not included in response |
| SAE authentication | Required by spec | Not implemented; any client can connect |
| Key delivery | A key is delivered once, to its slave SAE (§5.4) | `dec_keys` returns a key again, on any SAE path |
| Unknown key ID | 400 | 404 |
| Unknown SAE ID in the path | 400 with an error (§6.5) | plain-text 404 |
| Key secrecy | Keys are secret | Key material is `SHA-256(key_ID)`: anyone who sees a key ID can compute the key. Never use the simulator outside tests |

---

## Test Request Commands

Quick-reference curl examples. For authoritative test coverage see the [CI Test Script](#ci-test-script) section below.

All examples assume the simulator is running at `http://127.0.0.1:8080`. UUIDs, key material, and `stored_key_count` / `max_key_count` values will differ on each run.

### 1. Get Status

```bash
curl -sS http://127.0.0.1:8080/api/v1/keys/CONSA/status
```

Response (`200`):

```json
{
  "source_KME_ID": "CONSA",
  "target_KME_ID": "CONSB",
  "master_SAE_ID": "CONSA",
  "slave_SAE_ID": "CONSB",
  "key_size": 256,
  "stored_key_count": 6415,
  "max_key_count": 6415,
  "max_key_per_request": 1,
  "max_key_size": 256,
  "min_key_size": 256,
  "max_SAE_ID_count": 0
}
```

### 2. Get Status — Method Not Allowed

```bash
curl -sS -X POST http://127.0.0.1:8080/api/v1/keys/CONSA/status \
  -H 'Content-Type: application/json' -d '{}'
```

Response (`405`):

```json
{"message":"Method not allowed"}
```

### 3. Get Key — POST with JSON Body

```bash
curl -sS -X POST http://127.0.0.1:8080/api/v1/keys/CONSA/enc_keys \
  -H 'Content-Type: application/json' \
  -d '{"number":1,"size":256}'
```

Response (`200`):

```json
{
  "keys": [
    {
      "key_ID": "ffffffff-c1bf-4ac5-89f7-2f4239c2479d",
      "key": "1nE6t/U1tHzyuxNPUMbk+oMZNg1WROLfEJz7Fe0n/XI="
    }
  ]
}
```

### 4. Get Key — POST with Empty Body

```bash
curl -sS -X POST http://127.0.0.1:8080/api/v1/keys/CONSA/enc_keys \
  -H 'Content-Type: application/json' -d '{}'
```

Response (`200`): Same format as above (defaults to `number=1`, `size=256`).

### 5. Get Key — GET with Query Parameters

```bash
curl -sS 'http://127.0.0.1:8080/api/v1/keys/CONSA/enc_keys?number=1&size=256'
```

Response (`200`): Same key container format.

### 6. Get Key — GET with Defaults (No Parameters)

```bash
curl -sS http://127.0.0.1:8080/api/v1/keys/CONSA/enc_keys
```

Response (`200`): Same format (defaults apply).

### 7. Get Key — Unsupported Number

```bash
curl -sS 'http://127.0.0.1:8080/api/v1/keys/CONSA/enc_keys?number=2&size=256'
```

Response (`400`):

```json
{"message":"unsupported number: 2"}
```

### 8. Get Key with Key IDs — POST

```bash
# First, obtain a key_ID:
KEY_ID=$(curl -sS -X POST http://127.0.0.1:8080/api/v1/keys/CONSA/enc_keys \
  -H 'Content-Type: application/json' -d '{"number":1,"size":256}' \
  | sed -n 's/.*"key_ID":"\([^"]*\)".*/\1/p')

# Then retrieve it:
curl -sS -X POST http://127.0.0.1:8080/api/v1/keys/CONSA/dec_keys \
  -H 'Content-Type: application/json' \
  -d "{\"key_IDs\":[{\"key_ID\":\"$KEY_ID\"}]}"
```

Response (`200`):

```json
{
  "keys": [
    {
      "key_ID": "ffffffff-2f3e-48ac-a399-2e6ee3ab8002",
      "key": "WeJqBGEiLP9gbMmBltVvEG2cvWcWluPMUQqOs4xRPFM="
    }
  ]
}
```

### 9. Get Key with Key IDs — GET with Query Parameter

```bash
curl -sS "http://127.0.0.1:8080/api/v1/keys/CONSA/dec_keys?key_ID=$KEY_ID"
```

Response (`200`): Same key container format with matching key material.

### 10. Get Key with Key IDs — Key Not Found

```bash
curl -sS "http://127.0.0.1:8080/api/v1/keys/CONSA/dec_keys?key_ID=00000000-0000-0000-0000-000000000000"
```

Response (`404`):

```json
{"message":"key not found"}
```

---

## Environment Variables

| Variable | Default | Description                                                      |
| -------- | ------- | ---------------------------------------------------------------- |
| `DEBUG`  | `false` | Set to `true` to enable request/response debug logging           |
| `LISTEN` | `:8080` | Listen address in `host:port` format (e.g. `192.168.3.151:8080`) |
| `FREEZE` | _(none)_ | `CONSA`, `CONSB` or `both` (comma-separated list accepted): requests to that SAE's endpoints are accepted but never answered, simulating a hung KMS |

When `DEBUG=true`, the simulator logs full request details (method, path, query, headers, body) and full response details (status, content type, body) under the `[DEBUG]` prefix.

---

## CI Test Script

`ci/test-kms.sh` checks a KMS simulator against ETSI GS QKD 014 V1.1.1 with the SAE roles of the labs: the master SAE (`CONSA`, node-a) asks for keys on the slave's path, the slave SAE (`CONSB`, node-b) collects them on the master's path. It needs `curl` and `jq`.

Every answer is checked, not only its status code, so that a wrong answer cannot pass: the status code, `Content-Type: application/json` (§5), and the data format the status code calls for: a key container (§6.3) with the requested number of keys, each `key_ID` a UUID and each key of the requested size; a status with every field of Table 9 (§6.1); or an error with a `message` (§6.5). Requests encryptors send that ETSI 014 does not define (05, 09, 11) must be handled all the same: served with a valid key container, or refused with 400 and an error, never a hang, a 5xx or another format. Keys the slave collects must be the master's, byte for byte.

```bash
# doronicum (preferred)
docker run -d --rm --name kms -p 127.0.0.1:8080:8080 ghcr.io/arnika-project/doronicum:latest
bash ci/test-kms.sh
docker stop kms

# another address or SAE pair
KMS=http://10.0.0.1:9090/api/v1/keys MASTER=CONSA SLAVE=CONSB bash ci/test-kms.sh
```

### Test Cases (ref: ETSI GS QKD 014 V1.1.1)

`{slave}` and `{master}` are the SAE IDs in the path; the master calls status and enc_keys, the slave dec_keys.

| # | Request | Description | Spec | Expect |
| --- | --- | --- | --- | --- |
| 01 | `POST {slave}/status` | status is GET only | §5.2 | 405, error |
| 02 | `GET {slave}/status` | status | §5.2, §6.1 | 2xx, status |
| 03 | `POST {slave}/enc_keys` `{}` | every parameter optional | §5.3, §6.2 | 2xx, 1 key of `key_size` |
| 04 | `GET {slave}/enc_keys` | defaults | §5.3 | 2xx, 1 key of `key_size` |
| 05 | `POST {slave}/enc_keys?number=1&size=256` `{}` | query parameters on POST: not ETSI 014 | — | 2xx keys, or 400 error |
| 06 | `GET {slave}/enc_keys?number=1&size=256` | query parameters | §5.3 | 2xx, 1 key of 256 bits |
| 07 | `GET {slave}/enc_keys?number=<max_key_per_request+1>` | above the KME's limit | §6.1, §6.2 | 400, error |
| 08 | `POST {slave}/enc_keys` `{"number":1,"size":256}` | JSON key request | §6.2 | 2xx, 1 key of 256 bits |
| 09 | `GET {slave}/enc_keys` `{"number":1,"size":256}` | JSON body on GET: not ETSI 014 | — | 2xx keys, or 400 error |
| 10 | `POST {slave}/enc_keys` `{"number":1}` | size defaults to `key_size` | §6.2 | 2xx, 1 key of `key_size` |
| 11 | `GET {slave}/enc_keys` `{"number":1}` | JSON body on GET: not ETSI 014 | — | 2xx keys, or 400 error |
| 12 | `POST {slave}/enc_keys` without a body | POST carries the key request | §5.3 | 400, error |
| 13 | `GET {slave}/enc_keys` without a body | defaults | §5.3 | 2xx, 1 key of `key_size` |
| 14 | `GET {master}/dec_keys?key_ID=…` | the master's key | §5.4 | 2xx, the same key |
| 15 | `POST {master}/dec_keys` `{"key_IDs":[{"key_ID":"…"}]}` | the master's key | §5.4, §6.4 | 2xx, the same key |
| 16 | the request of 15 again | a key is delivered once only | §5.4 | 400, error |
| 17 | `GET {slave}/dec_keys?key_ID=…` | wrong path: the slave is not the master of this key | §5.4 | 400 or 401, error |
| 18 | `GET {master}/dec_keys?key_ID=<unknown>` | unknown key | §5.4 | 400, error |
| 19 | `GET {master}/dec_keys` without `key_ID` | no key ID | §5.4 | 400, error |
| 20 | `POST {slave}/enc_keys` `{"number":` | invalid JSON | — | 400, error |
| 21 | `GET {slave}/enc_keys?number=0` | number of keys: 1 or more | §6.2 | 400, error |
| 22 | `GET {slave}/enc_keys?number=abc` | not a number | — | 400, error |
| 23 | `GET {slave}/enc_keys?size=255` | size not a multiple of 8 | §6.2 | 400, error |
| 24 | `POST {slave}/enc_keys` `{"number":"1"}` | number as a string | Table 10 | 400, error |
| 25 | `GET NOBODY/enc_keys` | unknown slave SAE ID | §5.3 | 400, error |
| 26 | `POST {master}/dec_keys` `{"key_IDs":[]}` | no key ID | §6.4 | 400, error |
| 27 | `DELETE {slave}/enc_keys` | a method the API does not have | — | 405, error |

doronicum passes every check (`# Finished … 83 passed, 0 failed`). The deprecated `tools/mock.go` fails 16, 17, 18 and 25 (25: a plain-text 404 instead of an ETSI 014 error), see [Known Simulator Limitations](#known-simulator-limitations).

### Sample Output

doronicum (`ghcr.io/arnika-project/doronicum:latest`) on `127.0.0.1:8080`. Each case prints its request (`[CMD]`), the answer, and one line per check: status code, `Content-Type`, data format, and for 14 and 15 the key comparison. Key IDs and key material are pseudo-random and differ on every run.

```shell
# Started at 2026-12-05 15:53:43: master CONSA, slave CONSB at http://127.0.0.1:8080/api/v1/keys
…
# Finished at 2026-12-05 15:53:44 — 83 passed, 0 failed
```

<details>
<summary>Full output (27 cases, 83 checks)</summary>

```shell
# Started at 2026-12-05 15:53:43: master CONSA, slave CONSB at http://127.0.0.1:8080/api/v1/keys
---
01: POST status, GET only (§5.2): refused
[CMD] curl -sS -X POST 'http://127.0.0.1:8080/api/v1/keys/CONSB/status' -H "Content-Type: application/json" -d '{}'
{"message":"Method not allowed"}
[PASS] HTTP 405 (want 405)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] error (§6.5, Table 13): a message
---
02: GET status (§5.2, §6.1)
[CMD] curl -sS -X GET 'http://127.0.0.1:8080/api/v1/keys/CONSB/status'
{"source_KME_ID":"CONSA","target_KME_ID":"CONSA","master_SAE_ID":"CONSA","slave_SAE_ID":"CONSB","key_size":256,"stored_key_count":100000,"max_key_count":100000,"max_key_per_request":128,"max_key_size":8192,"min_key_size":64,"max_SAE_ID_count":0}
[PASS] HTTP 200 (want 2xx)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] status (§6.1, Table 9): every required field
---
03: POST enc_keys {}: every parameter optional (§5.3, §6.2)
[CMD] curl -sS -X POST 'http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys' -H "Content-Type: application/json" -d '{}'
{"keys":[{"key_ID":"ffffffff-0100-4eeb-883d-24d2885bcb56","key":"NxI9bs9lYJvfITuZ3K1s431XcVu65J9EoXFybWW6S1w="}]}
[PASS] HTTP 200 (want 2xx)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] key container (§6.3): 1 key(s) of 256 bits, key_ID a UUID
---
04: GET enc_keys, defaults (§5.3)
[CMD] curl -sS -X GET 'http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys'
{"keys":[{"key_ID":"ffffffff-0100-4429-95ef-e8294ddc9cc8","key":"rfiHRq0/5q2DIERMlWsfSH3RbI25vHE+BFzrEgqaiqA="}]}
[PASS] HTTP 200 (want 2xx)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] key container (§6.3): 1 key(s) of 256 bits, key_ID a UUID
---
05: POST enc_keys?number=1&size=256 with body {}: query on POST, not ETSI 014: served or refused
[CMD] curl -sS -X POST 'http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys?number=1&size=256' -H "Content-Type: application/json" -d '{}'
{"keys":[{"key_ID":"ffffffff-0100-4a96-8929-476f59252d34","key":"sKQw5N1lc+PcbBN3sTUZ62D741l754JsX4TtoYzsZYg="}]}
[PASS] HTTP 200 (want 2xx|400)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] key container (§6.3): 1 key(s), key_ID a UUID
---
06: GET enc_keys?number=1&size=256 (§5.3)
[CMD] curl -sS -X GET 'http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys?number=1&size=256'
{"keys":[{"key_ID":"ffffffff-0100-4c4f-85f7-b36107812c1f","key":"0gD8P/P1aHCOKR5omVZ0UjIKi7vWrrf3maCFqkxwAR0="}]}
[PASS] HTTP 200 (want 2xx)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] key container (§6.3): 1 key(s) of 256 bits, key_ID a UUID
---
07: GET enc_keys?number=129, above max_key_per_request 128 (§6.1, §6.2): refused
[CMD] curl -sS -X GET 'http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys?number=129&size=256'
{"message":"unsupported number: 129 (1..128)"}
[PASS] HTTP 400 (want 400)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] error (§6.5, Table 13): a message
---
08: POST enc_keys {"number":1,"size":256} (§6.2)
[CMD] curl -sS -X POST 'http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys' -H "Content-Type: application/json" -d '{"number":1,"size":256}'
{"keys":[{"key_ID":"ffffffff-0100-4abc-9568-f94e236cb0ff","key":"y7tKl059EQAgTISEGIISCLuSMfmWY9ajPkJw0wRkotk="}]}
[PASS] HTTP 200 (want 2xx)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] key container (§6.3): 1 key(s) of 256 bits, key_ID a UUID
---
09: GET enc_keys with body {"number":1,"size":256}: body on GET, not ETSI 014: served or refused
[CMD] curl -sS -X GET 'http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys' -H "Content-Type: application/json" -d '{"number":1,"size":256}'
{"keys":[{"key_ID":"ffffffff-0100-4591-b6a8-d7076417633f","key":"mrEWmE3C3zcMRq64Rwj+/MABT/gA4RsHfpdaMeZxtZ0="}]}
[PASS] HTTP 200 (want 2xx|400)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] key container (§6.3): 1 key(s) of 256 bits, key_ID a UUID
---
10: POST enc_keys {"number":1}: size defaults to key_size (§6.2)
[CMD] curl -sS -X POST 'http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys' -H "Content-Type: application/json" -d '{"number":1}'
{"keys":[{"key_ID":"ffffffff-0100-450c-a93c-59994f1fc067","key":"O+M85Q+pIVY6cvJmvKd6fzvZpcwWNWcCqdo49HT6FPw="}]}
[PASS] HTTP 200 (want 2xx)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] key container (§6.3): 1 key(s) of 256 bits, key_ID a UUID
---
11: GET enc_keys with body {"number":1}: body on GET, not ETSI 014: served or refused
[CMD] curl -sS -X GET 'http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys' -H "Content-Type: application/json" -d '{"number":1}'
{"keys":[{"key_ID":"ffffffff-0100-4b09-8a8f-a46f91b9d47a","key":"E6HutnX+oOo/c/FNalc7KLDmilJP6HmprjMldTQ6wFc="}]}
[PASS] HTTP 200 (want 2xx|400)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] key container (§6.3): 1 key(s) of 256 bits, key_ID a UUID
---
12: POST enc_keys without a body: POST carries the key request (§5.3): refused
[CMD] curl -sS -X POST 'http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys'
{"message":"invalid JSON payload"}
[PASS] HTTP 400 (want 400)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] error (§6.5, Table 13): a message
---
13: GET enc_keys without a body (§5.3)
[CMD] curl -sS -X GET 'http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys'
{"keys":[{"key_ID":"ffffffff-0100-4fa7-b0ef-54e78aa01974","key":"VQ5vL9+WVcWVTrVeJ/kYVWPnNTzOlkfy9gdT5bSnW5s="}]}
[PASS] HTTP 200 (want 2xx)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] key container (§6.3): 1 key(s) of 256 bits, key_ID a UUID
---
14: GET dec_keys?key_ID= on the master's path (§5.4)
[CMD] curl -sS -X GET 'http://127.0.0.1:8080/api/v1/keys/CONSA/dec_keys?key_ID=ffffffff-0100-4376-9704-91023685822a'
{"keys":[{"key_ID":"ffffffff-0100-4376-9704-91023685822a","key":"bUEYvTPSzpFuNgNzZpTN18iQgWBH/NS2+kiLu/585J0="}]}
[PASS] HTTP 200 (want 2xx)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] key container (§6.3): 1 key(s) of 256 bits, key_ID a UUID
---
[PASS] the slave got the master's key ffffffff-0100-4376-9704-91023685822a, same key material
15: POST dec_keys {"key_IDs":[…]} on the master's path (§5.4, §6.4)
[CMD] curl -sS -X POST 'http://127.0.0.1:8080/api/v1/keys/CONSA/dec_keys' -H "Content-Type: application/json" -d '{"key_IDs":[{"key_ID":"ffffffff-0100-483f-ac6d-a575191d47d4"}]}'
{"keys":[{"key_ID":"ffffffff-0100-483f-ac6d-a575191d47d4","key":"bYFk7PJVU+aK5CJXzJLnGfNlHMaVtQslE1WmtpZ8+Mo="}]}
[PASS] HTTP 200 (want 2xx)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] key container (§6.3): 1 key(s) of 256 bits, key_ID a UUID
---
[PASS] the slave got the master's key ffffffff-0100-483f-ac6d-a575191d47d4, same key material
16: the key of 15 again: a key is delivered once only (§5.4): refused
[CMD] curl -sS -X POST 'http://127.0.0.1:8080/api/v1/keys/CONSA/dec_keys' -H "Content-Type: application/json" -d '{"key_IDs":[{"key_ID":"ffffffff-0100-483f-ac6d-a575191d47d4"}]}'
{"message":"one or more keys specified are not found on KME"}
[PASS] HTTP 400 (want 400)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] error (§6.5, Table 13): a message
---
17: dec_keys on the slave's own path: not the master of this key (§5.4): refused
[CMD] curl -sS -X GET 'http://127.0.0.1:8080/api/v1/keys/CONSB/dec_keys?key_ID=ffffffff-0100-463c-b775-fea2c656ffa5'
{"message":"one or more keys specified are not found on KME"}
[PASS] HTTP 400 (want 400|401)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] error (§6.5, Table 13): a message
---
18: dec_keys for an unknown key_ID (§5.4): refused
[CMD] curl -sS -X GET 'http://127.0.0.1:8080/api/v1/keys/CONSA/dec_keys?key_ID=00000000-0000-4000-8000-000000000000'
{"message":"one or more keys specified are not found on KME"}
[PASS] HTTP 400 (want 400)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] error (§6.5, Table 13): a message
---
19: GET dec_keys without key_ID (§5.4): refused
[CMD] curl -sS -X GET 'http://127.0.0.1:8080/api/v1/keys/CONSA/dec_keys'
{"message":"missing key_ID"}
[PASS] HTTP 400 (want 400)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] error (§6.5, Table 13): a message
---
20: POST enc_keys with invalid JSON: refused
[CMD] curl -sS -X POST 'http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys' -H "Content-Type: application/json" -d '{"number":'
{"message":"invalid JSON payload"}
[PASS] HTTP 400 (want 400)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] error (§6.5, Table 13): a message
---
21: GET enc_keys?number=0 (§6.2: number of keys, 1 or more): refused
[CMD] curl -sS -X GET 'http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys?number=0'
{"message":"unsupported number: 0 (1..128)"}
[PASS] HTTP 400 (want 400)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] error (§6.5, Table 13): a message
---
22: GET enc_keys?number=abc: refused
[CMD] curl -sS -X GET 'http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys?number=abc'
{"message":"invalid number parameter"}
[PASS] HTTP 400 (want 400)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] error (§6.5, Table 13): a message
---
23: GET enc_keys?size=255, not a multiple of 8 (§6.2): refused
[CMD] curl -sS -X GET 'http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys?size=255'
{"message":"size shall be a multiple of 8"}
[PASS] HTTP 400 (want 400)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] error (§6.5, Table 13): a message
---
24: POST enc_keys {"number":"1"}, number as a string (Table 10: integer): refused
[CMD] curl -sS -X POST 'http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys' -H "Content-Type: application/json" -d '{"number":"1"}'
{"message":"invalid JSON payload"}
[PASS] HTTP 400 (want 400)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] error (§6.5, Table 13): a message
---
25: enc_keys for an unknown slave SAE ID (§5.3): refused
[CMD] curl -sS -X GET 'http://127.0.0.1:8080/api/v1/keys/NOBODY/enc_keys'
{"message":"unknown SAE ID"}
[PASS] HTTP 400 (want 400)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] error (§6.5, Table 13): a message
---
26: POST dec_keys {"key_IDs":[]}: no key ID (§6.4): refused
[CMD] curl -sS -X POST 'http://127.0.0.1:8080/api/v1/keys/CONSA/dec_keys' -H "Content-Type: application/json" -d '{"key_IDs":[]}'
{"message":"missing key_ID"}
[PASS] HTTP 400 (want 400)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] error (§6.5, Table 13): a message
---
27: DELETE enc_keys, a method the API does not have: refused
[CMD] curl -sS -X DELETE 'http://127.0.0.1:8080/api/v1/keys/CONSB/enc_keys'
{"message":"Method not allowed"}
[PASS] HTTP 405 (want 405)
[PASS] Content-Type application/json (want application/json, §5)
[PASS] error (§6.5, Table 13): a message
---
# Finished at 2026-12-05 15:53:44 — 83 passed, 0 failed
```

</details>

A failing check, from the deprecated `tools/mock.go`: an unknown SAE ID answered by Go's default plain-text 404 instead of an ETSI GS QKD 014 error. The run ends with `# Finished … 77 passed, 6 failed` and exit code 1.

```shell
25: enc_keys for an unknown slave SAE ID (§5.3): refused
[CMD] curl -sS -X GET 'http://127.0.0.1:8080/api/v1/keys/NOBODY/enc_keys'
404 page not found

[FAIL] HTTP 404 (want 400)
[FAIL] Content-Type text/plain; charset=utf-8 (want application/json, §5)
[FAIL] error (§6.5, Table 13): a message
---
```

---

## References

- [ETSI GS QKD 014 V1.1.1 (2019-02)](https://www.etsi.org/deliver/etsi_gs/QKD/001_099/014/01.01.01_60/gs_qkd014v010101p.pdf) — Protocol and data format of REST-based key delivery API
- [Arnika README](README.md) — Main project documentation
- [Arnika SECURITY](SECURITY.md) — Security considerations and deployment checklist
