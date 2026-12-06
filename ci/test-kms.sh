#!/bin/bash
#
# ETSI GS QKD 014 V1.1.1 compliance checks against a KMS simulator (doronicum, or the deprecated
# tools/mock.go). Roles as in the labs: the master SAE (node-a) asks for keys on the slave's path,
# the slave SAE (node-b) collects them on the master's path:
#   master: GET|POST $KMS/$SLAVE/enc_keys, GET $KMS/$SLAVE/status
#   slave:  GET|POST $KMS/$MASTER/dec_keys
# Over plain HTTP the KMS cannot authenticate the caller (ETSI 014 §4 asks for TLS client
# certificates), so it takes the caller to be the other SAE than the one in the path.
#
# Every answer is checked, not only its status code: JSON (§5), and the data format the status
# code calls for: a key container (§6.3, with the requested number and size of keys), a status
# (§6.1) or an error (§6.5). Requests ETSI 014 does not define must still be handled: served with a
# valid key container, or refused with 400 and an error - never a hang, a 5xx or another format.
# Needs curl and jq.

set -eu

KMS="${KMS:-http://127.0.0.1:8080/api/v1/keys}"
MASTER="${MASTER:-CONSA}"
SLAVE="${SLAVE:-CONSB}"

command -v jq > /dev/null || { echo 'ERROR: jq is required' >&2; exit 1; }
# KMS used to include the SAE ID (…/api/v1/keys/CONSA): the paths would then never match
[[ "$KMS" == */api/v1/keys ]] || {
  echo "ERROR: KMS=$KMS: give the base URL ending in /api/v1/keys, the SAE IDs go in MASTER and SLAVE" >&2
  exit 1
}

PASS=0
FAIL=0
BODY=""
CODE=""

printf '# Started at %s: master %s, slave %s at %s\n---\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$MASTER" "$SLAVE" "$KMS"

verdict() {
  if "$1"; then PASS=$((PASS + 1)); printf '[PASS] %s\n' "$2"; else FAIL=$((FAIL + 1)); printf '[FAIL] %s\n' "$2"; fi
}

# matches <code> <patterns, e.g. 2??|400>
matches() {
  local want pattern
  IFS='|' read -ra want <<< "$2"
  for pattern in "${want[@]}"; do
    # shellcheck disable=SC2254 # a glob pattern on purpose
    case "$1" in $pattern) return 0 ;; esac
  done
  return 1
}

json() { printf '%s' "$BODY" | jq -e "$@" > /dev/null 2>&1; }

# key_bits <base64>: the decoded length in bits
key_bits() { printf '%s' "$1" | base64 -d 2> /dev/null | wc -c | awk '{print $1 * 8}'; }

# format <kind> [number] [size]: checks BODY against the data format of its status code
#   keys:   key container (§6.3) with <number> keys of <size> bits
#   status: status (§6.1, Table 9)
#   error:  error (§6.5, Table 13)
format() {
  local kind="$1" n="${2:-1}" size="${3:-}" key ok
  case "$kind" in
    keys)
      if json --argjson n "$n" '(.keys | type == "array" and length == $n)
          and all(.keys[]; (.key_ID | type == "string" and test("^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$"))
                           and (.key | type == "string" and length > 0))'; then
        ok=true
        if [[ -n "$size" ]]; then
          while read -r key; do [[ "$(key_bits "$key")" == "$size" ]] || ok=false; done < <(printf '%s' "$BODY" | jq -r '.keys[].key')
        fi
        verdict "$ok" "key container (§6.3): $n key(s)${size:+ of $size bits}, key_ID a UUID"
      else
        verdict false "key container (§6.3): $n key(s), key_ID a UUID"
      fi ;;
    status)
      verdict "$(json '([.source_KME_ID, .target_KME_ID, .master_SAE_ID, .slave_SAE_ID] | all(type == "string"))
          and ([.key_size, .stored_key_count, .max_key_count, .max_key_per_request, .max_key_size, .min_key_size, .max_SAE_ID_count]
               | all(type == "number"))' && echo true || echo false)" "status (§6.1, Table 9): every required field" ;;
    error)
      verdict "$(json '.message | type == "string" and length > 0' && echo true || echo false)" "error (§6.5, Table 13): a message" ;;
  esac
}

# run_case <label> <method> <url> <body> <codes> <kind> [number] [size]
#   codes: expected status codes, e.g. 2??, 400|401, 2??|400
#   kind:  the format of a 2xx answer (keys or status); 4xx answers are always checked as an error
run_case() {
  local label="$1" method="$2" url="$3" data="$4" codes="$5" kind="$6" n="${7:-1}" size="${8:-}" response ctype
  local -a args=(-sS --max-time 10 -w $'\n''%{content_type}'$'\n''%{http_code}' -X "$method" "$url")
  printf '%s\n' "$label"
  if [[ -n "$data" ]]; then
    printf '[CMD] curl -sS -X %s '\''%s'\'' -H "Content-Type: application/json" -d '\''%s'\''\n' "$method" "$url" "$data"
    args+=(-H 'Content-Type: application/json' -d "$data")
  else
    printf '[CMD] curl -sS -X %s '\''%s'\''\n' "$method" "$url"
  fi
  response=$(curl "${args[@]}") || response=$'\n\n000'
  CODE="${response##*$'\n'}"
  response="${response%$'\n'*}"
  ctype="${response##*$'\n'}"
  BODY="${response%$'\n'*}"
  printf '%s\n' "$BODY"
  verdict "$(matches "$CODE" "$codes" && echo true || echo false)" "HTTP $CODE (want ${codes//\?/x})"
  verdict "$([[ "$ctype" == application/json* ]] && echo true || echo false)" "Content-Type ${ctype:-none} (want application/json, §5)"
  if [[ "$CODE" == 2* ]]; then format "$kind" "$n" "$size"; else format error; fi
  printf -- '---\n'
}

# new_key: the master asks for one key; sets KEY_ID and KEY
new_key() {
  BODY=$(curl -sS --max-time 10 -X POST "$KMS/$SLAVE/enc_keys" -H 'Content-Type: application/json' -d '{"number":1,"size":256}')
  KEY_ID=$(printf '%s' "$BODY" | jq -r '.keys[0].key_ID // empty' 2> /dev/null || true)
  KEY=$(printf '%s' "$BODY" | jq -r '.keys[0].key // empty' 2> /dev/null || true)
  [[ -n "$KEY_ID" && -n "$KEY" ]] || { printf 'ERROR: no key in the enc_keys answer: %s\n' "$BODY" >&2; exit 1; }
}

same_key() {
  verdict "$(json --arg id "$KEY_ID" --arg key "$KEY" '.keys == [{"key_ID": $id, "key": $key}]' && echo true || echo false)" \
    "the slave got the master's key $KEY_ID, same key material"
}

# The status the master sees: defaults and limits for the checks below.
BODY=$(curl -sS --max-time 10 "$KMS/$SLAVE/status")
KEY_SIZE=$(printf '%s' "$BODY" | jq -r '.key_size // 256' 2> /dev/null || echo 256)
MAX_PER_REQUEST=$(printf '%s' "$BODY" | jq -r '.max_key_per_request // 1' 2> /dev/null || echo 1)

# 01-15: the request patterns encryptors send, ETSI 014 ones and others they are known to send.
run_case '01: POST status, GET only (§5.2): refused' POST "$KMS/$SLAVE/status" '{}' 405 status
run_case '02: GET status (§5.2, §6.1)' GET "$KMS/$SLAVE/status" '' '2??' status
run_case '03: POST enc_keys {}: every parameter optional (§5.3, §6.2)' POST "$KMS/$SLAVE/enc_keys" '{}' '2??' keys 1 "$KEY_SIZE"
run_case '04: GET enc_keys, defaults (§5.3)' GET "$KMS/$SLAVE/enc_keys" '' '2??' keys 1 "$KEY_SIZE"
run_case '05: POST enc_keys?number=1&size=256 with body {}: query on POST, not ETSI 014: served or refused' \
  POST "$KMS/$SLAVE/enc_keys?number=1&size=256" '{}' '2??|400' keys 1
run_case '06: GET enc_keys?number=1&size=256 (§5.3)' GET "$KMS/$SLAVE/enc_keys?number=1&size=256" '' '2??' keys 1 256
run_case "07: GET enc_keys?number=$((MAX_PER_REQUEST + 1)), above max_key_per_request $MAX_PER_REQUEST (§6.1, §6.2): refused" \
  GET "$KMS/$SLAVE/enc_keys?number=$((MAX_PER_REQUEST + 1))&size=256" '' 400 keys
run_case '08: POST enc_keys {"number":1,"size":256} (§6.2)' POST "$KMS/$SLAVE/enc_keys" '{"number":1,"size":256}' '2??' keys 1 256
run_case '09: GET enc_keys with body {"number":1,"size":256}: body on GET, not ETSI 014: served or refused' \
  GET "$KMS/$SLAVE/enc_keys" '{"number":1,"size":256}' '2??|400' keys 1 256
run_case '10: POST enc_keys {"number":1}: size defaults to key_size (§6.2)' POST "$KMS/$SLAVE/enc_keys" '{"number":1}' '2??' keys 1 "$KEY_SIZE"
run_case '11: GET enc_keys with body {"number":1}: body on GET, not ETSI 014: served or refused' \
  GET "$KMS/$SLAVE/enc_keys" '{"number":1}' '2??|400' keys 1 "$KEY_SIZE"
run_case '12: POST enc_keys without a body: POST carries the key request (§5.3): refused' POST "$KMS/$SLAVE/enc_keys" '' 400 keys
run_case '13: GET enc_keys without a body (§5.3)' GET "$KMS/$SLAVE/enc_keys" '' '2??' keys 1 "$KEY_SIZE"
new_key
run_case "14: GET dec_keys?key_ID= on the master's path (§5.4)" GET "$KMS/$MASTER/dec_keys?key_ID=$KEY_ID" '' '2??' keys 1 256
same_key
new_key
run_case "15: POST dec_keys {\"key_IDs\":[…]} on the master's path (§5.4, §6.4)" \
  POST "$KMS/$MASTER/dec_keys" '{"key_IDs":[{"key_ID":"'"$KEY_ID"'"}]}' '2??' keys 1 256
same_key

# 16-19: key delivery rules (§5.4).
run_case '16: the key of 15 again: a key is delivered once only (§5.4): refused' \
  POST "$KMS/$MASTER/dec_keys" '{"key_IDs":[{"key_ID":"'"$KEY_ID"'"}]}' 400 keys
new_key
run_case "17: dec_keys on the slave's own path: not the master of this key (§5.4): refused" \
  GET "$KMS/$SLAVE/dec_keys?key_ID=$KEY_ID" '' '400|401' keys
run_case '18: dec_keys for an unknown key_ID (§5.4): refused' GET "$KMS/$MASTER/dec_keys?key_ID=00000000-0000-4000-8000-000000000000" '' 400 keys
run_case '19: GET dec_keys without key_ID (§5.4): refused' GET "$KMS/$MASTER/dec_keys" '' 400 keys

# 20-27: wrong requests: refused with an ETSI 014 error (400, or 405 for a method the API does not have).
run_case '20: POST enc_keys with invalid JSON: refused' POST "$KMS/$SLAVE/enc_keys" '{"number":' 400 keys
run_case '21: GET enc_keys?number=0 (§6.2: number of keys, 1 or more): refused' GET "$KMS/$SLAVE/enc_keys?number=0" '' 400 keys
run_case '22: GET enc_keys?number=abc: refused' GET "$KMS/$SLAVE/enc_keys?number=abc" '' 400 keys
run_case '23: GET enc_keys?size=255, not a multiple of 8 (§6.2): refused' GET "$KMS/$SLAVE/enc_keys?size=255" '' 400 keys
run_case '24: POST enc_keys {"number":"1"}, number as a string (Table 10: integer): refused' POST "$KMS/$SLAVE/enc_keys" '{"number":"1"}' 400 keys
run_case '25: enc_keys for an unknown slave SAE ID (§5.3): refused' GET "$KMS/NOBODY/enc_keys" '' 400 keys
run_case '26: POST dec_keys {"key_IDs":[]}: no key ID (§6.4): refused' POST "$KMS/$MASTER/dec_keys" '{"key_IDs":[]}' 400 keys
run_case '27: DELETE enc_keys, a method the API does not have: refused' DELETE "$KMS/$SLAVE/enc_keys" '' 405 keys

printf '# Finished at %s — %d passed, %d failed\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
