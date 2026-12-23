#!/usr/bin/env bash
# civic-lab/0.1 smoke test against a running KeyChain instance.
#
# Replays the HumanKey vector (tests/vectors/humankey_controller_receipt_example.json)
# over the network: publish the vector's issuer descriptor, assert the
# subject's status, exchange the TypeScript-signed ControllerReceipt for a
# Grant, consume it, replay it, try a conflicting replay, retire the issuer
# and prove the next receipt is refused, and check the issuer document
# GovernChain pins.
#
# The vector is pinned to now=1800000060, so the server must run with the
# lab clock:
#
#   KEYCHAIN_LAB_CLOCK=1 KEYCHAIN_CIVIC_CLOCK_OVERRIDE=1800000060 \
#   KEYCHAIN_CIVIC_AUDIENCE=governchain-lab KEYCHAIN_CIVIC_POLITIES=coop-a \
#   KEYCHAIN_CIVIC_ISSUER=keychain-lab KEYCHAIN_API_TOKEN=devtoken ... python server.py
#
#   KEYCHAIN_URL=http://127.0.0.1:8102 KEYCHAIN_API_TOKEN=devtoken \
#     bash scripts/civic_lab_smoke.sh
set -euo pipefail

KEYCHAIN_URL="${KEYCHAIN_URL:-http://127.0.0.1:${KEYCHAIN_PORT:-8102}}"
KEYCHAIN_API_TOKEN="${KEYCHAIN_API_TOKEN:-}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VECTOR="${CIVIC_VECTOR:-${HERE}/../tests/vectors/humankey_controller_receipt_example.json}"

if ! command -v jq >/dev/null 2>&1; then
  echo "FAIL: jq is required" >&2
  exit 1
fi
if [[ ! -r "${VECTOR}" ]]; then
  echo "FAIL: vector not found at ${VECTOR}" >&2
  exit 1
fi

AUTH=()
if [[ -n "${KEYCHAIN_API_TOKEN}" ]]; then
  AUTH=(-H "Authorization: Bearer ${KEYCHAIN_API_TOKEN}")
fi

pass=0
fail=0

check() {
  local label="$1" actual="$2" expected="$3"
  if [[ "${actual}" == "${expected}" ]]; then
    printf 'ok   %-58s %s\n' "${label}" "${actual}"
    pass=$((pass + 1))
  else
    printf 'FAIL %-58s got %s want %s\n' "${label}" "${actual}" "${expected}"
    fail=$((fail + 1))
  fi
}

# Body and status code of one request, separated by a newline at the end.
call() {
  local method="$1" path="$2" body="${3:-}"
  if [[ -n "${body}" ]]; then
    curl -sS -w '\n%{http_code}' -X "${method}" "${KEYCHAIN_URL}${path}" \
      -H 'Content-Type: application/json' "${AUTH[@]+"${AUTH[@]}"}" -d "${body}"
  else
    curl -sS -w '\n%{http_code}' -X "${method}" "${KEYCHAIN_URL}${path}" "${AUTH[@]+"${AUTH[@]}"}"
  fi
}
body_of() { sed '$d' <<<"$1"; }
code_of() { tail -n1 <<<"$1"; }

action="$(jq -c .action "${VECTOR}")"
receipt="$(jq -r .jws "${VECTOR}")"
descriptor="$(jq -c .issuerDescriptor "${VECTOR}")"
vector_kid="$(jq -r .kid "${VECTOR}")"
vector_now="$(jq -r .now "${VECTOR}")"
polity="$(jq -r .polity <<<"${action}")"
subject="$(jq -r .subject <<<"${action}")"
standing="$(jq -c '{polity, subject, franchise, active: true, eligibilitySlot: "slot-b", admissionEpoch: 1}' <<<"${action}")"
status_body="$(jq -c '{credentialEpoch: .receipt.credentialEpoch, admissionEpoch: 1, eligibilitySlot: "slot-b"}' "${VECTOR}")"

echo "== civic-lab smoke against ${KEYCHAIN_URL} (vector now=${vector_now})"

echo "-- server"
metrics="$(body_of "$(call GET /metrics)")"
check "civic audience matches the vector" "$(jq -r .config.civic_audience <<<"${metrics}")" \
  "$(jq -r .aud <<<"${action}")"
check "lab clock is pinned to the vector" "$(jq -r .config.civic_clock_override <<<"${metrics}")" \
  "${vector_now}"
check "status is read from the lab store" "$(jq -r .config.civic_status_source <<<"${metrics}")" "store"

echo "-- issuer document (unauthenticated)"
issuer_doc="$(curl -sS "${KEYCHAIN_URL}/.well-known/civic-lab/issuer.json")"
check "typ is the grant type" "$(jq -r .typ <<<"${issuer_doc}")" "civic-lab/Grant+jws"
check "document has exactly the descriptor members" \
  "$(jq -c 'keys' <<<"${issuer_doc}")" '["issuer","kid","publicKeyJwk","typ"]'
check "jwk is the bare OKP key" "$(jq -c '.publicKeyJwk | keys' <<<"${issuer_doc}")" '["crv","kty","x"]'
grant_kid="$(jq -r .kid <<<"${issuer_doc}")"
check "kid is a published trust root" \
  "$(curl -sS "${KEYCHAIN_URL}/.well-known/keychain/jwks.json" | jq --arg k "${grant_kid}" '[.keys[].kid] | index($k) != null')" \
  "true"

if [[ -n "${KEYCHAIN_API_TOKEN}" ]]; then
  echo "-- auth"
  check "unauthenticated authorize is refused" \
    "$(curl -sS -o /dev/null -w '%{http_code}' -X POST "${KEYCHAIN_URL}/civic/authorize" \
      -H 'Content-Type: application/json' -d '{}')" "401"
fi

echo "-- trust the vector issuer"
# A previous run may have left the key trusted or retired; make the state explicit.
added="$(call POST /civic/issuers "${descriptor}")"
added_code="$(code_of "${added}")"
if [[ "${added_code}" == "409" ]]; then
  echo "note: the vector key is retired on this instance from an earlier run; a fresh"
  echo "      database (KEYCHAIN_DB_PATH) is needed for the authorize steps"
fi
check "issuer descriptor accepted (201 new / 200 known)" \
  "$([[ "${added_code}" == "201" || "${added_code}" == "200" ]] && echo yes || echo "no (${added_code})")" "yes"
check "stored kid is the vector kid" "$(jq -r .kid <<<"$(body_of "${added}")")" "${vector_kid}"
check "a descriptor with a wrong kid is refused" \
  "$(code_of "$(call POST /civic/issuers "$(jq -c '.kid = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"' <<<"${descriptor}")")")" "400"

echo "-- assert the subject's status for the lab"
status_set="$(call PUT "/civic/status/${polity}/${subject}" "${status_body}")"
check "status asserted" "$(code_of "${status_set}")" "200"
check "status asOf is the lab clock" "$(jq -r .asOf <<<"$(body_of "${status_set}")")" "${vector_now}"

echo "-- authorize the vector receipt"
authorized="$(call POST /civic/authorize \
  "$(jq -cn --argjson a "${action}" --arg r "${receipt}" --argjson s "${standing}" \
    '{action: $a, controllerReceipt: $r, standing: $s}')")"
check "authorize returns 200" "$(code_of "${authorized}")" "200"
grant_body="$(body_of "${authorized}")"
grant="$(jq -r .grant <<<"${grant_body}")"
grant_id="$(jq -r .grantId <<<"${grant_body}")"
check "grant is a compact JWS" "$(awk -F. '{print NF}' <<<"${grant}")" "3"
check "grant actionDigest matches the vector" "$(jq -r .actionDigest <<<"${grant_body}")" \
  "$(jq -r .actionDigest "${VECTOR}")"
check "grant receiptId matches the vector" "$(jq -r .receiptId <<<"${grant_body}")" \
  "$(jq -r .receipt.receiptId "${VECTOR}")"
grant_header="$(cut -d. -f1 <<<"${grant}" | tr '_-' '/+' | awk '{ l=length($0)%4; if (l==2) print $0"=="; else if (l==3) print $0"="; else print $0 }' | base64 -d)"
check "grant header kid is the issuer document kid" "$(jq -r .kid <<<"${grant_header}")" "${grant_kid}"
check "grant header typ" "$(jq -r .typ <<<"${grant_header}")" "civic-lab/Grant+jws"
check "grant expires with the receipt" "$(jq -r .expiresAt <<<"${grant_body}")" \
  "$(jq -r .receipt.expiresAt "${VECTOR}")"

echo "-- denials"
check "a different audience is WRONG_SCOPE (403)" \
  "$(code_of "$(call POST /civic/authorize \
    "$(jq -cn --argjson a "${action}" --arg r "${receipt}" --argjson s "${standing}" \
      '{action: ($a | .aud = "other-lab"), controllerReceipt: $r, standing: $s}')")")" "403"
check "a changed choice is BINDING_MISMATCH" \
  "$(jq -r .reasonCode <<<"$(body_of "$(call POST /civic/authorize \
    "$(jq -cn --argjson a "${action}" --arg r "${receipt}" --argjson s "${standing}" \
      '{action: ($a | .choice = "no"), controllerReceipt: $r, standing: $s}')")")")" "BINDING_MISMATCH"
check "inactive standing is REVOKED" \
  "$(jq -r .reasonCode <<<"$(body_of "$(call POST /civic/authorize \
    "$(jq -cn --argjson a "${action}" --arg r "${receipt}" --argjson s "${standing}" \
      '{action: $a, controllerReceipt: $r, standing: ($s | .active = false)}')")")")" "REVOKED"
check "an unknown field is INVALID_SCHEMA (400)" \
  "$(code_of "$(call POST /civic/authorize \
    "$(jq -cn --argjson a "${action}" --arg r "${receipt}" --argjson s "${standing}" \
      '{action: $a, controllerReceipt: $r, standing: $s, extra: 1}')")")" "400"

echo "-- consume"
consume_body="$(jq -cn --argjson a "${action}" --arg g "${grant}" '{action: $a, grant: $g}')"
consumed="$(call POST /civic/consume "${consume_body}")"
check "consume returns 200" "$(code_of "${consumed}")" "200"
outcome="$(body_of "${consumed}")"
check "outcome is ACCEPTED" "$(jq -r .reasonCode <<<"${outcome}")" "ACCEPTED"
check "outcome names the request" "$(jq -r .request <<<"${outcome}")" "$(jq -r .request <<<"${action}")"
effect_id="$(jq -r .effectId <<<"${outcome}")"
check "outcome acceptedAt is the lab clock" "$(jq -r .acceptedAt <<<"${outcome}")" "${vector_now}"

echo "-- replay"
replayed="$(call POST /civic/consume "${consume_body}")"
check "an identical replay returns 200" "$(code_of "${replayed}")" "200"
check "the replay returns the original effect" "$(jq -r .effectId <<<"$(body_of "${replayed}")")" "${effect_id}"
confirmed="$(call POST /civic/consume \
  "$(jq -cn --argjson a "${action}" --arg g "${grant}" --argjson o "${outcome}" \
    '{action: $a, grant: $g, outcome: $o}')")"
check "a replay confirming the recorded outcome returns 200" "$(code_of "${confirmed}")" "200"
conflicting="$(call POST /civic/consume \
  "$(jq -cn --argjson a "${action}" --arg g "${grant}" --argjson o "${outcome}" \
    '{action: $a, grant: $g, outcome: ($o | .effectId = "someone-else")}')")"
check "a replay claiming another outcome is 409" "$(code_of "${conflicting}")" "409"
check "... with reasonCode ALREADY_CAST" "$(jq -r .reasonCode <<<"$(body_of "${conflicting}")")" "ALREADY_CAST"
check "a changed choice against the spent grant is BINDING_MISMATCH" \
  "$(jq -r .reasonCode <<<"$(body_of "$(call POST /civic/consume \
    "$(jq -cn --argjson a "${action}" --arg g "${grant}" \
      '{action: ($a | .choice = "no"), grant: $g}')")")")" "BINDING_MISMATCH"

echo "-- freshness"
stale="$(call PUT "/civic/status/${polity}/${subject}" \
  "$(jq -c --argjson t "${vector_now}" '. + {asOf: ($t - 61)}' <<<"${status_body}")")"
check "stale status asserted" "$(code_of "${stale}")" "200"
stale_auth="$(call POST /civic/authorize \
  "$(jq -cn --argjson a "${action}" --arg r "${receipt}" --argjson s "${standing}" \
    '{action: $a, controllerReceipt: $r, standing: $s}')")"
check "stale status is 503" "$(code_of "${stale_auth}")" "503"
check "... with reasonCode STATUS_UNKNOWN" "$(jq -r .reasonCode <<<"$(body_of "${stale_auth}")")" "STATUS_UNKNOWN"
call PUT "/civic/status/${polity}/${subject}" "${status_body}" >/dev/null

echo "-- retire the issuer"
retired="$(call DELETE "/civic/issuers/${vector_kid}")"
check "retire returns 200" "$(code_of "${retired}")" "200"
check "the entry is marked retired" "$(jq -r '.retired[0].retired' <<<"$(body_of "${retired}")")" "true"
after_retire="$(call POST /civic/authorize \
  "$(jq -cn --argjson a "${action}" --arg r "${receipt}" --argjson s "${standing}" \
    '{action: $a, controllerReceipt: $r, standing: $s}')")"
check "the next receipt from the retired key is 403" "$(code_of "${after_retire}")" "403"
check "... with reasonCode REVOKED" "$(jq -r .reasonCode <<<"$(body_of "${after_retire}")")" "REVOKED"
check "the retired key cannot be re-added" "$(code_of "$(call POST /civic/issuers "${descriptor}")")" "409"

echo
echo "== ${pass} passed, ${fail} failed"
[[ "${fail}" -eq 0 ]]
