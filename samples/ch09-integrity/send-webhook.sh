#!/usr/bin/env bash
# Chapter 9: send a payment webhook to VulnShop, signed the way the fixed endpoint expects.
# Usage: ./send-webhook.sh [secret] [age-in-seconds]
#   secret          defaults to the Development secret in appsettings.Development.json
#   age-in-seconds  how old the signed timestamp is (try 600 to see a replay rejected)
set -euo pipefail

HOST=${HOST:-http://localhost:5075}
SECRET=${1:-dev-only-webhook-secret-the-real-one-lives-in-the-vault}
AGE=${2:-0}
BODY='{"id":"evt_1","type":"payment.succeeded","orderId":3,"amount":15.50}'

T=$(( $(date +%s) - AGE ))
SIG=$(printf '%s.%s' "$T" "$BODY" | openssl dgst -sha256 -hmac "$SECRET" -hex | sed 's/^.*= //')

curl -s -o /dev/null -w '%{http_code}\n' -X POST "$HOST/api/webhooks/payments" \
  -H 'Content-Type: application/json' \
  -H "Payment-Signature: t=$T,v1=$SIG" \
  --data-raw "$BODY"
