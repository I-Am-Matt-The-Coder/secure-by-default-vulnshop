#!/usr/bin/env bash
# Chapter 5: crack unsalted SHA-256 password hashes with a word list.
# Usage: samples/ch05-crypto/crack.sh hashes.txt words.txt
#   hashes.txt: one "username:hash" per line, for example from
#   sqlite3 src/VulnShop/vulnshop.db "select UserName || ':' || PasswordHash from Users"
set -euo pipefail
declare -A table
while IFS= read -r word; do
  table[$(printf '%s' "$word" | sha256sum | cut -d' ' -f1)]=$word
done < "$2"
while IFS=: read -r user hash; do
  if [[ -n ${table[$hash]:-} ]]; then echo "$user: ${table[$hash]}"; fi
done < "$1"
