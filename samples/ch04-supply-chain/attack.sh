#!/usr/bin/env bash
# Chapter 4: dependency confusion, reproduced offline with two local folder feeds.
# Usage: samples/ch04-supply-chain/attack.sh vulnerable|fixed
# Nothing is downloaded and nothing is published: both "feeds" are folders in a temp dir.
set -euo pipefail

mode="${1:-vulnerable}"
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Writes a minimal .nupkg (a zip with a .nuspec inside).
make_package() { # id version feed-dir
  local tmp; tmp="$(mktemp -d)"
  cat > "$tmp/$1.nuspec" <<NUSPEC
<?xml version="1.0"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata><id>$1</id><version>$2</version><authors>demo</authors><description>demo</description></metadata>
</package>
NUSPEC
  mkdir -p "$3"
  (cd "$tmp" && zip -q "$3/$1.$2.nupkg" "$1.nuspec")
  rm -rf "$tmp"
}

# 1. The real package, on the company's internal feed.
make_package Contoso.Pricing 1.2.0 "$work/feeds/internal"
# 2. The attacker's package: same id, higher version, on the public feed.
make_package Contoso.Pricing 1.99.0 "$work/feeds/public"

cp "$here/Consumer/Consumer.csproj" "$work/"
cp "$here/$mode/nuget.config" "$work/"

# 3. Restore with a fresh global packages folder, as a clean CI agent would.
(cd "$work" && NUGET_PACKAGES="$work/global-packages" dotnet restore --nologo -v q)

resolved="$(grep -o '"Contoso.Pricing/[^"]*"' "$work/obj/project.assets.json" | head -1 | tr -d '"')"
echo "Resolved: $resolved"
