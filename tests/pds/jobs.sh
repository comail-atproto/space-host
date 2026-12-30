#!/usr/bin/env bash
# jobs.sh: prints the kinds and versions for the daily run, as its job matrix:
# the newest version of each kind, and what big hosts run today when that is not
# the newest. A host that does not answer gives a warning. Bluesky's own servers
# name a commit that is not public, so they are not here.
set -euo pipefail
newest_of=(reference reference-older-accounts separate-sign-in before-spaces rsky rsky-older-accounts cocoon tranquil)
hosts=(
  'rsky blacksky.app'
  'reference eurosky.social'
  'reference northsky.social'
  'reference selfhosted.social'
  'reference tngl.sh'
)
fetch() { curl -fsSL --max-time 20 --retry 2 "$1"; }
skip() { echo "::warning::$host: $1" >&2; }

newest="$(npm view @atproto/pds version)"
rsky="$(mktemp -d)"
trap 'rm -rf "$rsky"' EXIT
git clone -q --filter=blob:none --no-checkout https://github.com/blacksky-algorithms/rsky.git "$rsky"
rsky_version() { git -C "$rsky" show "$1:rsky-pds/Cargo.toml" | sed -n 's/^version = "\(.*\)"/\1/p' | head -1; }

for entry in "${hosts[@]}"; do
  read -r kind host <<<"$entry"
  live="$(fetch "https://$host/xrpc/_health" | jq -r '.version // empty')" || true
  [ -n "$live" ] || { skip 'no answer'; continue; }
  if [ "$kind" = rsky ]; then
    [ "$live" != "$(rsky_version HEAD)" ] || continue
    # rsky has no tags, so take the last commit with that version.
    version=''
    for commit in $(git -C "$rsky" log --first-parent --format=%H -G'^version = ' -- rsky-pds/Cargo.toml); do
      if [ "$(rsky_version "$commit")" = "$live" ]; then version="$commit"; break; fi
    done
    [ -n "$version" ] || { skip "rsky $live is not in its source"; continue; }
    kind='rsky-older-accounts'
  else
    version="$live"
    # The makers' image has a version of its own, which names the npm version.
    if [[ "$live" =~ ^0\.4\.[0-9]{4}$ ]]; then
      version="$(fetch "https://raw.githubusercontent.com/bluesky-social/pds/v$live/service/package.json" | jq -r '.dependencies["@atproto/pds"] // empty')" || true
    fi
    [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { skip "unknown version $live"; continue; }
    [ "$version" != "$newest" ] || continue
    [ "$(printf '%s\n' 0.6.0 "$version" | sort -V | head -1)" = 0.6.0 ] || kind='before-spaces'
  fi
  jq -nc --arg kind "$kind" --arg version "$version" --arg host "$host" --arg live "$live" '$ARGS.named'
done | jq -sc '
  # 0.6.0 is the first reference version with Spaces.
  ($ARGS.positional | map({kind: ., version: "", name: .})) + [{kind: "reference", version: "0.6.0", name: "reference 0.6.0"}]
  + (group_by([.kind, .version]) | map(.[0] + {name: "\(.[0].kind) \(.[0].live), live on \(map(.host) | join(" and "))"} | del(.host, .live)))
  | unique_by([.kind, .version])' --args "${newest_of[@]}"
