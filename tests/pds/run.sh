#!/usr/bin/env bash
# run.sh KIND [VERSION]: runs Comail's sign-in and app tests against one PDS.
# KIND is a file in lab/kinds. VERSION is a version of that PDS, and the newest
# one if you leave it out. The results, pictures and server logs go to lab/out.
set -euo pipefail
kind="${1:?give a kind from lab/kinds}"
cd "$(dirname "${BASH_SOURCE[0]}")/lab"
export PDS_KIND="$kind" TESTS="${TESTS:-.}"
[ -z "${2:-}" ] || export PDS_VERSION="$2"

npm install --no-audit --no-fund --silent
# The npm versions of the reference PDS.
version="$(sed -n 's#.*/lab/versions/${PDS_VERSION:-\([^}]*\)}.*#\1#p' "kinds/$kind.yaml")"
if [ -n "$version" ]; then
  version="${PDS_VERSION:-$version}"
  npm install --no-audit --no-fund --silent --prefix "versions/$version" "@atproto/pds@$version"
fi
# The version that makes the older accounts.
for older in $(sed -n 's#.*VERSION_DIR: /lab/versions/\([0-9.]*\).*#\1#p' "kinds/$kind.yaml"); do
  npm install --no-audit --no-fund --silent --prefix "versions/$older" "@atproto/pds@$older"
done
if [[ "$kind" == rsky* ]] && ! docker image inspect "comail-lab/rsky:${PDS_VERSION:-latest}" >/dev/null 2>&1; then
  docker build -t "comail-lab/rsky:${PDS_VERSION:-latest}" -f rsky-pds/Dockerfile "https://github.com/blacksky-algorithms/rsky.git${PDS_VERSION:+#$PDS_VERSION}"
fi
# Space Host itself, which needs its SDK bundle.
[ -f ../../../internal/spacesdk/bundle.mjs ] || { npm --prefix ../../../internal/spacesdk ci --no-audit --no-fund --silent && npm --prefix ../../../internal/spacesdk run --silent build; }
CGO_ENABLED=0 go build -o spaces-broker ../../../cmd/comail-spaces-broker
CGO_ENABLED=0 go test -c -tags pdslab -o apps.test ..

compose() { docker compose --project-directory . -f compose.yaml -f "kinds/$kind.yaml" "$@"; }
compose down -v --remove-orphans >/dev/null 2>&1 || true
rm -rf out && mkdir -p out
# A registry can fail for a moment.
for wait in 10 30 0; do compose pull --quiet && break; sleep "$wait"; done
status=0
compose up --abort-on-container-exit --exit-code-from apps --no-log-prefix --attach apps 2>out/compose.log | tee out/result.txt || status=$?
compose logs --no-color > out/servers.log 2>&1
compose down -v >/dev/null 2>&1

{
  echo "### $kind: $(sed -n 's/^PDS version: //p' out/result.txt | head -1)"
  echo
  echo '| Test | Result |'
  echo '| --- | --- |'
  sed -nE 's/^ +--- (PASS|FAIL): Test([^ ]+) .*/| \2 | \1 |/p; s/^--- (SKIP|FAIL): Test([^ ]+) .*/| \2 | \1 |/p' out/result.txt | sed 's/| PASS |/| works |/; s/| FAIL |/| **fails** |/; s/| SKIP |/| no Spaces, and Comail says so |/; s/_/ /g; s/InboxSignIn/Inbox sign-in/; s/AppSignIn/App sign-in/; s/SpaceHost/New member/; s#/#: #'
} > out/result.md
# Say why on the check itself.
[ "$status" = 0 ] || echo "::error::$kind: $({ grep -E -- '--- FAIL|_test\.go:[0-9]+:' out/result.txt || tail -4 out/compose.log; } | head -8 | sed 's/$/%0A/' | tr -d '\n')"
exit "$status"
