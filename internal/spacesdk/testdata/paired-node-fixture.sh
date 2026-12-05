#!/usr/bin/env bash
set -euo pipefail
# Read fd 3 exactly: BSD head buffers past its count on a pipe.
export LC_ALL=C

mode=${0##*/}
if [ "$mode" = real ]; then
	printf '%s\n' "$$" >>"$0.pid"
	exec node "$@"
fi
if [ "$mode" = probe ]; then
	# The probe writes its records to fd 2, which the broker discards.
	exec node "$@" 2>>"$0.log"
fi
printf '%s\n' "$$" >"$0.pid"
# Read the source length and the embedded source that the supervisor reopens.
read -r a b c d < <(dd bs=1 count=4 <&3 2>/dev/null | od -An -tu1)
IFS= read -r -d '' -N "$(((a<<24) | (b<<16) | (c<<8) | d))" _ <&3
printf '%s\n' '{"phase":"ready","codeCache":"off"}'
IFS= read -r header <&3
if [ "$mode" = self-exit-child ]; then
	# Die without being killed, leaving a child that holds the pipes.
	sleep 30 &
	printf '%s\n' "$!" >"$0.child"
	exit 1
fi
# The call start carries a nonce that the final done line must repeat.
nonce=${header:1:26}
done_line="{\"phase\":\"done\",\"nonce\":\"$nonce\"}"

if [ "$mode" = done-as-result ]; then
	dd bs=1 count=4 <&3 >/dev/null 2>&1
	printf '%s\n' "$done_line" "$done_line"
	exit 0
fi

if [ "$mode" = oversized-prepared ]; then
	payload=x
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17; do
		payload=$payload$payload
	done
	printf '{"phase":"prepared","headers":{"authorization":"%s"},"acceptSignature":"synthetic"}\n' "$payload"
	exit 0
fi

prepared='{"phase":"prepared","headers":{"authorization":"synthetic"},"acceptSignature":"synthetic"}'
printf '%s\n' "$prepared"
IFS= read -r phase <&3
if [ "$phase" = '{"phase":"abort"}' ]; then
	case "$mode" in
		stray-child)
			# A child that holds the worker's descriptors and outlives it.
			sleep 30 &
			printf '%s\n' "$!" >"$0.child"
			done_line='{"phase":"done"}'
			;;
		wrong-nonce) done_line='{"phase":"done","nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAA"}' ;;
		bare-done) done_line='{"phase":"done"}' ;;
	esac
	printf '%s\n' '{"phase":"aborted"}' "$done_line"
	if [ "$mode" != real-nonce ]; then
		# Stay alive so the test can see the broker kill this worker.
		sleep 5
	fi
	exit 0
fi
# The verified test cases send an eight-byte body in a single chunk.
dd bs=1 count=16 <&3 >/dev/null 2>&1

case "$mode" in
	oversized-verified)
		remaining=$((104857600 - ${#prepared} - ${#done_line} - 2))
		prefix='{"phase":"verified","result":{"padding":"'
		suffix='"}}'
		padding_size=$((remaining + 1 - ${#prefix} - ${#suffix} - 1))
		printf '%s' "$prefix"
		head -c "$padding_size" /dev/zero | tr '\000' x
		printf '%s\n' "$suffix"
		;;
	trailing)
		printf '%s\n' '{"phase":"verified","result":{}}' '{"phase":"extra"}'
		;;
	ready-done)
		printf '%s\n' '{"phase":"verified","result":{}}' '{"phase":"ready","codeCache":"off"}'
		;;
	cache-done)
		printf '%s\n' '{"phase":"verified","result":{}}' '{"phase":"done","codeCache":"accepted"}'
		;;
	*)
		printf '%s\n' '{"phase":"verified","result":{}}'
		;;
esac
