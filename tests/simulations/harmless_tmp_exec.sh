#!/bin/sh
# Safely exercises EDR-001 on a monitored Linux endpoint.
set -eu
demo="$(mktemp /tmp/sentineledr-sleep.XXXXXX)"
trap 'rm -f "$demo"' EXIT HUP INT TERM
cp /bin/sleep "$demo"
chmod 0700 "$demo"
"$demo" 2
echo "Executed a harmless temporary-path binary; query alerts for EDR-001."
