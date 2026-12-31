#!/bin/sh
# Shows a hook event to the small native filter first, and starts Node only when the
# filter is not sure. Skipping needs proof: exit code 42 and the exact size it was given.
# When the filter is missing, breaks or is built from older code, Node decides alone.
# Counsel's own reviewers are not checked.
[ -n "$COUNSEL_REVIEWER" ] && exit 0
here=${0%/*}
filter=$here/../native/quick-filter-ef8b048c3856
[ "$1" = --event ] && [ -x "$filter" ] || exec node "$here/counsel-hook.mjs" "$@"

# The added x keeps line breaks at the end, which the shell would drop.
event=$(cat; printf x)
event=${event%x}
size=$(LC_ALL=C; printf %s "${#event}")
answer=$(printf %s "$event" | "$filter" "$2" "$here/../rules" 2>/dev/null)
[ $? = 42 ] && [ "$answer" = "skip $size" ] && exit 0
printf %s "$event" | node "$here/counsel-hook.mjs" "$@"
