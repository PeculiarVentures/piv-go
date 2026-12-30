#!/bin/sh
# Run from the repository root. Keep the caller's paths and terminal intact.
set -eu
case "${1:-}" in
    fusion|yubikey) tool="$1"; shift ;;
    *) echo "Usage: $0 {fusion|yubikey} [checker flags]" >&2; exit 2 ;;
esac
if [ ! -f "./cmd/$tool-check/main.go" ]; then
    echo "Run this script from the piv-go repository root." >&2
    exit 2
fi
umask 077
rev=$(git rev-parse --verify HEAD)
changes=$(git status --porcelain)
dirty=false
if [ -n "$changes" ]; then dirty=true; fi
pkg=github.com/PeculiarVentures/piv-go/internal/qualification
exec go run -buildvcs=true -ldflags "-X $pkg.Revision=$rev -X $pkg.Modified=$dirty" "./cmd/$tool-check" "$@"
