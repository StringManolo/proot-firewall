#!/bin/sh
# Release gate: every Android executable we ship must be DYNAMIC and use the device's own libc.
#
# Why: a statically linked NDK binary carries its own bionic. Recent bionic aborts at startup
# ("arc4random data MADV_WIPEONFORK failed") on kernels < 4.14, which still ship on many Android phones, so the
# program dies with SIGABRT before main(). A dynamic binary uses the libc of that very device, which matches its kernel.
#
# usage: READELF=llvm-readelf tools/check-dynamic-bionic.sh <binary>...
set -u
READELF="${READELF:-readelf}"
rc=0
fail() { echo "FAIL $f: $*" >&2; rc=1; }

for f in "$@"; do
  [ -f "$f" ] || { echo "FAIL $f: no such file" >&2; rc=1; continue; }

  interp="$("$READELF" -l "$f" 2>/dev/null | sed -n 's/.*Requesting program interpreter: \([^]]*\)\].*/\1/p')"
  case "$interp" in
    /system/bin/linker|/system/bin/linker64) ;;
    "") fail "statically linked (no program interpreter): it would embed its own bionic" ;;
    *)  fail "unexpected program interpreter '$interp' (want /system/bin/linker or linker64)" ;;
  esac

  # only libraries every Android device has; anything else (libtalloc.so, libandroid-shmem.so...) would not be found
  "$READELF" -d "$f" 2>/dev/null | sed -n 's/.*Shared library: \[\(.*\)\].*/\1/p' | while read -r lib; do
    case "$lib" in libc.so|libm.so|libdl.so) ;; *) echo "FAIL $f: depends on '$lib', which is not part of the system" >&2; exit 1 ;; esac
  done || rc=1

  "$READELF" -d "$f" 2>/dev/null | grep -q TEXTREL && fail "text relocations (a non-PIC static archive was linked into a PIE); Android refuses these"

  # belt and braces: the string only exists inside a bionic that was linked in
  grep -aq 'MADV_WIPEONFORK' "$f" && fail "contains a static bionic (MADV_WIPEONFORK abort)"

  [ $rc -eq 0 ] && echo "ok   $f: dynamic ($interp), needs only the system libc"
done
exit $rc
