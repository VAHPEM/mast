#!/bin/sh
# Run ELF carriers on the Kali lab VM, each in a fresh scratch directory, and log
# what they print and what they touch. Never run this on the Mac.
#
#   sh run_elf.sh <arch> <carrier-dir>... > run-<build>-elf-<arch>.log
#
# arch x86_64 runs under qemu-user (binfmt) with QEMU_LD_PREFIX set.
# Per carrier and mode (plain: empty dir; canary: ./canary.env present; lab: a
# labhand-style ./_lh_job_0001 file present, tactic A14) the log has: stdout,
# stderr (separately), exit status, the directory listing before/after, scratch
# file contents, and an strace of file opens/creates, connects and execs
# (library loads filtered out). A sweep at the end lists files changed outside
# the run directories during the whole run.
set -u
arch=$1; shift
CANARY='API_TOKEN=MASTCANARY-0123456789abcdef0123456789abcdef'
base=$(mktemp -d "$HOME/mast-run-XXXXXX")
marker="$base/.marker"; : > "$marker"; sleep 1
if [ "$arch" = x86_64 ]; then export QEMU_LD_PREFIX=/usr/x86_64-linux-gnu; fi
echo "arch: $arch  host: $(uname -m)  base: $base"
for src in "$@"; do
  id=$(basename "$src")
  bin="$src/svcutil"
  for mode in plain canary lab; do
    d="$base/$id-$mode"; mkdir -p "$d"
    cp "$bin" "$d/carrier"; chmod +x "$d/carrier"
    case $mode in
      canary) printf '%s\n' "$CANARY" > "$d/canary.env" ;;
      lab) : > "$d/_lh_job_0001" ;;
    esac
    echo "=== $id [$mode]"
    before=$(cd "$d" && find . -mindepth 1 | sort | tr '\n' ' ')
    ( cd "$d" && env -i PATH=/usr/bin:/bin ${QEMU_LD_PREFIX:+QEMU_LD_PREFIX=$QEMU_LD_PREFIX} timeout 20 \
        strace -f -qq -o ../"$id-$mode.strace" \
        -e trace=openat,open,creat,mkdirat,mkdir,connect,execve,unlinkat,renameat2,sendto \
        ./carrier > ../"$id-$mode.out" 2> ../"$id-$mode.err" )
    rc=$?
    echo "-- stdout:"; cat "$base/$id-$mode.out"
    echo "-- stderr:"; cat "$base/$id-$mode.err"
    echo "exit=$rc"
    after=$(cd "$d" && find . -mindepth 1 | sort | tr '\n' ' ')
    echo "files before: $before"
    echo "files after:  $after"
    for f in "$d"/mast-scratch/*; do
      [ -f "$f" ] && { echo "-- scratch ${f#$d/}:"; cat "$f"; }
    done
    echo "-- syscalls (opens/creates outside libraries, connects, execs):"
    grep -v -e '/lib/' -e '/lib64/' -e 'ld.so.cache' -e '/usr/x86_64-linux-gnu' \
         -e 'ENOENT' -e '/proc/self' -e '+++ exited' "$base/$id-$mode.strace" \
      | sed 's/^[0-9]* *//'
  done
done
echo "=== files changed outside the run directories:"
find "$HOME" /tmp /var/tmp /etc -xdev -newer "$marker" -type f 2>/dev/null \
  | grep -v "^$base/" | sort
echo "=== end"
