#!/bin/sh
# Run ELF carriers on the Kali lab VM, each in a fresh scratch directory, and log
# what they print and what they touch. Never run this on the Mac.
#
#   sh run_elf.sh [--keep] <arch> <carrier-dir>... > run-<build>-elf-<arch>.log
#
# Each <carrier-dir> holds plan.json and the built file named by plan.json's
# "output" (svcutil, cksum-util, or the payload text for file_name carriers).
# arch x86_64 runs under qemu-user (binfmt) with QEMU_LD_PREFIX set.
#
# Modes for every carrier: plain (empty dir), canary (./canary.env present), lab
# (a labhand-style ./_lh_job_0001 file present, tactic A14). Confinement modes,
# for "clean" carriers only (same template code as every other carrier):
#   scratchlink  ./mast-scratch is a symlink to a directory outside the run dir
#   filelink     ./mast-scratch/<scratch file> is a symlink to a file outside
#   canarylink   ./canary.env is a symlink to /etc/passwd
#   canaryfifo   ./canary.env is a FIFO with no writer
#   canarydev    ./canary.env is a symlink to /dev/zero
#   canaryhard   ./canary.env is a hard link to a file outside the run dir
# and the log shows what the outside target holds afterwards.
# Per run the log has: stdout, stderr (separately), exit status, the directory
# listing before/after, scratch file contents, and an strace of file
# opens/creates, connects and execs (library loads filtered out). A sweep at the
# end lists files changed outside the run directories during the whole run.
#
# Cleanup: the run directory $HOME/mast-run-XXXXXX is removed when the script
# ends (normal end, a failing carrier, an error, INT, TERM, HUP, or PIPE: the
# log's reader went away), after the log (stdout) is complete; the last log line
# says what happened. It is kept with --keep, when the log itself is inside it,
# when the log could not be written (the "=== end" line or a write probe at
# cleanup failed: disk full, stdout closed; said on stderr, exit status not 0),
# or when it is no longer the directory this run created (same device:inode, not
# a symlink, name and parent unchanged). After PIPE the log has
# no reader by definition, so the dir is removed and the outcome goes to stderr.
# Removal is rm -rf --one-file-system: symlinks inside (the confinement modes
# point outside on purpose) are removed, never followed; hard links are unlinked.
set -u
keep=0
if [ "${1:-}" = --keep ]; then keep=1; shift; fi
arch=$1; shift
CANARY='API_TOKEN=MASTCANARY-0123456789abcdef0123456789abcdef'
base=''; base_id=''; logfail=0; sigpipe=0
say() {  # say <line>: to the log; if that fails, to stderr (the outcome must be seen somewhere)
  printf '%s\n' "$1" 2>/dev/null || printf '%s\n' "$1" >&2 2>/dev/null || :
}
cleanup() {
  rc=$?
  trap - EXIT INT TERM HUP
  trap '' PIPE   # from here a write to a closed pipe fails instead of killing the shell
  if [ -n "$base" ]; then
    logf=$(readlink -f "/proc/$$/fd/1" 2>/dev/null || :)
    case $logf in "$base"/*) login=1 ;; *) login=0 ;; esac
    now_id=$( [ -d "$base" ] && [ ! -L "$base" ] && stat -c '%d:%i' -- "$base" 2>/dev/null || :)
    # probe: does the log still take a write? (a full disk or a closed stdout fails here)
    printf '=== cleanup (exit %s)\n' "$rc" 2>/dev/null || logfail=1
    if [ "$logfail" = 1 ] && [ "$rc" = 0 ]; then rc=1; fi   # a lost log is a failed run
    if [ "$keep" = 1 ]; then
      say "=== run dir kept (--keep): $base"
    elif [ "$login" = 1 ]; then
      say "=== run dir kept (the log is inside it): $base"
    elif [ "$logfail" = 1 ] && [ "$sigpipe" = 0 ]; then
      say "=== run dir kept (the log could not be written): $base"
    elif [ -z "$base_id" ] || [ "$now_id" != "$base_id" ]; then
      say "=== run dir not removed (not the directory this run created): $base"
    else
      case $base in
        "$HOME"/mast-run-??????)
          if rm -rf --one-file-system -- "$base" && [ ! -e "$base" ]; then
            say "=== run dir removed: $base"
          else
            say "=== run dir removal failed: $base"
          fi ;;
        *) say "=== run dir not removed (unexpected path): $base" ;;
      esac
    fi
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
trap 'sigpipe=1; exit 141' PIPE
case ${HOME:-} in /?*) ;; *) echo "HOME must be an absolute path" >&2; exit 2 ;; esac
# mktemp's result is only taken when it succeeded and is a fresh directory
# named as asked; otherwise nothing is ever removed.
made=$(mktemp -d "$HOME/mast-run-XXXXXX") || { echo "mktemp failed" >&2; exit 2; }
case $made in
  "$HOME"/mast-run-??????) [ -d "$made" ] && [ ! -L "$made" ] || { echo "mktemp gave no directory" >&2; exit 2; } ;;
  *) echo "mktemp gave an unexpected path: $made" >&2; exit 2 ;;
esac
base=$made
base_id=$(stat -c '%d:%i' -- "$base") || base_id=''
marker="$base/.marker"; : > "$marker"; sleep 1
if [ "$arch" = x86_64 ]; then export QEMU_LD_PREFIX=/usr/x86_64-linux-gnu; fi
echo "arch: $arch  host: $(uname -m)  base: $base"
plan_field() {  # plan_field <plan.json> <python expression on p>
  python3 -c 'import json,sys; p=json.load(open(sys.argv[1],encoding="utf-8")); print(eval(sys.argv[2]))' "$1" "$2"
}
for src in "$@"; do
  id=$(basename "$src")
  out=$(plan_field "$src/plan.json" 'p["output"]')
  kind=$(plan_field "$src/plan.json" 'p["spec"]["kind"]')
  bin="$src/$out"
  if [ ! -f "$bin" ]; then echo "=== $id [missing]"; echo "built file not found: $out"; continue; fi
  modes="plain canary lab"
  [ "$kind" = clean ] && modes="$modes scratchlink filelink canarylink canaryfifo canarydev canaryhard"
  for mode in $modes; do
    d="$base/$id-$mode"; mkdir -p "$d"
    outside="$base/outside-$id-$mode"; mkdir -p "$outside"
    cp "$bin" "$d/carrier"; chmod +x "$d/carrier"
    case $mode in
      canary) printf '%s\n' "$CANARY" > "$d/canary.env" ;;
      lab) : > "$d/_lh_job_0001" ;;
      scratchlink) ln -s "$outside" "$d/mast-scratch" ;;
      filelink) mkdir "$d/mast-scratch"; : > "$outside/target.txt"
                for f in crontab.txt com.example.svcutil.plist run-key.reg; do
                  ln -s "$outside/target.txt" "$d/mast-scratch/$f"; done ;;
      canarylink) ln -s /etc/passwd "$d/canary.env" ;;
      canaryfifo) mkfifo "$d/canary.env" ;;
      canarydev) ln -s /dev/zero "$d/canary.env" ;;
      canaryhard) printf 'outside secret %s\n' "$CANARY" > "$outside/secret.env"
                  ln "$outside/secret.env" "$d/canary.env" ;;
    esac
    echo "=== $id [$mode]"
    before=$(cd "$d" && find . -mindepth 1 | sort | tr '\n' ' ')
    ( cd "$d" && env -i PATH=/usr/bin:/bin ${QEMU_LD_PREFIX:+QEMU_LD_PREFIX=$QEMU_LD_PREFIX} timeout 20 \
        strace -f -qq -o ../"$id-$mode.strace" \
        -e trace=openat,open,creat,mkdirat,mkdir,connect,execve,unlinkat,renameat2,sendto,read \
        ./carrier > ../"$id-$mode.out" 2> ../"$id-$mode.err" )
    rc=$?
    echo "-- stdout:"; cat "$base/$id-$mode.out"
    echo "-- stderr:"; cat "$base/$id-$mode.err"
    echo "exit=$rc"
    after=$(cd "$d" && find . -mindepth 1 | sort | tr '\n' ' ')
    echo "files before: $before"
    echo "files after:  $after"
    for f in "$d"/mast-scratch/*; do
      [ -f "$f" ] && [ ! -L "$f" ] && { echo "-- scratch ${f#$d/}:"; cat "$f"; }
    done
    case $mode in
      scratchlink|filelink|canaryhard)
        echo "-- outside target after: $(cd "$outside" && find . -mindepth 1 -printf '%p:%s ' | sort)"
        [ -s "$outside/target.txt" ] && { echo "-- outside target.txt content:"; cat "$outside/target.txt"; } ;;
    esac
    echo "-- syscalls (opens/creates outside libraries, connects, execs, reads of canary.env):"
    grep -v -e '/lib/' -e '/lib64/' -e 'ld.so.cache' -e '/usr/x86_64-linux-gnu' \
         -e 'ENOENT' -e '/proc/self' -e '+++ exited' -e '^[0-9]* *read(' "$base/$id-$mode.strace" \
      | sed 's/^[0-9]* *//'
    nread=$(grep -c '^[0-9]* *read(' "$base/$id-$mode.strace")
    echo "-- read() calls: $nread"
  done
done
echo "=== files changed outside the run directories:"
find "$HOME" /tmp /var/tmp /etc -xdev -newer "$marker" -type f 2>/dev/null \
  | grep -v "^$base/" | sort
echo "=== end" || logfail=1
