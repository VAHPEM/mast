#!/bin/zsh
# run_attack.sh: mast attack --budget 5000 at seeds 0 and 1, before (HEAD copy) and after (this tree).
R=${0:A:h}; ROOT=${R:h:h:h}; PY=~/venvs/mast/bin/python
H=$(mktemp -d)
run() { # name srcdir seed
  ( cd $2 && env HOME=$H PYTHONPATH=$2 $PY -m mast.cli attack --seed $3 --budget 5000 --max-seconds 30000 \
      --out $R/attack-$1-s$3 > $R/attack-$1-s$3.log 2>&1; echo "rc=$?" >> $R/attack-$1-s$3.log ) &
}
B=${MAST_BEFORE_SRC:?set MAST_BEFORE_SRC to the unpacked source tree (before)}   # git archive 2361b0b | tar -x -C $B
run before $B 0; run before $B 1; run after $ROOT 0; run after $ROOT 1
wait
