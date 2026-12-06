#!/bin/zsh
# run_attack_rev8.sh: mast attack --budget 5000 at seeds 0 and 1, base (git archive 692b746 = main
# after round 3, before this fix round) and rev8 (this tree), in parallel.
R=${0:A:h}; ROOT=${R:h:h:h}; PY=~/venvs/mast/bin/python
H=$(mktemp -d)
run() { # name srcdir seed
  ( cd $2 && env HOME=$H PYTHONPATH=$2 $PY -m mast.cli attack --seed $3 --budget 5000 --max-seconds 30000 \
      --out $R/attack-$1-s$3 > $R/attack-$1-s$3.log 2>&1; echo "rc=$?" >> $R/attack-$1-s$3.log ) &
}
B=${MAST_BASE_SRC:?set MAST_BASE_SRC to the unpacked source tree (base)}   # git archive 692b746 | tar -x -C $B
run base $B 0; run base $B 1; run rev8 $ROOT 0; run rev8 $ROOT 1
wait
