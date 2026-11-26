#!/bin/bash
# uso: tools/snapall.sh <outdir>  — genera uno snapshot per ogni sezione e dimensione
out=${1:-$HOME/snaps}; mkdir -p $out
declare -A N=([1]=7 [2]=5 [3]=5 [4]=4)
for size in "80 24" "120 36" "200 50"; do
  set -- $size; w=$1; h=$2
  for a in 1 2 3 4; do
    for ((s=0; s<${N[$a]}; s++)); do
      timeout 60 bun tools/snap.tsx $w $h $a $s 2>/dev/null > $out/${w}x${h}_a${a}_s${s}.txt &
    done
  done
  wait
done
ls $out | wc -l
