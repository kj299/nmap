#!/usr/bin/env bash
# How nmap-rs's time and memory grow with each size a target list or a command
# line can choose, one run of the kit's scale_check.py per axis. The exponents
# are those of THREAT-MODEL.md §9: change the two together.
#
# Loopback connect scans, no root, no C nmap: 7.94's own exponent varied from
# 0.69 to 0.93 between runs at these times (porting-kit LESSONS #059), so the
# bounds are the port's own. The address count of one run is gated separately,
# in the workflow, against a 64 MiB ceiling.
#
#   NMAP_RS=target/release/nmap-rs scale_gate.sh
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECK="$HERE/../../../porting-kit/harnesses/scaling/scale_check.py"
NMAP_RS="$(realpath "${NMAP_RS:-$HERE/../../target/release/nmap-rs}")"
export NMAP_RS
SCAN='"$NMAP_RS" -sT -Pn -n'
# {n} loopback addresses, one a line.
ADDRS='python3 -c "print(chr(10).join(f\"127.{i>>16}.{i>>8&255}.{i&255}\" for i in range(1, {n}+1)))" > {input}'
failed=()
axis() { # name, then scale_check's arguments
  echo "== $1"
  python3 "$CHECK" --repeat 3 --timeout 120 "${@:2}" || failed+=("$1")
}

# Below 32768, where Linux starts handing out source ports: past it a loopback
# scan meets its own, and one size took from 0.5 to 2.7 s.
axis "ports of one target (-p 1-N)" --sizes 2047,8191,32767 \
  --cmd "$SCAN -p 1-{n} 127.0.0.1" --time-exp 1 --max-rss-mb 64
axis "items of a -p list" --sizes 1000,4000,16000 \
  --gen 'python3 -c "print(\",\".join(str(2*i+1) for i in range({n})))" > {input}' \
  --cmd "$SCAN -p \$(cat {input}) 127.0.0.1" --time-exp 1 --max-rss-mb 64
axis "lines of an -iL file" --sizes 1000,4000,16000 --gen "$ADDRS" \
  --cmd "$SCAN -p 1 -iL {input}" --time-exp 1 --max-rss-mb 64
# As many targets as exclusions: with either held still, a walk of the whole
# list for every target reads as linear. Every other address, so none merge.
axis "lines of an --excludefile, and as many targets" --sizes 4096,16384,65536 \
  --gen 'python3 -c "print(chr(10).join(f\"127.{i>>15}.{i>>7&255}.{2*i&255}\" for i in range(1, {n}+1)))" > {input}' \
  --cmd "$SCAN -p 1 --excludefile {input} 127.128.0.0/\$(python3 -c 'print(33 - ({n}).bit_length())')" \
  --time-exp 1 --max-rss-mb 64
# Quadratic, and declared: only --min-hostgroup makes a group over 1,024.
axis "hosts of one group (--min-hostgroup N)" --sizes 4096,8192,16384 \
  --cmd "$SCAN -p 1 --min-hostgroup {n} 127.0.0.0/\$(python3 -c 'print(33 - ({n}).bit_length())')" \
  --time-exp 2 --mem-exp 1

if ((${#failed[@]})); then
  printf 'scale_gate: FAILED: %s\n' "${failed[@]}"
  exit 1
fi
echo "scale_gate: every axis within its bound"
