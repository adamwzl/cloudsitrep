"""The "Fix Script.sh" file: the fix commands as a bash script a human reviews and runs.

CloudSitrep itself never runs a fix. The script previews by default; with --apply it asks before each check.
Everything that comes from AWS data (resource IDs, names) goes through shlex.quote, so nothing in it can
break out of its quoting.
"""
from __future__ import annotations

import re
import shlex
from datetime import date
from pathlib import Path

# placeholder in a command -> (script variable, what the admin puts there)
SETTINGS = {
    "<PROFILE-WITH-AmazonSSMManagedInstanceCore>": (
        "SSM_INSTANCE_PROFILE", "name of an instance profile whose role has AmazonSSMManagedInstanceCore"),
    "<FLOW-LOG-BUCKET>": ("FLOW_LOG_BUCKET", "name of the S3 bucket that receives VPC flow logs"),
    "<LOG-GROUP>": ("CLIENT_VPN_LOG_GROUP", "CloudWatch Logs group for Client VPN connection logs"),
}
_PARTITION = "<PARTITION>"          # derived from the credentials at --apply time
_KNOWN = re.compile("|".join(re.escape(k) for k in [*SETTINGS, _PARTITION]))
_OTHER = re.compile(r"<[A-Za-z][^<>]*>")
_DELETES = re.compile(r"(?m)^aws \S+ delete-")

_USAGE = [
    'bash "<file>"                      preview: print every check and command, run nothing (the default)',
    'bash "<file>" --apply              run, asking before each check: y = run it, n = skip, a = run this and all '
    "remaining, q = quit",
    "options:",
    "  --only TEXT                      only checks whose name contains TEXT (case-insensitive; repeatable)",
    "  --severity High|Medium|Low       that severity and above",
    "  --log FILE                       where --apply writes its log (default ./fix-run-YYYYmmdd-HHMMSS.log)",
    "  --help",
    "Review every command before you run it. Run with an operator role for the account named on each check.",
    "Re-run the scan afterwards to confirm.",
]


def _one_line(text) -> str:
    return " ".join(str(text).split())


def _scan(line: str) -> tuple[str, str]:
    """(code, trailing '# comment') for one shell line, quote-aware."""
    state = ""                       # "", "'" or '"'
    for i, ch in enumerate(line):
        if state:
            if ch == state:
                state = ""
        elif ch in "'\"":
            state = ch
        elif ch == "#" and (i == 0 or line[i - 1].isspace()):
            return line[:i], line[i + 1:].strip()
    return line, ""


def _regroup(code: str) -> list[tuple[str, bool]]:
    """(text, quoted) parts of a code string that holds no comment."""
    parts: list[tuple[str, bool]] = []
    cur: list[str] = []
    state = ""
    for ch in code:
        if state:
            cur.append(ch)
            if ch == state:
                parts.append(("".join(cur), True))
                cur, state = [], ""
        elif ch in "'\"":
            if cur:
                parts.append(("".join(cur), False))
            cur, state = [ch], ch
        else:
            cur.append(ch)
    if cur:
        parts.append(("".join(cur), bool(state)))
    return parts


def _logical_lines(cmd: str) -> list[str]:
    """Split a command into lines, keeping a newline that sits inside quotes (hostile data) in its line."""
    lines: list[str] = []
    cur: list[str] = []
    state = ""
    for ch in cmd:
        if state:
            if ch == state:
                state = ""
        elif ch in "'\"":
            state = ch
        elif ch == "\n":
            lines.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    lines.append("".join(cur))
    return [ln for ln in lines if ln.strip()]


def _build(cmd: str) -> tuple[list[str], set[str], bool]:
    """(bash body lines, setting variables needed, needs manual values) for one command text."""
    items: list[tuple[str, str]] = []      # ("note", text) | ("run", code with placeholders)
    manual = False
    for line in _logical_lines(cmd):
        if line.lstrip().startswith("#"):
            items.append(("note", _one_line(line.lstrip().lstrip("#"))))
            continue
        code, comment = _scan(line)
        code = code.strip()
        parts = _regroup(code)
        if comment:
            items.append(("note", _one_line(comment)))
        if code:
            unquoted = "".join(t for t, quoted in parts if not quoted)
            if _OTHER.search(_KNOWN.sub("", unquoted)):
                manual = True
            items.append(("run", code))
    body: list[str] = []
    needs: set[str] = set()
    for kind, text in items:
        if kind == "note" or manual:
            body.append(f"note {shlex.quote(text if kind == 'note' else _one_line(text))}")
            continue
        out = []
        for part, quoted in _regroup(text):
            if not quoted:
                for ph, (var, _) in SETTINGS.items():
                    if ph in part:
                        needs.add(var)
                part = _KNOWN.sub(lambda m: '"${%s}"' % (SETTINGS[m.group(0)][0] if m.group(0) in SETTINGS
                                                         else "PARTITION"), part)
            out.append(part)
        body.append("run " + "".join(out))
    return body or [":"], needs, manual


_ENGINE = r'''
# ---- engine -------------------------------------------------------------------------------------
MODE=preview
ONLY=()
MIN_SEV=""
LOG=""
DRY=1
CUR_ACCT=""
RUN_ALL=0
QUIT=0
GROUP_FAILED=0
CMD_OK=0
CMD_FAIL=0
N_RUN=0
N_SKIP=0
N_FAIL=0
N_SHOWN=0
PARTITION='<PARTITION>'

usage() {
  cat <<'EOF_USAGE'
@USAGE@
EOF_USAGE
}

die_usage() {
  printf '%s: %s\n' "${0##*/}" "$1" >&2
  printf 'Try --help.\n' >&2
  exit 2
}

lc() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

sev_rank() {
  case "$1" in
    High) echo 0 ;;
    Medium) echo 1 ;;
    Low) echo 2 ;;
    *) echo 9 ;;
  esac
}

log() {
  if [ "$MODE" = apply ] && [ -n "$LOG" ]; then
    printf '%s\n' "$*" >>"$LOG"
  fi
  return 0
}

note() {
  if [ "$DRY" = 1 ]; then
    printf '  # %s\n' "$1"
  else
    log "# $1"
  fi
}

run() {
  local shown rc
  shown=$(printf '%q ' "$@")
  shown=${shown% }
  if [ "$DRY" = 1 ]; then
    printf '  %s\n' "$shown"
    return 0
  fi
  printf '  + %s\n' "$shown"
  log "+ $shown"
  "$@" </dev/null 2>&1 | tee -a "$LOG"
  rc=${PIPESTATUS[0]}
  if [ "$rc" -eq 0 ]; then
    CMD_OK=$((CMD_OK + 1))
    log "  exit status 0"
  else
    CMD_FAIL=$((CMD_FAIL + 1))
    GROUP_FAILED=1
    printf '    FAILED (exit status %s)\n' "$rc"
    log "  FAILED, exit status $rc"
  fi
  return 0
}

while [ $# -gt 0 ]; do
  case "$1" in
    --apply) MODE=apply ;;
    --only)
      [ $# -ge 2 ] || die_usage "--only needs a value"
      ONLY+=("$2")
      shift
      ;;
    --severity)
      [ $# -ge 2 ] || die_usage "--severity needs High, Medium or Low"
      case "$(lc "$2")" in
        high) MIN_SEV=High ;;
        medium) MIN_SEV=Medium ;;
        low) MIN_SEV=Low ;;
        *) die_usage "--severity must be High, Medium or Low" ;;
      esac
      shift
      ;;
    --log)
      [ $# -ge 2 ] || die_usage "--log needs a file name"
      LOG="$2"
      shift
      ;;
    --help | -h)
      usage
      exit 0
      ;;
    *) die_usage "unknown argument: $1" ;;
  esac
  shift
done

selected() {
  local n=$1 hay t
  if [ -n "$MIN_SEV" ] && [ "$(sev_rank "${G_SEV[$n]}")" -gt "$(sev_rank "$MIN_SEV")" ]; then
    return 1
  fi
  if [ "${#ONLY[@]}" -gt 0 ]; then
    hay=$(lc "${G_CHECK[$n]}")
    for t in "${ONLY[@]}"; do
      case "$hay" in
        *"$(lc "$t")"*) return 0 ;;
      esac
    done
    return 1
  fi
  return 0
}

print_ids() {
  local i=0 id
  for id in "$@"; do
    if [ $((i % 6)) -eq 0 ]; then
      [ "$i" -gt 0 ] && printf '\n'
      printf '  '
    fi
    printf ' %s' "$id"
    i=$((i + 1))
  done
  printf '\n'
}

show_group() {
  local n=$1 heading ref ids
  heading="[$n/$GROUP_COUNT] [${G_SEV[$n]}] ${G_CHECK[$n]}"
  if [ "${G_DEL[$n]}" = 1 ]; then
    heading="$heading (deletes resources)"
  fi
  printf '\n%s\n' "$heading"
  printf 'account %s, region %s, due %s, %s resource(s):\n' "${G_ACCT[$n]}" "${G_REGION[$n]}" "${G_DUE[$n]}" \
    "${G_COUNT[$n]}"
  ref="G_IDS_$n[@]"
  ids=("${!ref}")
  print_ids "${ids[@]}"
  DRY=1
  "g$n"
}

missing_settings() {
  local v out=""
  for v in ${G_NEEDS[$1]}; do
    if [ -z "${!v:-}" ]; then
      out="$out $v"
    fi
  done
  printf '%s' "${out# }"
}

ANSWER=""
ask() {
  local ans
  while :; do
    printf '  Run this check? [y]es, [n]o, [a]ll remaining, [q]uit: '
    if ! IFS= read -r ans; then
      printf '\n'
      ANSWER=q
      return
    fi
    ans=${ans%$'\r'}
    case "$(lc "$ans")" in
      y | yes) ANSWER=y; return ;;
      n | no) ANSWER=n; return ;;
      a | all) ANSWER=a; return ;;
      q | quit) ANSWER=q; return ;;
    esac
  done
}

if [ "$MODE" = apply ]; then
  command -v aws >/dev/null 2>&1 || { echo "The aws CLI is not on PATH." >&2; exit 1; }
  if [ -z "$LOG" ]; then
    LOG="./fix-run-$(date +%Y%m%d-%H%M%S).log"
  fi
  if ! : >>"$LOG" 2>/dev/null; then
    echo "Cannot write the log file: $LOG" >&2
    exit 1
  fi
  ident=$(aws sts get-caller-identity --query '[Account,Arn]' --output text </dev/null) || {
    echo "aws sts get-caller-identity failed; check your credentials." >&2
    exit 1
  }
  read -r CUR_ACCT CUR_ARN <<<"$ident"
  PARTITION=$(printf '%s' "$CUR_ARN" | cut -d: -f2)
  log "Fix script run, account $CUR_ACCT, $CUR_ARN"
  printf 'Running as account %s (%s). Log: %s\n' "$CUR_ACCT" "$CUR_ARN" "$LOG"
fi

n=1
while [ "$n" -le "$GROUP_COUNT" ]; do
  if selected "$n"; then
    if [ "$QUIT" = 1 ]; then
      N_SKIP=$((N_SKIP + 1))
    else
      show_group "$n"
      N_SHOWN=$((N_SHOWN + 1))
      miss=$(missing_settings "$n")
      if [ "$MODE" != apply ]; then
        if [ -n "$miss" ]; then
          printf '  (set %s at the top of this script before --apply)\n' "$miss"
        fi
        if [ "${G_MANUAL[$n]}" = 1 ]; then
          printf '  Needs manual values; run it by hand.\n'
        fi
      elif [ "${G_MANUAL[$n]}" = 1 ]; then
        printf '  Needs manual values; run it by hand.\n'
        N_SKIP=$((N_SKIP + 1))
      elif [ "${G_ACCT[$n]}" != "$CUR_ACCT" ]; then
        printf '  Skipped: run with credentials for account %s (this is %s).\n' "${G_ACCT[$n]}" "$CUR_ACCT"
        N_SKIP=$((N_SKIP + 1))
      elif [ -n "$miss" ]; then
        printf '  Skipped: set %s at the top of this script.\n' "$miss"
        N_SKIP=$((N_SKIP + 1))
      else
        if [ "$RUN_ALL" = 1 ]; then
          ANSWER=y
        else
          ask
        fi
        case "$ANSWER" in
          q)
            QUIT=1
            N_SKIP=$((N_SKIP + 1))
            printf '  Quit.\n'
            ;;
          n)
            N_SKIP=$((N_SKIP + 1))
            printf '  Skipped.\n'
            ;;
          *)
            [ "$ANSWER" = a ] && RUN_ALL=1
            GROUP_FAILED=0
            log "== [$n/$GROUP_COUNT] [${G_SEV[$n]}] ${G_CHECK[$n]} (account ${G_ACCT[$n]}, ${G_REGION[$n]})"
            DRY=0
            "g$n"
            DRY=1
            N_RUN=$((N_RUN + 1))
            if [ "$GROUP_FAILED" = 1 ]; then
              N_FAIL=$((N_FAIL + 1))
            fi
            ;;
        esac
      fi
    fi
  fi
  n=$((n + 1))
done

printf '\n'
if [ "$MODE" = apply ]; then
  printf 'Checks: %s run, %s skipped, %s with failures. Commands: %s ok, %s failed.\n' \
    "$N_RUN" "$N_SKIP" "$N_FAIL" "$CMD_OK" "$CMD_FAIL"
  printf 'Log: %s\n' "$LOG"
  log "Checks: $N_RUN run, $N_SKIP skipped, $N_FAIL with failures. Commands: $CMD_OK ok, $CMD_FAIL failed."
  printf 'Re-run the scan to confirm the fixes.\n'
  [ "$CMD_FAIL" -eq 0 ] || exit 1
else
  printf 'Preview only: %s check(s) shown, nothing was run. Add --apply to run them.\n' "$N_SHOWN"
fi
exit 0
'''


def _arr(values) -> str:
    return " ".join(shlex.quote(str(v)) for v in values)


def write_fix_script(rows: list[dict], path: Path, title: str, marking: str = "",
                     generated: str = "") -> Path:
    """Write the bash fix script for these fix_command_rows() rows."""
    groups = []
    for r in rows:
        body, needs, manual = _build(r["Command"])
        ids = r.get("_ids") or [i for i in str(r.get("ResourceIds", "")).split(", ") if i]
        groups.append({"row": r, "body": body, "needs": sorted(needs), "manual": manual, "ids": ids,
                       "deletes": bool(_DELETES.search(r["Command"]))})
    used = {}
    for g in groups:
        for var in g["needs"]:
            used[var] = next(d for p, (v, d) in SETTINGS.items() if v == var)
    out = ["#!/usr/bin/env bash", f"# {_one_line(title)}"]
    if marking:
        out.append(f"# {_one_line(marking)}")
    out.append(f"# Generated {generated or date.today().isoformat()}")
    out.append("#")
    out += [f"# {ln}" for ln in _USAGE]
    out.append("")
    out.append("set -u")
    if used:
        out += ["", "# ---- Settings: fill these in before --apply (a check that needs an empty one is skipped) ----"]
        for var in sorted(used):
            out.append(f"# {var}: {used[var]}")
            out.append(f'{var}=""')
    out += ["", "# ---- Checks (one function per check; nothing runs until the engine below calls it) ----",
            f"GROUP_COUNT={len(groups)}"]
    for n, g in enumerate(groups, 1):
        r = g["row"]
        out.append("")
        out.append(f"G_SEV[{n}]={shlex.quote(str(r['Severity']))}")
        out.append(f"G_CHECK[{n}]={shlex.quote(_one_line(r['Check']))}")
        out.append(f"G_ACCT[{n}]={shlex.quote(str(r['Account']))}")
        out.append(f"G_REGION[{n}]={shlex.quote(str(r['Region']))}")
        out.append(f"G_DUE[{n}]={shlex.quote(str(r['Due']))}")
        out.append(f"G_COUNT[{n}]={shlex.quote(str(r['Resources']))}")
        out.append(f"G_NEEDS[{n}]={shlex.quote(' '.join(g['needs']))}")
        out.append(f"G_MANUAL[{n}]={1 if g['manual'] else 0}")
        out.append(f"G_DEL[{n}]={1 if g['deletes'] else 0}")
        out.append(f"G_IDS_{n}=({_arr(g['ids'])})")
        out.append(f"g{n}() {{")
        out += [f"  {ln}" for ln in g["body"]]
        out.append("}")
    out.append(_ENGINE.replace("@USAGE@", "\n".join(_USAGE)))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(out) + "\n")
    return path
