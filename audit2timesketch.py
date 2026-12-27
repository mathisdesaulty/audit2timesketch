#!/usr/bin/env python3
"""
audit2timesketch.py - Convert Linux auditd logs (audit.log) to CSV.
The output can be imported directly into Timesketch.

- Merges all records of the same event (same audit(ts:serial)) into a single row
- Decodes hex-encoded fields (proctitle, exe, name, cwd, EXECVE args...)
- Rebuilds the command line (EXECVE / PROCTITLE) and the list of paths (PATH)
- Decodes network addresses (SOCKADDR saddr), translates common syscalls (x86_64)
- Re-joins wrapped lines (fixed-width exports / terminal copy-paste)
- Handles the ENRICHED format (with or without the \\x1d separator), .gz files,
  multiple files and stdin
- Always-present columns: message, datetime, timestamp, timestamp_desc (Timesketch format)

Node column:
- auto-detected when records start with node=
- --node NAME / --node-from-filename to set it when the log has no node=
- otherwise the CSV simply has no node column (you will be offered to add one)

Number of columns:
- default: one column per field found (no limit)
- --max-columns N: at most N columns; priority fields (cmdline, exe, uid...) then the most
  frequent ones keep their own column, the rest is grouped into "extra" (key=value)
- --timesketch: Timesketch import preset (--max-columns 100 unless specified)

Usage:
    python3 audit2timesketch.py audit.log* -o audit.csv                      # all columns
    python3 audit2timesketch.py audit.log* -o audit.csv --max-columns 60     # 60 columns max
    python3 audit2timesketch.py audit.log* -o audit.csv --timesketch -v      # for Timesketch
    python3 audit2timesketch.py audit.log -o out.csv --timesketch --keep grantors,items
    python3 audit2timesketch.py audit.log -o out.csv --node srv-web01          # logs without node=
    python3 audit2timesketch.py srv*/audit.log -o out.csv --node-from-filename # node = file name
    python3 audit2timesketch.py audit.log -o out.csv --node srv-web01 --force-node
    python3 audit2timesketch.py audit.log -o out.csv --debug --max-lines 50 --log-file debug.log
"""
import argparse
import csv
import glob
import gzip
import ipaddress
import logging
import os
import re
import sys
import time
from collections import Counter, OrderedDict
from datetime import datetime, timezone

log = logging.getLogger("audit2timesketch")

RE_EVENT = re.compile(r"audit\((\d+(?:\.\d+)?):(\d+)\)")
RE_TYPE = re.compile(r"\btype=(\S+)")
RE_NODE = re.compile(r"\bnode=(\S+)")
RE_KV = re.compile(r"""([\w\-\[\]]+)=("[^"]*"|'[^']*'|\S+)""")
RE_HEX = re.compile(r"^(?:[0-9A-Fa-f]{2})+$")
RE_EXECVE_ARG = re.compile(r"^a(\d+)(?:\[(\d+)\])?$")
RE_UPPER_KEY = re.compile(r"^[A-Z][A-Z0-9_]*$")   # interpreted fields (ENRICHED format)
RE_RECORD_START = re.compile(r"^\s*(?:node=\S+\s+)?type=")

HEX_FIELDS = {"proctitle", "exe", "comm", "cwd", "name", "path", "cmd", "acct",
              "data", "key", "old-name", "new-name", "watch", "dir", "file",
              "root_dir", "ocomm"}

SYSCALLS_X86_64 = {
    0: "read", 1: "write", 2: "open", 3: "close", 4: "stat", 5: "fstat", 6: "lstat",
    9: "mmap", 10: "mprotect", 21: "access", 22: "pipe", 32: "dup", 33: "dup2",
    41: "socket", 42: "connect", 43: "accept", 44: "sendto", 45: "recvfrom",
    49: "bind", 50: "listen", 56: "clone", 57: "fork", 58: "vfork", 59: "execve",
    60: "exit", 61: "wait4", 62: "kill", 76: "truncate", 77: "ftruncate",
    80: "chdir", 82: "rename", 83: "mkdir", 84: "rmdir", 85: "creat", 86: "link",
    87: "unlink", 88: "symlink", 90: "chmod", 91: "fchmod", 92: "chown",
    93: "fchown", 94: "lchown", 101: "ptrace", 105: "setuid", 106: "setgid",
    113: "setreuid", 114: "setregid", 117: "setresuid", 119: "setresgid",
    161: "chroot", 165: "mount", 166: "umount2", 175: "init_module",
    176: "delete_module", 257: "openat", 258: "mkdirat", 260: "fchownat",
    263: "unlinkat", 264: "renameat", 265: "linkat", 266: "symlinkat",
    268: "fchmodat", 288: "accept4", 313: "finit_module", 316: "renameat2",
    319: "memfd_create", 322: "execveat", 435: "clone3",
}

MESSAGE_FIELDS = ["syscall_name", "success", "exit", "exe", "comm", "cmdline",
                  "proctitle", "op", "acct", "res", "auid", "uid", "euid", "pid",
                  "ppid", "tty", "terminal", "addr", "hostname", "key",
                  "path0_name", "path1_name", "sockaddr_saddr_dec"]
EMPTY = {None, "", "?", "(none)", "(null)", "unset"}

FIXED_COLUMNS = ["message", "datetime", "timestamp", "timestamp_desc",
                 "audit_serial", "record_types"]
# The "node" column is only added (right after these) if at least one event has a node:
# node= present in the log, --node, --node-from-filename, or an answer to the prompt.
# Priority columns: kept first when the number of columns is limited
PRIORITY_COLUMNS = ["syscall_name", "success", "exit", "exe", "comm", "cmdline",
                   "proctitle", "cwd", "paths", "saddr", "key",
                   "pid", "ppid", "auid", "auid_txt", "uid", "uid_txt",
                   "euid", "euid_txt", "gid", "gid_txt", "ses", "tty", "subj",
                   "op", "acct", "res", "terminal", "addr", "hostname",
                   "syscall", "arch"]
RENAME = {"cwd_cwd": "cwd", "sockaddr_saddr_dec": "saddr"}
RE_PATH_FIELD = re.compile(r"^path(\d+)_(\w+)$")
TIMESKETCH_DEFAULT_MAX = 100     # leaves headroom below the OpenSearch 1000-field limit
OPENSEARCH_FIELD_LIMIT = 1000

# Global statistics, printed at the end of the run
STATS = {
    "record_types": Counter(),      # number of records per type
    "event_main_types": Counter(),  # number of events per main type
    "hex_decoded": Counter(),       # hex decodings per field
    "hex_failed": Counter(),        # hex decoding failures per field
    "unknown_syscalls": Counter(),  # untranslated syscall numbers (arch:num)
    "saddr_families": Counter(),    # decoded address families
    "skipped_examples": [],         # a few skipped lines, for inspection
    "joined_lines": 0,              # re-joined continuation lines
    "node_present": 0,              # records with node= in the log
    "node_filled": 0,               # records without node=, filled in (--node...)
    "node_missing": 0,              # records without node=, left empty
    "node_overridden": 0,           # node= present but replaced (--force-node)
    "extra_fields": Counter(),      # fields moved to the "extra" column
}
MAX_SKIPPED_EXAMPLES = 10


def short(s, n=200):
    s = s.rstrip("\n")
    return s if len(s) <= n else s[:n] + f"... (+{len(s) - n} chars)"


def open_input(path):
    if path == "-":
        log.info("Reading from stdin")
        return sys.stdin
    size = os.path.getsize(path)
    log.info("Opening %s (%.1f MB%s)", path, size / 1e6,
             ", gzip" if path.endswith(".gz") else "")
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def unquote(v):
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    return v


def decode_value(key, val, rtype):
    """auditd quotes "safe" strings; everything else is hex-encoded."""
    if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
        return val[1:-1]
    is_hex_field = key in HEX_FIELDS or (rtype == "EXECVE" and RE_EXECVE_ARG.match(key))
    if is_hex_field and val not in EMPTY:
        if RE_HEX.match(val):
            s = bytes.fromhex(val).decode("utf-8", errors="replace")
            s = s.replace("\x00", " ").replace("\x01", ",").strip()
            STATS["hex_decoded"][key if rtype != "EXECVE" else "execve_args"] += 1
            log.debug("    hex decoded  %s.%s: %s -> %r", rtype, key, short(val, 60), short(s, 120))
            return s
        STATS["hex_failed"][key] += 1
        log.debug("    hex EXPECTED but not hex  %s.%s = %r (left as is)", rtype, key, short(val, 80))
    return val


def decode_saddr(h):
    try:
        b = bytes.fromhex(h)
    except ValueError:
        log.debug("    saddr is not hex: %r", h)
        STATS["saddr_families"]["invalid"] += 1
        return h
    if len(b) < 2:
        STATS["saddr_families"]["too short"] += 1
        return h
    fam = int.from_bytes(b[0:2], "little")
    if fam == 2 and len(b) >= 8:
        res = f"inet {'.'.join(map(str, b[4:8]))}:{int.from_bytes(b[2:4], 'big')}"
        STATS["saddr_families"]["inet"] += 1
    elif fam == 10 and len(b) >= 24:
        res = f"inet6 [{ipaddress.IPv6Address(b[8:24])}]:{int.from_bytes(b[2:4], 'big')}"
        STATS["saddr_families"]["inet6"] += 1
    elif fam == 1:
        p = b[2:]
        if p[:1] == b"\x00":
            res = "unix @" + p[1:].rstrip(b"\x00").decode(errors="replace")
        else:
            res = "unix " + p.split(b"\x00")[0].decode(errors="replace")
        STATS["saddr_families"]["unix"] += 1
    elif fam == 16:
        res = "netlink"
        STATS["saddr_families"]["netlink"] += 1
    else:
        res = f"family={fam}"
        STATS["saddr_families"][f"other({fam})"] += 1
    log.debug("    saddr decoded: %s -> %s", short(h, 60), res)
    return res


def parse_line(line, lineno, src):
    m = RE_EVENT.search(line)
    if not m:
        log.debug("[%s:%d] SKIPPED (no audit(ts:serial)): %s", src, lineno, short(line))
        if len(STATS["skipped_examples"]) < MAX_SKIPPED_EXAMPLES and line.strip():
            STATS["skipped_examples"].append(f"{src}:{lineno}: {short(line, 150)}")
        return None
    head = line[:m.start()]
    t = RE_TYPE.search(head)
    n = RE_NODE.search(head)
    rtype = t.group(1) if t else "UNKNOWN"
    if not t:
        log.debug("[%s:%d] no type= before audit(), type=UNKNOWN: %s", src, lineno, short(line))
    body = line[m.end():].lstrip(": ").rstrip("\n")
    body, sep, enriched = body.partition("\x1d")
    fields = OrderedDict()
    interp = {k.lower(): unquote(v) for k, v in RE_KV.findall(enriched)}
    for k, v in RE_KV.findall(body):
        if RE_UPPER_KEY.match(k):
            # ENRICHED format whose \x1d separator was lost (copy-paste, export...):
            # UID="root", SYSCALL=execve... -> uid_txt, syscall_txt columns
            interp[k.lower()] = unquote(v)
            continue
        if k == "msg" and v[:1] == "'":           # USER_*, CRED_*, etc.
            inner = RE_KV.findall(v[1:-1])
            log.debug("    msg='...' expanded: %d inner fields", len(inner))
            for k2, v2 in inner:
                fields[k2] = v2
        else:
            if k in fields:
                log.debug("    duplicate field %s in %s (previous value overwritten)", k, rtype)
            fields[k] = v
    STATS["record_types"][rtype] += 1
    log.debug("[%s:%d] %s ts=%s serial=%s node=%s: %d fields%s",
              src, lineno, rtype, m.group(1), m.group(2), n.group(1) if n else "-",
              len(fields), f" + {len(interp)} interpreted (ENRICHED)" if sep else "")
    return (m.group(1), m.group(2), n.group(1) if n else ""), rtype, fields, interp


def normalize_row(row):
    """Renames a few fields and adds the "paths" summary column. Keeps every field."""
    out = OrderedDict()
    paths = {}
    for k, v in row.items():
        if k == "sockaddr_saddr":          # raw hex version, useless once decoded
            continue
        out[RENAME.get(k, k)] = v
        m = RE_PATH_FIELD.match(k)
        if m:
            paths.setdefault(int(m.group(1)), {})[m.group(2)] = v
    if paths:
        # "/usr/bin/lvm[NORMAL]; /lib64/ld-linux-x86-64.so.2[NORMAL]"
        out["paths"] = "; ".join(
            f"{p.get('name', '?')}[{p.get('nametype', '?')}]" for _, p in sorted(paths.items()))
    return out


def select_columns(rows, max_columns, keep, fixed):
    """Picks the columns: fixed, then forced (--keep), priority, then by frequency."""
    freq = Counter(k for r in rows for k, v in r.items()
                   if k not in fixed and v not in EMPTY)
    ordered = []
    for k in keep + [c for c in PRIORITY_COLUMNS if c in freq] + \
            sorted(freq, key=lambda c: (-freq[c], c)):
        if k not in ordered:
            ordered.append(k)

    if not max_columns or len(fixed) + len(ordered) <= max_columns:
        log.info("Columns: %d (every field has its own column)", len(fixed) + len(ordered))
        return fixed + ordered, False

    budget = max_columns - len(fixed) - 1          # -1 for the "extra" column
    if len(keep) > budget:
        log.warning("--keep asks for %d columns but only %d are available: "
                    "the last ones go to extra", len(keep), budget)
    selected = ordered[:budget]
    dropped = ordered[budget:]
    log.info("Columns: %d kept out of %d fields, %d fields grouped into 'extra'",
             len(fixed) + len(selected), len(fixed) + len(ordered), len(dropped))
    log.debug("Fields moved to extra: %s", dropped)
    return fixed + selected + ["extra"], True


def iter_output_rows(rows, columns, use_extra):
    """Builds the extra column while writing (avoids duplicating data in memory)."""
    if not use_extra:
        yield from rows
        return
    kept = set(columns)
    for r in rows:
        extra = []
        for k, v in r.items():
            if k in kept or v in EMPTY:
                continue
            m = RE_PATH_FIELD.match(k)
            if m and m.group(2) in ("item", "name", "nametype") and "paths" in kept:
                continue                    # already in the "paths" column
            extra.append(f"{k}={v}")
            STATS["extra_fields"][k] += 1
        out = {k: r.get(k, "") for k in columns}
        out["extra"] = " ".join(extra)
        yield out


def build_row(key, records):
    ts, serial, node = key
    types = []
    for r in records:
        if r[0] not in types and r[0] != "EOE":
            types.append(r[0])
    main_type = "SYSCALL" if "SYSCALL" in types else (types[0] if types else "EOE")
    log.debug("--- Event %s:%s%s: %d records %s -> main type %s",
              ts, serial, f" ({node})" if node else "", len(records),
              [r[0] for r in records], main_type)

    row = OrderedDict()
    counters = {}
    execve_args = {}
    for rtype, fields, interp in records:
        if rtype == "EOE":
            continue
        if rtype == main_type and "main" not in counters:
            counters["main"] = 1
            prefix = ""
        elif rtype == "PROCTITLE":
            prefix = ""
        else:
            base = rtype.lower()
            idx = counters.get(base, 0)
            counters[base] = idx + 1
            prefix = f"{base}{idx}_" if rtype == "PATH" else f"{base}_"
        log.debug("  record %s -> prefix %r", rtype, prefix or "(none)")

        for k, v in fields.items():
            dv = decode_value(k, v, rtype)
            if rtype == "EXECVE":
                m = RE_EXECVE_ARG.match(k)
                if m:
                    execve_args.setdefault(int(m.group(1)), []).append(
                        (int(m.group(2) or 0), dv))
                    continue
            if prefix + k in row and row[prefix + k] != dv:
                log.debug("    column collision %s: %r overwritten by %r",
                          prefix + k, short(str(row[prefix + k]), 60), short(dv, 60))
            row[prefix + k] = dv
            if rtype == "SOCKADDR" and k == "saddr":
                row[prefix + "saddr_dec"] = decode_saddr(v)
        for k, v in interp.items():
            row[f"{prefix}{k}_txt"] = v

    if execve_args:
        row["cmdline"] = " ".join(
            "".join(p for _, p in sorted(execve_args[i])) for i in sorted(execve_args))
        argc = row.get("execve_argc")
        if argc and argc.isdigit() and int(argc) != len(execve_args):
            log.debug("  WARNING argc=%s but %d arguments found (truncated log?)",
                      argc, len(execve_args))
        log.debug("  cmdline = %r", short(row["cmdline"], 200))

    if "syscall" in row:
        name = row.get("syscall_txt")
        if not name and row.get("arch") == "c000003e" and row["syscall"].isdigit():
            name = SYSCALLS_X86_64.get(int(row["syscall"]))
        if not name:
            STATS["unknown_syscalls"][f"{row.get('arch', '?')}:{row['syscall']}"] += 1
            log.debug("  syscall %s (arch=%s) not translated", row["syscall"], row.get("arch"))
        row["syscall_name"] = name or row["syscall"]

    tsf = float(ts)
    dt = datetime.fromtimestamp(tsf, tz=timezone.utc)
    parts = [f"[{'/'.join(types) or main_type}]"]
    for f in MESSAGE_FIELDS:
        if f == "proctitle" and row.get("cmdline"):
            continue
        if row.get(f) in EMPTY:
            continue
        txt = row.get(f + "_txt")
        if f in ("auid", "uid", "euid") and row[f] == "4294967295":
            parts.append(f"{f}=unset")
        elif txt and txt != row[f] and f != "syscall_name":
            parts.append(f"{f}={row[f]}({txt})")
        else:
            parts.append(f"{f}={row[f]}")

    out = OrderedDict()
    out["message"] = " ".join(parts)
    out["datetime"] = dt.isoformat()
    out["timestamp"] = int(round(tsf * 1_000_000))
    out["timestamp_desc"] = f"auditd {main_type}"
    out["audit_serial"] = serial
    out["record_types"] = ",".join(types)
    if node:
        out["node"] = node
    out.update(normalize_row(row))
    STATS["event_main_types"][main_type] += 1
    log.debug("  => %s | %s | %d columns", out["datetime"], short(out["message"], 160), len(out))
    return out


def print_stats(rows, columns, skipped, total_lines, elapsed):
    log.info("=" * 60)
    log.info("SUMMARY")
    log.info("  Lines read           : %d", total_lines)
    log.info("  Lines skipped        : %d", skipped)
    if STATS["joined_lines"]:
        log.warning("  Lines re-joined      : %d (the file contains wrapped lines)",
                    STATS["joined_lines"])
    log.info("  Records              : %d", sum(STATS["record_types"].values()))
    log.info("  Events (CSV rows)    : %d", len(rows))
    log.info("  CSV columns          : %d", len(columns))
    if STATS["extra_fields"]:
        log.info("  Most frequent fields in 'extra' (promote them with --keep): %s",
                 dict(STATS["extra_fields"].most_common(15)))
    log.info("  Duration             : %.2f s", elapsed)
    if rows:
        log.info("  Time range           : %s -> %s (UTC)", rows[0]["datetime"], rows[-1]["datetime"])
        nodes = Counter(r["node"] for r in rows if r.get("node"))
        if nodes:
            log.info("  Hosts (node)         : %s", dict(nodes))
    log.info("  node= in the log     : %d records with, %d without",
             STATS["node_present"], STATS["node_filled"] + STATS["node_missing"])
    if STATS["node_filled"]:
        log.info("  node filled in       : %d records (--node / --node-from-filename)",
                 STATS["node_filled"])
    if STATS["node_overridden"]:
        log.info("  node replaced        : %d records (--force-node)",
                 STATS["node_overridden"])
    if STATS["node_missing"] and not STATS["node_present"]:
        log.info("  No node: the CSV has no node column")
    if STATS["node_present"] and (STATS["node_filled"] + STATS["node_missing"]):
        log.warning("  MIXED logs: some lines have node=, others do not (check auditd's "
                    "name_format setting, or mixed input files)")
    log.info("  Records per type     : %s", dict(STATS["record_types"].most_common()))
    log.info("  Events per main type : %s", dict(STATS["event_main_types"].most_common()))
    if STATS["hex_decoded"]:
        log.info("  Hex fields decoded   : %s", dict(STATS["hex_decoded"].most_common()))
    if STATS["hex_failed"]:
        log.warning("  Fields expected to be hex but not decoded: %s", dict(STATS["hex_failed"]))
    if STATS["saddr_families"]:
        log.info("  Network addresses decoded: %s", dict(STATS["saddr_families"]))
    if STATS["unknown_syscalls"]:
        log.warning("  Untranslated syscalls (arch:num): %s",
                    dict(STATS["unknown_syscalls"].most_common(15)))
    if STATS["skipped_examples"]:
        log.warning("  Examples of skipped lines:")
        for ex in STATS["skipped_examples"]:
            log.warning("    %s", ex)
    log.info("=" * 60)


def node_for_file(path, args):
    """Default node for a file: --node, otherwise derived from the file name."""
    if args.node:
        return args.node
    if not args.node_from_filename or path == "-":
        return ""
    name = os.path.basename(path)
    stem = re.sub(r"(\.gz)?$", "", name)
    stem = re.sub(r"(\.log)?(\.\d+)?$", "", stem)       # audit.log.1 -> audit
    stem = re.sub(r"[._-]?audit$|^audit[._-]?", "", stem)  # srv01_audit -> srv01
    if not stem:   # file named audit.log*: use the parent directory
        stem = os.path.basename(os.path.dirname(os.path.abspath(path)))
    return stem


def propose_node(args, paths):
    """No node found: offer to set one, never require it."""
    if args.no_prompt:
        return ""
    interactive = sys.stdin.isatty() and sys.stderr.isatty() and "-" not in paths
    if interactive:
        print("\nNo node= in the logs and no --node given.\n"
              "Enter a host name to add a node column "
              "(useful when mixing several machines in Timesketch),\n"
              "or press Enter to continue without a node column: ",
              end="", file=sys.stderr, flush=True)
        try:
            answer = input().strip()
        except (EOFError, KeyboardInterrupt):
            print(file=sys.stderr)
            answer = ""
        if answer:
            log.info("Node entered: %r", answer)
            return answer
        print("-> no node column.", file=sys.stderr)
        return ""
    # Non-interactive (script, cron, pipe): just a hint
    print("Info: no node= in the logs, the CSV will have no node column. "
          "To add one: --node NAME or --node-from-filename "
          "(--no-prompt hides this message).", file=sys.stderr)
    return ""


def main():
    ap = argparse.ArgumentParser(description="auditd audit.log -> CSV (Timesketch compatible)")
    ap.add_argument("inputs", nargs="+", help="audit.log files (glob, .gz, or - for stdin)")
    ap.add_argument("-o", "--output", default="-", help="output CSV file (default: stdout)")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="show progress and a detailed summary")
    ap.add_argument("--debug", action="store_true",
                    help="line-by-line and event-by-event details (very verbose)")
    ap.add_argument("--log-file", help="also write log messages to this file")
    ap.add_argument("--max-columns", type=int, default=0,
                    help="maximum number of columns (0 = unlimited, default). "
                         "Fields that do not fit are grouped into the 'extra' column")
    ap.add_argument("--timesketch", action="store_true",
                    help=f"Timesketch preset: --max-columns {TIMESKETCH_DEFAULT_MAX} unless "
                         "specified, comma delimiter, column count check")
    ap.add_argument("--keep", default="",
                    help="fields to always keep as columns, comma-separated "
                         "(e.g. --keep grantors,items,execve_argc)")
    ap.add_argument("-d", "--delimiter", default=",",
                    help="CSV delimiter (default ','; 'tab' for TSV). Timesketch requires ','")
    ap.add_argument("--node", default="",
                    help="host name to put in the node column when the log has no "
                         "node= prefix (auditd without name_format)")
    ap.add_argument("--node-from-filename", action="store_true",
                    help="when the log has no node=, use the file name (without .log/.gz/"
                         "audit), or its parent directory if the file is named audit.log*")
    ap.add_argument("--no-prompt", action="store_true",
                    help="do not offer to enter a node when none is found")
    ap.add_argument("--force-node", action="store_true",
                    help="also replace the node= present in the log with --node / the "
                         "file name")
    ap.add_argument("--no-join", action="store_true",
                    help="disable re-joining of wrapped lines")
    ap.add_argument("--max-lines", type=int, default=0,
                    help="only process the first N lines (for testing)")
    ap.add_argument("--progress", type=int, default=100000,
                    help="show progress every N lines in -v mode (default 100000)")
    args = ap.parse_args()

    level = logging.DEBUG if args.debug else (logging.INFO if args.verbose else logging.WARNING)
    handlers = [logging.StreamHandler(sys.stderr)]
    if args.log_file:
        handlers.append(logging.FileHandler(args.log_file, mode="w", encoding="utf-8"))
    logging.basicConfig(level=level, handlers=handlers,
                        format="%(asctime)s %(levelname)-7s %(message)s", datefmt="%H:%M:%S")
    if args.debug and args.output == "-":
        log.warning("Debug mode with output on stdout: consider using -o file.csv")

    keep = [k.strip() for k in args.keep.split(",") if k.strip()]
    if args.delimiter in ("\\t", "tab"):
        args.delimiter = "\t"
    if args.timesketch:
        if not args.max_columns:
            args.max_columns = TIMESKETCH_DEFAULT_MAX
        if args.delimiter != ",":
            log.warning("--timesketch: delimiter %r replaced with ','", args.delimiter)
            args.delimiter = ","
    if args.force_node and not (args.node or args.node_from_filename):
        sys.exit("--force-node requires --node NAME or --node-from-filename")
    if args.max_columns and args.max_columns < len(FIXED_COLUMNS) + 2:
        sys.exit(f"--max-columns must be at least {len(FIXED_COLUMNS) + 2} "
                 f"({len(FIXED_COLUMNS)} fixed columns + node + extra)")
    log.info("Max columns: %s%s%s", args.max_columns or "unlimited",
             " (Timesketch preset)" if args.timesketch else "",
             f", forced: {keep}" if keep else "")

    t0 = time.time()
    paths = []
    for p in args.inputs:
        found = sorted(glob.glob(p)) if p != "-" else ["-"]
        if not found:
            log.warning("No file matches %r", p)
        paths.extend(found)
    if not paths:
        sys.exit("No file found.")
    log.info("%d file(s) to process: %s", len(paths), paths)

    events = OrderedDict()
    skipped = total = 0
    stop = False
    for p in paths:
        src = os.path.basename(p) if p != "-" else "stdin"
        default_node = node_for_file(p, args)
        if default_node:
            log.info("File %s: default node = %r%s", src, default_node,
                     " (forced, replaces node=)" if args.force_node else " (if node= is missing)")
        file_lines = file_skipped = 0
        try:
            fh = open_input(p)
        except OSError as e:
            log.error("Cannot open %s: %s", p, e)
            continue
        def handle(record, start_lineno):
            nonlocal skipped, file_skipped
            try:
                parsed = parse_line(record, start_lineno, src)
            except Exception as e:  # never crash on a weird line
                log.error("[%s:%d] PARSE ERROR (%s: %s): %s",
                          src, start_lineno, type(e).__name__, e, short(record))
                parsed = None
            if not parsed:
                skipped += 1
                file_skipped += 1
            else:
                key, rtype, fields, interp = parsed
                ts, serial, node = key
                if node:
                    STATS["node_present"] += 1
                    if args.force_node and default_node and node != default_node:
                        log.debug("[%s:%d] node %r replaced with %r", src, start_lineno,
                                  node, default_node)
                        node = default_node
                        STATS["node_overridden"] += 1
                elif default_node:
                    node = default_node
                    STATS["node_filled"] += 1
                else:
                    STATS["node_missing"] += 1
                events.setdefault((ts, serial, node), []).append((rtype, fields, interp))

        pending, pending_lineno, file_joined = None, 0, 0
        with fh:
            for lineno, line in enumerate(fh, 1):
                total += 1
                file_lines += 1
                line = line.rstrip("\r\n")
                is_start = bool(RE_RECORD_START.match(line) or RE_EVENT.search(line))
                if args.no_join:
                    handle(line, lineno)
                elif is_start:
                    if pending is not None:
                        handle(pending, pending_lineno)
                    pending, pending_lineno = line, lineno
                elif pending is not None and line.strip():
                    # Continuation of a wrapped line: join without a separator
                    # (the wrap often falls in the middle of a value: "cap" + "_fp=0")
                    log.debug("[%s:%d] continuation line joined to line %d: %r",
                              src, lineno, pending_lineno, short(line, 80))
                    pending += line
                    file_joined += 1
                    STATS["joined_lines"] += 1
                else:
                    handle(line, lineno)   # empty or orphan line -> skipped and counted
                if args.verbose and not args.debug and total % args.progress == 0:
                    log.info("  ... %d lines read, %d events in memory", total, len(events))
                if args.max_lines and total >= args.max_lines:
                    log.warning("--max-lines=%d limit reached, stopping", args.max_lines)
                    stop = True
                    break
            if pending is not None:
                handle(pending, pending_lineno)
        log.info("File %s: %d lines, %d skipped, %d continuation lines re-joined",
                 src, file_lines, file_skipped, file_joined)
        if stop:
            break

    log.info("Building %d events...", len(events))
    rows = []
    for k, v in events.items():
        try:
            rows.append(build_row(k, v))
        except Exception as e:
            log.error("ERROR building event %s:%s (%s: %s); records=%s",
                      k[0], k[1], type(e).__name__, e, [r[0] for r in v])
    rows.sort(key=lambda r: (r["timestamp"], int(r["audit_serial"])))

    # --- Node column: detected, given, or offered (never required)
    with_node = sum(1 for r in rows if r.get("node"))
    if rows and with_node == 0:
        answer = propose_node(args, paths)
        if answer:
            for r in rows:
                r["node"] = answer
            with_node = len(rows)
            STATS["node_filled"] += STATS["node_missing"]
            STATS["node_missing"] = 0
    if with_node:
        fixed = FIXED_COLUMNS + ["node"]
        if with_node < len(rows):
            log.warning("%d of %d events have no node: their node column will be empty "
                        "(use --node NAME to fill it)", len(rows) - with_node, len(rows))
        else:
            log.info("Node column: present (%d events)", with_node)
    else:
        fixed = FIXED_COLUMNS
        log.info("Node column: absent (no node= in the logs, no --node)")

    columns, use_extra = select_columns(rows, args.max_columns, keep, fixed)
    if len(columns) > OPENSEARCH_FIELD_LIMIT - 100:
        log.warning("%d columns: a Timesketch import will probably fail (OpenSearch limit "
                    "of %d fields per index, shared by all timelines of a sketch). "
                    "Use --timesketch or --max-columns.", len(columns), OPENSEARCH_FIELD_LIMIT)
    log.debug("Columns: %s", columns)

    log.info("Writing CSV to %s", args.output if args.output != "-" else "stdout")
    out = sys.stdout if args.output == "-" else open(args.output, "w", newline="", encoding="utf-8")
    w = csv.DictWriter(out, fieldnames=columns, extrasaction="ignore", delimiter=args.delimiter)
    w.writeheader()
    w.writerows(iter_output_rows(rows, columns, use_extra))
    if out is not sys.stdout:
        out.close()
        log.info("CSV written: %s (%.1f MB)", args.output, os.path.getsize(args.output) / 1e6)

    if args.verbose or args.debug:
        print_stats(rows, columns, skipped, total, time.time() - t0)
    else:
        print(f"{len(rows)} events written ({skipped} lines skipped). "
              f"Run again with -v or --debug for more details.", file=sys.stderr)


if __name__ == "__main__":
    main()