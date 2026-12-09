"""Compare open-appsec (basic "Simple model") with our model on samples of the six test sets.

Needs the open-appsec stack of tools/openappsec/ (see docs/openappsec-comparison.md):
NGINX with the open-appsec attachment on 127.0.0.1:8088, detect-learn mode, events as JSON in the
log files of the agent (tools/openappsec/appsec-logs/), and the X-Lorica-Id header as the source of
a request.

Steps:
 1. Sample with a fixed seed: 5,000 normal and 5,000 attack requests per test set.
    modsec-logs: attacks only, without body_not_logged. srbh-2020: the normal sample keeps the
    rows that X-WAD marks as attacks, so both label sets can be scored.
 2. Replay each request as raw HTTP/1.1, in one shuffled order for all sets, with the header
    X-Lorica-Id: <n>. A known XSS canary every --canary-every requests shows whether the agent
    still inspects the traffic. Requests that do not get the backend's 200 are counted and left out
    on both sides. At the end, --recheck delivered requests are sent again (new ids), to measure
    whether open-appsec gives the same result a second time.
 3. Read the open-appsec security events from the log files of the four HTTP transaction handler
    instances (the container stdout does not get all of them) and match them by httpSourceId
    (= X-Lorica-Id).
 4. Compare with the baseline-v2 scores (eval/scores-<source>.jsonl.gz) and the validation
    thresholds in model.joblib.

Output: data/processed/model/<name>/
    replay.jsonl.gz     one row per sent request: id, sample_id, source, labels, status, changes
    events.jsonl.gz     the open-appsec events of these requests (selected fields)
    openappsec-info.json  agent version, AI model and image digests at replay time
    manifest.json       results

Run from the repository root (the stack must be up):
    .venv/bin/python -I scripts/compare_openappsec.py [--force]
    .venv/bin/python -I scripts/compare_openappsec.py --analyze-only    # results from saved files
    .venv/bin/python -I scripts/compare_openappsec.py --collect-only [--logs-dir DIR]
        # read the events again from the agent log files (or a copy of them), then the results
    .venv/bin/python -I scripts/compare_openappsec.py --analyze-only --model baseline-v3 \
        --results-name openappsec-compare-v3
        # another model against the saved replay and events; the results go to a new folder

When the scores of the model have the sensitive-path rule (path_rule, from baseline-v3), the
results also give "option C OR rule" at the validation threshold.

With --deser-rule, the results also give the deserialization rule (scripts/deser_rules.py, on the
fields of each sampled request): "C_or_deser" (option C OR the rule) and "C_or_deser_or_path" (OR
the path rule too), at the validation threshold and at open-appsec's false alarms. Without the
option, the results are as before.
    .venv/bin/python -I scripts/compare_openappsec.py --analyze-only --model baseline-v4 \
        --deser-rule --results-name openappsec-compare-v4-rules

With --cnn-run, "ours" is a CNN run of one seed (for example cnn-final-val30 of cnn_final.py):
the thresholds come from its manifest (validation, the main method, options B and C) and the
scores from <run>-scores/seed-<seed>/eval/ (the format of evaluate_model.py). Without the option,
the results are as before.
    .venv/bin/python -I scripts/compare_openappsec.py --analyze-only --cnn-run cnn-final-val30 \
        --deser-rule --results-name openappsec-compare-cnn-final-rules

The agent rotates its log files about once a minute (.logN.0.gz, .logN.1.gz, ...) and keeps only
a few parts. The script reads all parts, and records whether they still reach back to the start
of the replay ("logs_cover_replay"). If they do not, events were lost: copy the log files during
long runs, or use a smaller sample.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import gzip
import itertools
import json
import random
import re
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import roc_auc_score

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import model_features as mf  # noqa: E402

TEST_SOURCES = ["csic-2010", "srbh-2020", "ecml-pkdd-2007", "modsec-wp", "atrdf", "modsec-logs"]
OAS_DIR = cf.REPO_ROOT / "tools" / "openappsec"
# eventConfidence of open-appsec, low to high (Waf2Util.cc: THREAT_INFO .. HIGH_THREAT).
# With minimumConfidence "high" (the default), prevent mode blocks "High" and "Very High".
CONF_LEVELS = ("Low", "Medium", "High", "Very High")
CONF_RANK = {name: i + 1 for i, name in enumerate(CONF_LEVELS)}
DEFAULT_LEVEL = "High"
OUR_OPTIONS = ("B", "C")
ID_BASE = 1_000_000
CANARY_BASE = 9_000_000
WARMUP_BASE = 8_000_000
RECHECK_BASE = 2_000_000
CANARY_TARGET = "/lorica-canary/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
FRAMING_HEADERS = {"content-length", "transfer-encoding", "connection", "x-lorica-id"}
# Event files of the HTTP transaction handler instances: .log<N> and rotated .log<N>.<k>.gz
HANDLER_LOG = re.compile(r"^cp-nano-http-transaction-handler\.log(\d+)(\.\d+\.gz)?$")
_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_STATUS = re.compile(rb"^HTTP/\d\.\d (\d{3})")
_HOST_PORT = re.compile(r"^(.*):(\d+)$")
EVENT_FIELDS = ("eventConfidence", "waapIncidentType", "waapFinalScore", "securityAction",
                "matchedLocation", "matchedParameter", "waapOverride")


# ---------------------------------------------------------------------------
# Sampling

def sample_ids(ids, n, seed):
    """A fixed random sample of at most n ids, in a stable order."""
    ids = sorted(ids)
    if len(ids) <= n:
        return ids
    return sorted(random.Random(seed).sample(ids, n))


def keep_for_sample(source, rec) -> bool:
    """False for requests that the comparison leaves out before sampling."""
    if source == "modsec-logs":
        return rec["label"] == 1 and not rec["meta"].get("body_not_logged")
    return True


def sample_source(source, per_class, seed):
    """Return the sampled request records of one test set."""
    path = cf.COMMON_DIR / f"{source}-v1" / "requests.jsonl.gz"
    by_label = {0: [], 1: []}
    for r in cf.read_jsonl(path):
        if keep_for_sample(source, r):
            by_label[r["label"]].append(r["sample_id"])
    chosen = set()
    for label, ids in by_label.items():
        chosen.update(sample_ids(ids, per_class, f"lorica-oas-{seed}-{source}-{label}"))
    return [r for r in cf.read_jsonl(path) if r["sample_id"] in chosen]


# ---------------------------------------------------------------------------
# Raw HTTP requests

def escape_target(target: str, encoding: str):
    """Percent-encode the characters that cannot be sent in a request line."""
    out, changed = [], False
    for ch in target:
        if 0x21 <= ord(ch) <= 0x7E:
            out.append(ch)
        else:
            out.append("".join(f"%{b:02X}" for b in cf.to_bytes(ch, encoding)))
            changed = True
    return "".join(out), changed


def build_request(rec, lorica_id: int):
    """Raw HTTP/1.1 bytes of a request record, and the list of changes that sending needed.

    The method, target, headers and body stay as in the record, with these changes: the framing
    headers (Content-Length, Transfer-Encoding, Connection, "Expect: 100-continue") are replaced,
    a missing Host is added, a second Host is dropped, a Host port above 65535 is removed (NGINX
    rejects it), bytes that a request line cannot hold are percent-encoded, and X-Lorica-Id is
    added.
    """
    enc = "latin-1" if rec["meta"].get("encoding") == "latin-1" else "utf-8"
    changes = []
    method = rec["method"]
    if not _TOKEN.match(method):
        changes.append("bad_method")
    target, escaped = escape_target(rec["request_target"], enc)
    if escaped:
        changes.append("target_escaped")
    lines, has_host = [], False
    for name, value in rec["headers"]:
        low = name.lower()
        if low in FRAMING_HEADERS or (low == "expect" and "100-continue" in value.lower()):
            if low in ("transfer-encoding", "expect"):
                changes.append(f"dropped_{low}")
            continue
        if not _TOKEN.match(name):
            changes.append("dropped_bad_header_name")
            continue
        if low == "host":
            if has_host:
                changes.append("dropped_second_host")
                continue
            has_host = True
            m = _HOST_PORT.match(value.strip())
            if m and int(m.group(2)) > 65535:
                value = m.group(1)
                changes.append("host_port_out_of_range")
        if any(c in value for c in "\r\n\0"):
            value = re.sub(r"[\r\n\0]", " ", value)
            changes.append("header_control_chars")
        lines.append(name.encode("ascii") + b": " + cf.to_bytes(value, enc))
    if not has_host:
        lines.insert(0, b"Host: lorica.test")
        changes.append("host_added")
    body = cf.to_bytes(rec["body"], enc)
    if body or method in ("POST", "PUT", "PATCH"):
        lines.append(b"Content-Length: " + str(len(body)).encode())
    lines.append(b"X-Lorica-Id: " + str(lorica_id).encode())
    lines.append(b"Connection: close")
    head = f"{method} {target} HTTP/1.1".encode("latin-1", errors="replace")
    return head + b"\r\n" + b"\r\n".join(lines) + b"\r\n\r\n" + body, changes


def canary_request(lorica_id: int) -> bytes:
    return (f"GET {CANARY_TARGET} HTTP/1.1\r\nHost: lorica.test\r\nUser-Agent: lorica-canary\r\n"
            f"X-Lorica-Id: {lorica_id}\r\nConnection: close\r\n\r\n").encode("ascii")


def parse_status(data: bytes):
    m = _STATUS.match(data)
    return int(m.group(1)) if m else None


def send_raw(raw: bytes, host: str, port: int, timeout: float):
    """Send one request; return (status or None, error or None)."""
    for attempt in range(2):
        try:
            with socket.create_connection((host, port), timeout=timeout) as s:
                buf = b""
                try:
                    s.sendall(raw)
                except OSError:
                    pass  # NGINX can answer (for example 400) before it reads the whole request
                while b"\r\n" not in buf and len(buf) < 65536:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
            status = parse_status(buf)
            return status, None if status else "no_status_line"
        except (ConnectionRefusedError, ConnectionResetError) as e:
            if attempt == 1:
                return None, type(e).__name__
            time.sleep(0.5)
        except OSError as e:
            return None, type(e).__name__
    return None, "unknown"


# ---------------------------------------------------------------------------
# open-appsec events

def parse_events(lines, wanted_ids=None, since=""):
    """Return ({lorica_id: event}, event name counts) from agent log lines.

    Only "Web Request" events with a numeric httpSourceId and an eventTime not before since
    (same format, UTC) are used. The highest confidence per request is kept, with the fields in
    EVENT_FIELDS and the number of events of the request.
    """
    out, names = {}, collections.Counter()
    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if str(ev.get("eventTime", "")) < since:
            continue
        names[ev.get("eventName")] += 1
        data = ev.get("eventData") or {}
        sid = str(data.get("httpSourceId", ""))
        if ev.get("eventName") != "Web Request" or not sid.isdigit():
            continue
        lid = int(sid)
        if wanted_ids is not None and lid not in wanted_ids:
            continue
        rec = {k: data.get(k) for k in EVENT_FIELDS}
        rec["lorica_id"] = lid
        rec["learned_indicators"] = bool(data.get("learnedIndicators"))
        old = out.get(lid)
        rec["events"] = 1 + (old["events"] if old else 0)
        if old is None or (conf_rank(rec["eventConfidence"]), rec["waapFinalScore"] or 0) > (
                conf_rank(old["eventConfidence"]), old["waapFinalScore"] or 0):
            out[lid] = rec
        else:
            old["events"] = rec["events"]
    return out, names


def conf_rank(conf) -> int:
    """1-4 for Low .. Very High; 0 for no event; 1 for an unknown value (logged, lowest)."""
    if conf is None:
        return 0
    return CONF_RANK.get(conf, 1)


def handler_log_files(logs_dir: Path):
    return sorted(p for p in Path(logs_dir).iterdir() if HANDLER_LOG.match(p.name))


def handler_log_lines(logs_dir: Path):
    """All lines of the HTTP transaction handler log files and their rotated .gz parts."""
    for path in handler_log_files(logs_dir):
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            yield from fh


def oldest_event_time(logs_dir: Path) -> str:
    """The latest of the four instances' oldest eventTime: all instances have events from here.

    Each instance writes cp-nano-http-transaction-handler.log<N> and rotated parts
    .log<N>.<k>.gz. When this time is after the start of the replay, events were rotated away.
    """
    oldest = {}
    for path in handler_log_files(logs_dir):
        instance = HANDLER_LOG.match(path.name).group(1)
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            # The first event line: after a handler restart a file can start with a blank line.
            m = next((m for m in (re.search(r'"eventTime": "([^"]+)"', line)
                                  for line in itertools.islice(fh, 50)) if m), None)
        if m:
            oldest[instance] = min(oldest.get(instance, m.group(1)), m.group(1))
    return max(oldest.values()) if oldest else ""


def collect_events(logs_dir: Path, ids, since: str):
    """Read the events of the given ids; also say whether the log files reach back to since."""
    events, names = parse_events(handler_log_lines(logs_dir), ids, since=since)
    oldest = oldest_event_time(logs_dir)
    return events, {"event_names": dict(names),
                    "handler_log_files": [p.name for p in handler_log_files(logs_dir)],
                    "oldest_log_event_utc": oldest,
                    "logs_cover_replay": bool(oldest) and oldest <= since}


def write_events(out_dir: Path, events, info):
    with open(out_dir / "openappsec-info.json", "w", encoding="utf-8") as fh:
        json.dump(info, fh, indent=2)
        fh.write("\n")
    with cf.JsonlWriter(out_dir / "events.jsonl.gz", lambda r: None) as w:
        for lid in sorted(events):
            w.write(events[lid])


def agent_info(docker_cmd):
    info = {}
    run = lambda args: subprocess.run(docker_cmd.split() + args, capture_output=True,  # noqa: E731
                                      text=True).stdout
    for line in run(["exec", "appsec-agent", "open-appsec-ctl", "-s"]).splitlines():
        for key in ("Version", "AI model version", "Management mode", "Policy load status"):
            if line.startswith(key + ":") and key not in info:
                info[key] = line.split(":", 1)[1].strip()
    images = {}
    for name in ("appsec-agent", "appsec-nginx", "appsec-smartsync", "appsec-shared-storage",
                 "appsec-tuning-svc", "appsec-db", "lorica-backend"):
        image = run(["inspect", "--format", "{{.Config.Image}}", name]).strip()
        digest = run(["image", "inspect", "--format", "{{index .RepoDigests 0}}", image]).strip()
        if image:
            images[name] = digest or image
    info["images"] = images
    return info


# ---------------------------------------------------------------------------
# Metrics

def threshold_for_count(normal_scores, k: int) -> float:
    """Highest threshold t with at most k normal scores above t (alarm: score > t)."""
    s = np.sort(np.asarray(normal_scores, dtype=np.float64))[::-1]
    if k >= len(s):
        return -np.inf
    return float(s[k])


def rate(mask):
    mask = np.asarray(mask, dtype=bool)
    return round(float(mask.mean()), 4) if len(mask) else None


def rule_results(rule, scores, t, labels, k_by_level):
    """Option C OR a binary rule: at the threshold t, and at open-appsec's false alarms (the
    highest threshold with at most k normal alarms of rule OR model; None when the rule alone
    has more than k)."""
    normal, attack = labels == 0, labels == 1
    either = rule | (scores > t)
    out = {"detection": rate(either[attack]), "false_alarms": rate(either[normal]),
           "rule_detection": rate(rule[attack]), "rule_false_alarms": rate(rule[normal])}
    if normal.any() and attack.any():
        r0 = int((rule & normal).sum())
        at = {}
        for level, k in k_by_level.items():
            if k < r0:
                at[level] = None
                continue
            tk = threshold_for_count(scores[normal & ~rule], k - r0)
            at[level] = rate((rule | (scores > tk))[attack])
        out["detection_at_openappsec_false_alarms"] = at
    return out


def evaluate(rows, thresholds):
    """Results for one test set variant.

    rows: dicts with label, attack_types, oas_rank, oas_type, score_B, score_C.
    """
    labels = np.array([r["label"] for r in rows], dtype=np.int8)
    ranks = np.array([r["oas_rank"] for r in rows])
    normal, attack = labels == 0, labels == 1
    n_normal, n_attack = int(normal.sum()), int(attack.sum())
    res = {"requests": {"normal": n_normal, "attack": n_attack}, "openappsec": {}, "ours": {}}
    matched_t = {o: {} for o in OUR_OPTIONS}
    for level in CONF_LEVELS:
        flagged = ranks >= CONF_RANK[level]
        k = int((flagged & normal).sum())
        res["openappsec"][level] = {"detection": rate(flagged[attack]),
                                    "false_alarms": rate(flagged[normal]),
                                    "false_alarm_count": k}
        if n_normal:
            for o in OUR_OPTIONS:
                matched_t[o][level] = threshold_for_count(
                    [r[f"score_{o}"] for r in rows if r["label"] == 0], k)
    for o in OUR_OPTIONS:
        s = np.array([r[f"score_{o}"] for r in rows])
        t = thresholds[o]
        ours = {"threshold": t, "detection": rate(s[attack] > t),
                "false_alarms": rate(s[normal] > t)}
        if n_normal and n_attack:
            ours["roc_auc"] = round(float(roc_auc_score(labels, s)), 4)
            ours["detection_at_openappsec_false_alarms"] = {
                level: rate(s[attack] > matched_t[o][level]) for level in CONF_LEVELS}
        res["ours"][o] = ours
    if any(r.get("rule") is not None for r in rows):
        rule = np.array([bool(r.get("rule")) for r in rows])
        either = rule | (np.array([r["score_C"] for r in rows]) > thresholds["C"])
        res["ours"]["C_or_rule"] = {"detection": rate(either[attack]),
                                    "false_alarms": rate(either[normal]),
                                    "rule_detection": rate(rule[attack]),
                                    "rule_false_alarms": rate(rule[normal])}
    deser_on = any(r.get("deser") is not None for r in rows)
    if deser_on:
        sc = np.array([r["score_C"] for r in rows])
        deser = np.array([bool(r.get("deser")) for r in rows])
        path = np.array([bool(r.get("rule")) for r in rows])
        k_by_level = {lv: res["openappsec"][lv]["false_alarm_count"] for lv in CONF_LEVELS}
        res["ours"]["C_or_deser"] = rule_results(deser, sc, thresholds["C"], labels, k_by_level)
        res["ours"]["C_or_deser_or_path"] = rule_results(deser | path, sc, thresholds["C"],
                                                         labels, k_by_level)

    # Attacks found by each side: open-appsec at the default level, ours (B) at the validation
    # threshold and at the false-alarm rate of open-appsec's default level.
    oas_hit = ranks[attack] >= CONF_RANK[DEFAULT_LEVEL]
    sb = np.array([r["score_B"] for r in rows])[attack]
    ours_sets = {"validation_threshold": sb > thresholds["B"]}
    if n_normal:
        ours_sets["same_false_alarms"] = sb > matched_t["B"][DEFAULT_LEVEL]
    res["overlap_B_vs_openappsec_" + DEFAULT_LEVEL.replace(" ", "_")] = {
        name: {"both": int((oas_hit & m).sum()), "only_openappsec": int((oas_hit & ~m).sum()),
               "only_ours": int((~oas_hit & m).sum()), "neither": int((~oas_hit & ~m).sum()),
               "either": rate(oas_hit | m)}
        for name, m in ours_sets.items()}

    by_type = collections.defaultdict(list)
    for r in rows:
        if r["label"] == 1:
            for name in r["attack_types"] or ["(none)"]:
                by_type[name].append(r)
    per_type = {}
    for name, rs in sorted(by_type.items()):
        rk = np.array([r["oas_rank"] for r in rs])
        entry = {"n": len(rs),
                 "openappsec_any": rate(rk >= 1),
                 "openappsec_" + DEFAULT_LEVEL: rate(rk >= CONF_RANK[DEFAULT_LEVEL])}
        for o in OUR_OPTIONS:
            s = np.array([r[f"score_{o}"] for r in rs])
            entry[f"ours_{o}_validation"] = rate(s > thresholds[o])
            if n_normal:
                entry[f"ours_{o}_same_false_alarms"] = rate(s > matched_t[o][DEFAULT_LEVEL])
        if "C_or_rule" in res["ours"]:
            rule = np.array([bool(r.get("rule")) for r in rs])
            sc = np.array([r["score_C"] for r in rs])
            entry["ours_C_or_rule_validation"] = rate(rule | (sc > thresholds["C"]))
        if deser_on:
            sc = np.array([r["score_C"] for r in rs]) > thresholds["C"]
            deser = np.array([bool(r.get("deser")) for r in rs])
            path = np.array([bool(r.get("rule")) for r in rs])
            entry["deser_rule"] = rate(deser)
            entry["ours_C_or_deser_validation"] = rate(deser | sc)
            entry["ours_C_or_deser_or_path_validation"] = rate(deser | path | sc)
        per_type[name] = entry
    res["per_attack_type"] = per_type
    res["openappsec_incident_types"] = {
        side: dict(collections.Counter(r["oas_type"] for r in rows
                                       if r["label"] == lab and r["oas_rank"] > 0).most_common(10))
        for side, lab in (("attacks", 1), ("false_alarms", 0))}
    return res


def evaluate_all(replay, events, scores, thresholds):
    """Results per test set (and SR-BH label variant) for the delivered requests."""
    results = {}
    for source in TEST_SOURCES:
        sent = [r for r in replay if r["source"] == source]
        if not sent:
            continue
        delivered = [r for r in sent if r["status"] == 200]
        base = []
        for r in delivered:
            ev = events.get(r["lorica_id"])
            sc = scores[r["sample_id"]]
            base.append({"label": r["label"], "attack_types": r["attack_types"],
                         "xwad": r["xwad"], "oas_rank": conf_rank(ev and ev["eventConfidence"]),
                         "oas_type": ev and ev["waapIncidentType"],
                         "score_B": sc["B"], "score_C": sc["C"], "rule": sc.get("rule"),
                         "deser": sc.get("deser")})
        variants = {"original": base}
        if source == "srbh-2020":
            variants["x-wad"] = [dict(r, label=1, attack_types=["x-wad"]) if r["xwad"] else r
                                 for r in base]
        out = {"sent": len(sent), "delivered": len(delivered),
               "not_delivered": dict(collections.Counter(
                   str(r["status"] or r["error"]) for r in sent if r["status"] != 200)),
               "not_delivered_by_label": dict(collections.Counter(
                   str(r["label"]) for r in sent if r["status"] != 200)),
               "not_delivered_attack_types": dict(collections.Counter(
                   t for r in sent if r["status"] != 200 for t in r["attack_types"])),
               "changes": dict(collections.Counter(c for r in sent for c in r["changes"])),
               "events_on_not_delivered": sum(1 for r in sent if r["status"] != 200
                                              and r["lorica_id"] in events)}
        for name, rows in variants.items():
            out[name] = evaluate(rows, thresholds)
        results[source] = out
    return results


def cnn_thresholds(run: str):
    """(manifest path, score folder, thresholds per option, name) of a CNN run with one seed."""
    path = mf.MODEL_DIR / run / "manifest.json"
    man = json.loads(path.read_text(encoding="utf-8"))
    if len(man["seeds"]) != 1:
        sys.exit(f"{run}: --cnn-run needs a run with one seed (cnn_final.py)")
    seed = man["seeds"][0]
    method = man["results"]["main_method"]
    row = next(r for r in man["results"]["validation"] if r["seed"] == seed)
    return (path, f"{run}-scores/seed-{seed}",
            {o: float(row["thresholds"][method][o]) for o in OUR_OPTIONS}, f"{run} (seed {seed})")


def load_scores(model, source, wanted):
    path = mf.MODEL_DIR / model / "eval" / f"scores-{source}.jsonl.gz"
    out = {}
    for r in cf.read_jsonl(path):
        if r["sample_id"] in wanted:
            out[r["sample_id"]] = {"B": r["score_B"], "C": r["score_C"],
                                   "rule": (r["path_rule"] or "") if "path_rule" in r else None}
    return out, path


# ---------------------------------------------------------------------------

def replay_all(args, out_dir):
    plan = []
    for source in TEST_SOURCES:
        t0 = time.time()
        recs = sample_source(source, args.per_class, args.seed)
        plan.extend(recs)
        print(f"{source}: {len(recs):,} sampled in {time.time() - t0:.0f}s", flush=True)
    random.Random(f"lorica-oas-order-{args.seed}").shuffle(plan)

    jobs, rows = [], []
    for i, rec in enumerate(plan):
        if args.canary_every and i % args.canary_every == 0:
            cid = CANARY_BASE + i // args.canary_every
            jobs.append((cid, canary_request(cid)))
            rows.append({"lorica_id": cid, "source": "canary", "position": i})
        lid = ID_BASE + i
        raw, changes = build_request(rec, lid)
        jobs.append((lid, raw))
        rows.append({"lorica_id": lid, "sample_id": rec["sample_id"], "source": rec["source"],
                     "label": rec["label"], "xwad": bool(rec["meta"].get("xwad_mislabeled")),
                     "attack_types": rec["attack_types"], "changes": changes, "bytes": len(raw)})
    raws = {lid: raw for lid, raw in jobs}

    info = agent_info(args.docker)
    if not info.get("AI model version"):
        sys.exit("open-appsec agent not reachable: start the stack in tools/openappsec/ first")
    # Warm-up: an NGINX worker lets its first requests pass while it registers to the agent.
    for k in range(args.warmup):
        send_raw(f"GET /lorica-warmup HTTP/1.1\r\nHost: lorica.test\r\nX-Lorica-Id: "
                 f"{WARMUP_BASE + k}\r\nConnection: close\r\n\r\n".encode(), args.host,
                 args.port, args.timeout)
    time.sleep(2)
    start = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
    t0 = time.time()
    with concurrent.futures.ThreadPoolExecutor(args.workers) as ex:
        futures = ex.map(lambda job: send_raw(job[1], args.host, args.port, args.timeout), jobs)
        for n, (row, (status, error)) in enumerate(zip(rows, futures), 1):
            row["status"], row["error"] = status, error
            if n % 5000 == 0:
                print(f"  sent {n:,}/{len(jobs):,} ({n / (time.time() - t0):.0f}/s)", flush=True)
    send_seconds = round(time.time() - t0)
    print(f"sent {len(jobs):,} requests in {send_seconds}s", flush=True)

    delivered = [r for r in rows if r["source"] != "canary" and r["status"] == 200]
    again = random.Random(f"lorica-oas-recheck-{args.seed}").sample(
        delivered, min(args.recheck, len(delivered)))
    for k, r in enumerate(again):
        lid = RECHECK_BASE + k
        raw = raws[r["lorica_id"]].replace(f"X-Lorica-Id: {r['lorica_id']}\r\n".encode(),
                                          f"X-Lorica-Id: {lid}\r\n".encode(), 1)
        status, error = send_raw(raw, args.host, args.port, args.timeout)
        rows.append({"lorica_id": lid, "source": "recheck", "of": r["lorica_id"],
                     "status": status, "error": error})
    del raws, plan

    with cf.JsonlWriter(out_dir / "replay.jsonl.gz", lambda r: None) as w:
        for r in rows:
            w.write(r)

    # Wait until the agent has written all events (the count stops growing).
    ids = {r["lorica_id"] for r in rows}
    last, stable = -1, 0
    for _ in range(60):
        time.sleep(args.settle)
        events, log_info = collect_events(args.logs_dir, ids, start)
        stable = stable + 1 if len(events) == last else 0
        last = len(events)
        print(f"  events: {last:,}", flush=True)
        if stable >= 2:
            break
    info.update({"replay_started_utc": start, "send_seconds": send_seconds,
                 "workers": args.workers, **log_info})
    write_events(out_dir, events, info)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    ap.add_argument("--analyze-only", action="store_true",
                    help="do not replay; compute the results from the saved files")
    ap.add_argument("--collect-only", action="store_true",
                    help="do not replay; read the events again from --logs-dir, then the results")
    ap.add_argument("--name", default="openappsec-compare-v1", help="output folder")
    ap.add_argument("--model", default="baseline-v2")
    ap.add_argument("--results-name", default=None,
                    help="with --analyze-only: write the results to this new folder (the replay "
                         "and the events stay in --name)")
    ap.add_argument("--per-class", type=int, default=5000)
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--canary-every", type=int, default=250)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--warmup", type=int, default=40, help="plain requests sent before the replay")
    ap.add_argument("--recheck", type=int, default=1000,
                    help="delivered requests sent a second time at the end")
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--settle", type=float, default=15.0, help="seconds between event reads")
    ap.add_argument("--docker", default="sudo -n docker", help="command that runs docker")
    ap.add_argument("--logs-dir", type=Path, default=OAS_DIR / "appsec-logs",
                    help="folder with the agent log files")
    ap.add_argument("--deser-rule", action="store_true",
                    help="also report option C OR the deserialization rule (deser_rules.py)")
    ap.add_argument("--cnn-run", default=None,
                    help="with --analyze-only: a CNN run with one seed (cnn_final.py) as ours")
    args = ap.parse_args()
    if args.cnn_run and not args.analyze_only:
        sys.exit("--cnn-run needs --analyze-only")

    out_dir = mf.MODEL_DIR / args.name
    if args.results_name and not args.analyze_only:
        sys.exit("--results-name needs --analyze-only")
    if args.analyze_only or args.collect_only:
        if not (out_dir / "replay.jsonl.gz").exists():
            sys.exit(f"missing {cf.rel(out_dir / 'replay.jsonl.gz')}")
    if args.collect_only:
        info = json.loads((out_dir / "openappsec-info.json").read_text(encoding="utf-8"))
        ids = {r["lorica_id"] for r in cf.read_jsonl(out_dir / "replay.jsonl.gz")}
        events, log_info = collect_events(args.logs_dir, ids, info["replay_started_utc"])
        info.update(log_info)
        write_events(out_dir, events, info)
        print(f"events: {len(events):,}; logs cover the replay: {log_info['logs_cover_replay']}")
    elif not args.analyze_only:
        out_dir = mf.prepare_model_dir(out_dir, args.force)
        replay_all(args, out_dir)

    replay = list(cf.read_jsonl(out_dir / "replay.jsonl.gz"))
    events = {e["lorica_id"]: e for e in cf.read_jsonl(out_dir / "events.jsonl.gz")}
    info = json.loads((out_dir / "openappsec-info.json").read_text(encoding="utf-8"))
    canaries = [r for r in replay if r["source"] == "canary"]
    rechecks = [r for r in replay if r["source"] == "recheck"]
    requests = [r for r in replay if r["source"] not in ("canary", "recheck")]
    half = len(requests) // 2
    canary = {"sent": len(canaries),
              "logged": sum(r["lorica_id"] in events for r in canaries),
              "logged_first_half": rate([r["lorica_id"] in events for r in canaries
                                         if r["position"] < half]),
              "logged_second_half": rate([r["lorica_id"] in events for r in canaries
                                          if r["position"] >= half]),
              "not_delivered": sum(r["status"] != 200 for r in canaries)}

    recheck = {"sent": len(rechecks)}
    if rechecks:
        first = [conf_rank(events[r["of"]]["eventConfidence"]) if r["of"] in events else 0
                 for r in rechecks]
        second = [conf_rank(events[r["lorica_id"]]["eventConfidence"])
                  if r["lorica_id"] in events else 0 for r in rechecks]
        recheck.update({
            "same_logged": rate([(a > 0) == (b > 0) for a, b in zip(first, second)]),
            "same_level": rate([a == b for a, b in zip(first, second)]),
            "logged_first": sum(a > 0 for a in first), "logged_second": sum(b > 0 for b in second)})

    if args.cnn_run:
        model_file, score_dir, thresholds, model_name = cnn_thresholds(args.cnn_run)
    else:
        model_file = mf.MODEL_DIR / args.model / "model.joblib"
        bundle = joblib.load(model_file)
        thresholds = {o: float(bundle["thresholds"][o]) for o in OUR_OPTIONS}
        score_dir, model_name = args.model, args.model
    scores, score_paths = {}, []
    for source in TEST_SOURCES:
        wanted = {r["sample_id"] for r in requests if r["source"] == source}
        got, path = load_scores(score_dir, source, wanted)
        missing = wanted - set(got)
        if missing:
            sys.exit(f"{len(missing)} sampled {source} requests have no {model_name} score")
        scores.update(got)
        score_paths.append(path)
    if args.deser_rule:
        import deser_rules as dr
        import evaluate_model as em
        for source in TEST_SOURCES:
            wanted = {r["sample_id"] for r in requests if r["source"] == source}
            fpath = cf.COMMON_DIR / f"{source}-fields-v1" / "fields.jsonl.gz"
            for sid, fields in em.iter_requests(fpath):
                if sid in wanted:
                    scores[sid]["deser"] = dr.request_scan(fields)[0] is not None
            for sid in wanted:  # a request without fields has no alarm
                scores[sid].setdefault("deser", False)
            score_paths.append(fpath)
        score_paths.append(Path(dr.__file__))

    results = evaluate_all(requests, events, scores, thresholds)
    learned = sum(1 for e in events.values() if e["learned_indicators"])
    overridden = collections.Counter(e["waapOverride"] for e in events.values())
    for source, res in results.items():
        for variant in ("original", "x-wad"):
            if variant not in res:
                continue
            v = res[variant]
            oas = "  ".join(f"{lv}: {v['openappsec'][lv]['detection']}/"
                            f"{v['openappsec'][lv]['false_alarms']}" for lv in CONF_LEVELS)
            ours = "  ".join(f"{o}: {v['ours'][o]['detection']}/{v['ours'][o]['false_alarms']}"
                             for o in OUR_OPTIONS)
            print(f"{source} {variant}: open-appsec {oas} | ours {ours}")
    print(f"canaries logged: {canary['logged']}/{canary['sent']}; recheck: {recheck}")
    if not info.get("logs_cover_replay"):
        print("WARNING: the agent log files do not reach back to the start of the replay; "
              "events were lost (see the module doc)")

    if args.results_name:
        inputs_dir = out_dir
        out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.results_name, args.force)
    inputs = [cf.COMMON_DIR / f"{s}-v1" / "requests.jsonl.gz" for s in TEST_SOURCES]
    if args.results_name:
        inputs += [inputs_dir / "replay.jsonl.gz", inputs_dir / "events.jsonl.gz",
                   inputs_dir / "openappsec-info.json"]
    inputs += score_paths + [model_file,
                             OAS_DIR / "docker-compose.yaml",
                             OAS_DIR / "appsec-localconfig" / "local_policy.yaml",
                             OAS_DIR / "nginx-config" / "default.conf",
                             OAS_DIR / "backend-config" / "default.conf"]
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=inputs,
        counts={"requests_sent": len(requests), "canaries_sent": len(canaries),
                "requests_delivered": sum(r["status"] == 200 for r in requests),
                "requests_with_event": sum(r["lorica_id"] in events for r in requests)},
        notes=["Requests that did not get the backend's 200 (NGINX rejected them, or a socket "
               "error) are left out on both sides.",
               "open-appsec: a request is flagged at a level when it has a Web Request event "
               "with eventConfidence at that level or higher. Prevent mode with "
               "minimumConfidence 'high' (the default) blocks High and Very High.",
               f"Ours: request score = highest field score of {model_name}; alarm = score > "
               "threshold. 'detection_at_openappsec_false_alarms' sets our threshold on the "
               "normal sample so that we have at most as many false alarms as open-appsec.",
               "open-appsec ran in detect-learn mode: its online learning saw the test traffic."],
        extra={"args": {k: v for k, v in vars(args).items() if k not in ("docker", "logs_dir")},
               "openappsec": info, "our_thresholds": thresholds, "canaries": canary,
               "recheck": recheck,
               "events_with_learned_indicators": learned,
               "events_waap_override": dict(overridden), "results": results})


if __name__ == "__main__":
    main()
