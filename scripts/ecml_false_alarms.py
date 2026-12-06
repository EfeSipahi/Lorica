"""Error analysis of the false alarms of a model on ECML/PKDD 2007 (option C).

This script only describes the false alarms. It sets no threshold and chooses no setting: the
threshold is the validation threshold in the model bundle, and every fix that this analysis
suggests must be tested on validation, not on ECML.

For each normal ECML request above the threshold (a false alarm) it scores all fields again, as
train_model.FieldTable does (the value, and the base64 text as one more value; the highest field
score is the request score; with equal scores the later field wins), and checks that the top
score is the score in eval/scores-ecml-pkdd-2007.jsonl.gz. Then it counts:

  top fields      the (location, name) of the top field, and how many fields of the request are
                  above the threshold.
  value forms     the form of the top value: each run of letters is "a", each run of digits "9",
                  each run of letters and digits "x"; other characters stay. Example: '$Version="1"'
                  has the form '$a="9"'.
  words           "random": the top value has a word of 4 or more letters that is not in a word
                  list; "known": all such words are in the list; "no word": no word of 4 or more
                  letters. The same for the field name. The word list: the lower-case letter runs
                  of 4 or more letters that are in at least WORD_MIN_VALUES distinct normal field
                  values of the validation set of the model (a list of real words from real
                  traffic).
  attack words    top values (and all normal requests) with one of ATTACK_WORDS, a short list of
                  attack words that are in the top n-grams of this analysis.
  path rule       the overlap of the false alarms with the alarms of the sensitive-path rule on
                  normal requests (the path_rule field of the scores file).
  n-grams         the score of a linear model is the sum of coefficient times feature value. For
                  the top value of each false alarm, the score is split into the n-gram part (one
                  term for each n-gram), the location column, the decoding-pass columns, the
                  length column and the intercept. The n-gram terms are added over the false
                  alarms. The n-gram parts must add up to the score (checked).

Output: data/processed/model/<name>/manifest.json (default ecml-false-alarms-v4)

Run from the repository root (after evaluate_model.py --model baseline-v4):
    .venv/bin/python -I scripts/ecml_false_alarms.py [--model baseline-v4] [--workers 2]
"""

from __future__ import annotations

import argparse
import collections
import math
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import model_features as mf  # noqa: E402

SOURCE = "ecml-pkdd-2007"
WORD_MIN_LEN = 4
WORD_MIN_VALUES = 2
TOP = 20
ATTACK_WORDS = ("etc", "boot.ini", "passwd", "echo", "where", "select", "exec", "netcat")
EXAMPLES = 3
_WORD = re.compile(r"[a-z]{%d,}" % WORD_MIN_LEN)
_ALNUM = re.compile(r"[A-Za-z0-9]+")
_SPACE = re.compile(r"\s+")
FLAGS = {
    "double quote": '"', "single quote": "'", "dollar": "$", "semicolon": ";", "equals": "=",
    "space": " ", "tilde": "~", "backslash": "\\", "parenthesis": "(", "angle bracket": "<",
    "percent": "%", "at": "@", "comma": ",",
}


def value_form(value: str, limit: int = 40) -> str:
    """The form of a value: runs of letters "a", of digits "9", of both "x"; other characters
    stay; white space is one space."""
    def cls(m):
        t = m.group(0)
        return "a" if t.isalpha() else "9" if t.isdigit() else "x"
    form = _ALNUM.sub(cls, _SPACE.sub(" ", value))
    return form if len(form) <= limit else form[:limit] + "..."


def words(text) -> set:
    """Lower-case letter runs of WORD_MIN_LEN or more letters."""
    return set(_WORD.findall((text or "").lower()))


def word_class(text, vocabulary: set) -> str:
    if text is None:
        return "no name"
    w = words(text)
    if not w:
        return "no word"
    return "known" if w <= vocabulary else "random"


def gram_column(gram: str, n_features: int) -> int:
    """The column of an n-gram in HashingVectorizer (alternate_sign=False)."""
    from sklearn.utils import murmurhash3_32
    h = murmurhash3_32(gram, seed=0)
    if h == -2147483648:
        return (2147483647 - (n_features - 1)) % n_features
    return abs(h) % n_features


def build_vocabulary(path: Path) -> tuple[set, int]:
    """Words in at least WORD_MIN_VALUES distinct normal field values (validation)."""
    seen, counts = set(), collections.Counter()
    for r in cf.read_jsonl(path):
        if r["kind"] != "normal":
            continue
        for f in r["fields"]:
            key = (f[0], f[1], f[2])
            if key in seen:
                continue
            seen.add(key)
            counts.update(words(f[1]) | words(f[2]))
    return {w for w, n in counts.items() if n >= WORD_MIN_VALUES}, len(seen)


def top_list(counter: collections.Counter, total: int, examples=None, n: int = TOP) -> list:
    out = []
    for key, k in counter.most_common(n):
        row = {"key": key, "requests": k, "share": round(k / total, 4)}
        if examples is not None:
            row["examples"] = examples[key][:EXAMPLES]
        out.append(row)
    return out


def main():
    import joblib
    import numpy as np

    import evaluate_model as em
    import train_model as tm

    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", default="baseline-v4", help="model folder (after evaluate_model.py)")
    ap.add_argument("--name", default="ecml-false-alarms-v4", help="output folder")
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    args = ap.parse_args()
    t0 = time.time()
    model_dir = mf.MODEL_DIR / args.model
    bundle = joblib.load(model_dir / "model.joblib")  # only files made by train_model.py here
    settings = em.bundle_settings(bundle)
    min_chars, version = settings["min_chars"], settings["norm_version"]
    feature_version = settings["feature_version"]
    threshold = bundle["thresholds"]["C"]
    model = bundle["model"]
    coef = model.coef_.ravel().astype(np.float64)
    intercept = float(model.intercept_[0])
    n_hash = mf.N_HASH
    set_dir = mf.MODEL_DIR / bundle["training_set"]
    scores_path = model_dir / "eval" / f"scores-{SOURCE}.jsonl.gz"
    fields_path = cf.COMMON_DIR / f"{SOURCE}-fields-v1" / "fields.jsonl.gz"
    val_path = set_dir / "val-requests.jsonl.gz"
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)

    # 1. false alarms and path rule alarms on normal requests (from the scores file)
    score, path_alarm, n_normal = {}, set(), 0
    path_patterns, path_patterns_fa = collections.Counter(), collections.Counter()
    for r in cf.read_jsonl(scores_path):
        if r["label"] != 0:
            continue
        n_normal += 1
        if r["score_C"] > threshold:
            score[r["sample_id"]] = r["score_C"]
        if r.get("path_rule"):
            path_alarm.add(r["sample_id"])
            path_patterns[r["path_rule"]] += 1
            if r["score_C"] > threshold:
                path_patterns_fa[r["path_rule"]] += 1
    fa = set(score)
    print(f"normal {n_normal}, false alarms {len(fa)}, path rule alarms {len(path_alarm)}",
          flush=True)

    # 2. fields of the false alarms; presence of each field in all normal requests
    requests, presence = {}, collections.Counter()
    attack_word_normal = collections.Counter()
    info = em.load_request_info(SOURCE)
    for sid, fields in em.iter_requests(fields_path):
        if info[sid][0] != 0:
            continue
        presence.update({(f[0], f[1]) for f in fields})
        low = [f[2].lower() for f in fields]
        hit = [w for w in ATTACK_WORDS if any(w in v for v in low)]
        attack_word_normal.update(hit)
        attack_word_normal["any"] += bool(hit)
        if sid in fa:
            requests[sid] = fields
    assert len(requests) == len(fa), "a false alarm has no fields"

    # 3. score every field value of the false alarms (value and base64 text)
    entries = {}  # sid -> [(field index, kind, location, name, value)]
    for sid, fields in requests.items():
        rows = []
        for i, (loc, name, value, _) in enumerate(fields):
            if tm.short(value, min_chars) or not mf.scored(loc, name, "C"):
                continue
            rows.append((i, 0, loc, name, value))
            if settings["decode_base64"]:
                text = mf.base64_text(value)
                if text is not None and not tm.short(text, min_chars):
                    rows.append((i, 1, loc, name, text))
        entries[sid] = rows
    pairs = sorted({(e[2], e[4]) for rows in entries.values() for e in rows})
    index = {p: k for k, p in enumerate(pairs)}
    pair_score = np.empty(len(pairs))
    with mf.ParallelTransform(args.workers, version, feature_version) as pt:
        for i in range(0, len(pairs), 50000):
            pair_score[i:i + 50000] = model.decision_function(pt(pairs[i:i + 50000]))
    print(f"scored {len(pairs)} distinct field values", flush=True)

    top, above_count, single_name = {}, collections.Counter(), collections.Counter()
    worst_diff = 0.0
    for sid, rows in entries.items():
        best, best_e, above = -math.inf, None, set()
        for e in rows:
            s = pair_score[index[(e[2], e[4])]]
            if s >= best:
                best, best_e = s, e
            if s > threshold:
                above.add((e[2], e[3]))
        worst_diff = max(worst_diff, abs(best - score[sid]))
        top[sid] = best_e
        k = sum(1 for e in rows if pair_score[index[(e[2], e[4])]] > threshold)
        above_count["1" if k == 1 else "2" if k == 2 else "3 or more"] += 1
        if len(above) == 1:
            single_name[next(iter(above))] += 1
    if worst_diff > 1e-6:
        sys.exit(f"top field score differs from the scores file by {worst_diff}")

    # 4. top fields, value forms, flags, words
    vocabulary, n_val_values = build_vocabulary(val_path)
    by_location, by_field, by_form, by_class = (collections.Counter() for _ in range(4))
    flags, kinds = collections.Counter(), collections.Counter()
    field_ex, form_ex, class_ex = (collections.defaultdict(list) for _ in range(3))
    class_by_field = collections.defaultdict(collections.Counter)
    name_class, attack_word_fa = collections.Counter(), collections.Counter()
    for sid, (i, kind, loc, name, value) in top.items():
        key = f"{loc} {name}" if name is not None else loc
        by_location[loc] += 1
        by_field[key] += 1
        kinds["base64 text" if kind else "value"] += 1
        form = value_form(value)
        by_form[form] += 1
        c = word_class(value, vocabulary)
        by_class[c] += 1
        class_by_field[key][c] += 1
        name_class[word_class(name, vocabulary)] += 1
        hit = [w for w in ATTACK_WORDS if w in value.lower()]
        attack_word_fa.update(hit)
        attack_word_fa["any"] += bool(hit)
        for flag, ch in FLAGS.items():
            if ch in value:
                flags[flag] += 1
        for ex, k in ((field_ex, key), (form_ex, form), (class_ex, c)):
            if len(ex[k]) < EXAMPLES and value not in ex[k]:
                ex[k].append(value[:120])
    n_fa = len(fa)
    top_fields = top_list(by_field, n_fa, field_ex)
    for row in top_fields:
        loc, _, name = row["key"].partition(" ")
        row["normal_requests_with_field"] = presence[(loc, name or None)]
        row["words"] = dict(class_by_field[row["key"]])
    single = [{"key": f"{k[0]} {k[1]}" if k[1] is not None else k[0], "requests": v,
               "share": round(v / n_fa, 4)} for k, v in single_name.most_common(TOP)]

    # 5. n-gram parts of the top value of each false alarm
    analyzer = mf._COUNTER.build_analyzer()
    top_pairs = sorted({(e[2], e[4]) for e in top.values()})
    X = mf.transform(top_pairs, version, feature_version)
    full_scores = X @ coef + intercept
    n_loc = len(mf.LOCATIONS)
    dense = X[:, n_hash:].toarray() * coef[n_hash:]  # location, passes, length terms
    parts = {}
    gram_terms = {}
    col_cache = {}
    worst_gram = 0.0
    for k, (loc, value) in enumerate(top_pairs):
        full = float(full_scores[k])
        grams = collections.Counter(analyzer(mf.normalize(value, version)))
        cols = collections.Counter()
        for g, c in grams.items():
            col = col_cache.setdefault(g, gram_column(g, n_hash))
            cols[col] += c
        norm = math.sqrt(sum(c * c for c in cols.values())) or 1.0
        terms = {g: coef[col_cache[g]] * c / norm for g, c in grams.items()}
        gram_part = sum(terms.values())
        loc_part = float(dense[k, :n_loc].sum())
        passes_part = float(dense[k, n_loc:-1].sum()) if feature_version >= 2 else 0.0
        length_part = float(dense[k, -1]) if feature_version >= 2 else 0.0
        worst_gram = max(worst_gram, abs(gram_part + loc_part + passes_part + length_part
                                         + intercept - full))
        parts[(loc, value)] = (gram_part, loc_part, passes_part, length_part, full)
        gram_terms[(loc, value)] = terms
    if worst_gram > 1e-4:
        sys.exit(f"n-gram parts do not add up to the score ({worst_gram})")
    mean_parts = np.mean([parts[(e[2], e[4])] for e in top.values()], axis=0)
    total, present = collections.Counter(), collections.Counter()
    for e in top.values():
        for g, v in gram_terms[(e[2], e[4])].items():
            total[g] += v
            present[g] += 1
    min_present = max(1, round(0.01 * n_fa))

    def gram_row(g):
        return {"ngram": g, "coefficient": round(float(coef[col_cache[g]]), 4),
                "false_alarms_with_ngram": present[g],
                "summed_part": round(float(total[g]), 2)}

    by_part = [gram_row(g) for g, _ in sorted(total.items(), key=lambda kv: -kv[1])[:TOP]]
    by_coef = [gram_row(g) for g in sorted((g for g in present if present[g] >= min_present),
                                           key=lambda g: -coef[col_cache[g]])[:TOP]]
    per_field = {}
    for row in top_fields[:5]:
        t = collections.Counter()
        for e in top.values():
            key = f"{e[2]} {e[3]}" if e[3] is not None else e[2]
            if key == row["key"]:
                for g, v in gram_terms[(e[2], e[4])].items():
                    t[g] += v
        per_field[row["key"]] = [gram_row(g) | {"summed_part_in_field": round(float(v), 2)}
                                 for g, v in t.most_common(8)]

    overlap = len(fa & path_alarm)
    results = {
        "normal_requests": n_normal, "false_alarms": n_fa,
        "false_alarm_rate": round(n_fa / n_normal, 4),
        "top_value_kind": dict(kinds),
        "by_location": dict(by_location.most_common()),
        "top_fields": top_fields,
        "fields_above_threshold_per_false_alarm": dict(above_count),
        "false_alarms_with_one_field_name_above_threshold": single,
        "value_forms": top_list(by_form, n_fa, form_ex),
        "value_flags": {k: v for k, v in flags.most_common()},
        "attack_words": {"false_alarm_top_values": {w: attack_word_fa[w] for w in
                                                    ("any",) + ATTACK_WORDS},
                         "normal_requests_any_field": {w: attack_word_normal[w] for w in
                                                       ("any",) + ATTACK_WORDS}},
        "words": {"classes": dict(by_class.most_common()), "examples": dict(class_ex),
                  "name_classes": dict(name_class.most_common()),
                  "word_list_size": len(vocabulary), "validation_values_read": n_val_values},
        "path_rule": {"normal_requests_with_path_alarm": len(path_alarm),
                      "false_alarms_with_path_alarm": overlap,
                      "path_alarms_without_model_alarm": len(path_alarm - fa),
                      "patterns_normal": dict(path_patterns.most_common()),
                      "patterns_false_alarms": dict(path_patterns_fa.most_common())},
        "score_parts_mean": dict(zip(["ngrams", "location", "decoding_passes", "length",
                                      "score"], [round(float(x), 4) for x in mean_parts]))
        | {"intercept": round(intercept, 4)},
        "top_ngrams_by_summed_part": by_part,
        "top_ngrams_by_coefficient": by_coef,
        "top_ngrams_per_top_field": per_field,
    }
    cf.write_manifest(
        out_dir, script=Path(__file__),
        inputs=[model_dir / "model.joblib", scores_path, fields_path, val_path,
                Path(mf.__file__)],
        counts={"normal_requests": n_normal, "false_alarms": n_fa,
                "field_values_scored": len(pairs)},
        notes=[f"Model {args.model}, option C, validation threshold {threshold:.4f} (method "
               f"{bundle.get('threshold_method', 'distinct')}). False alarm: a normal ECML request "
               "above the threshold.",
               "Analysis only: ECML sets no threshold and chooses no setting. Each fix must be "
               "tested on validation.",
               "top field: the highest-scoring field of the request (value or base64 text). Its "
               f"score equals the scores file (largest difference {worst_diff:.2e}).",
               f"words: random = the top value has a word of {WORD_MIN_LEN}+ letters that is not "
               f"in the word list (words in at least {WORD_MIN_VALUES} distinct normal field "
               "values of validation); known = all such words are in the list; no word = none. "
               "An approximation: a rare real word also counts as random.",
               "n-grams: the term of an n-gram is coefficient x count / L2 norm of the value. "
               f"min false alarms for the coefficient list: {min_present} (1%). The parts add up "
               f"to the score (largest difference {worst_gram:.2e}).",
               "summed_part: the sum of the terms over the false alarms (one top value each)."],
        extra={"model": args.model, "threshold_C": threshold, "source": SOURCE,
               "results": results, "seconds": round(time.time() - t0)})
    print(f"wrote {cf.rel(out_dir / 'manifest.json')} in {time.time() - t0:.0f}s")


if __name__ == "__main__":
    main()
