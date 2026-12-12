"""Write docs/final-results.md: the final results of all models in one file, read from the
manifests (no number is typed by hand).

Tables:
    1. linear model v1 to v6: the validation set of each version, the injected test set and the
       six test sets; option C (v1 has no option C: option B); model OR path rule from v3 on
    2. the main system (baseline-v6 OR path rule OR deser rule, deser-rule-v1-v6) and the second
       model (cnn-final-val30, seed 2026, OR path rule OR deser rule) on every set
    3. open-appsec at High (its default blocking level) against both on the same samples
       (openappsec-compare-v6-rules, openappsec-compare-cnn-final-rules)
    4. the site profile, final configuration (site-profile-final-v1, and
       site-profile-final-testsets-v1 when it exists)

Run from the repository root:
    .venv/bin/python -I scripts/final_results.py [--check]
--check: exit 1 when docs/final-results.md differs from the text it would write.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import model_features as mf  # noqa: E402

OUT = cf.REPO_ROOT / "docs" / "final-results.md"
SETS = (("csic-2010", "original", "CSIC 2010"), ("srbh-2020", "x-wad", "SR-BH 2020 (X-WAD)"),
        ("ecml-pkdd-2007", "original", "ECML/PKDD 2007"), ("modsec-wp", "original", "ModSec-WP"),
        ("atrdf", "original", "ATRDF"), ("modsec-logs", "body logged", "modsec-logs (attacks only)"))


def man(name, sub=""):
    p = mf.MODEL_DIR / name / sub / "manifest.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def pct(x, d=1):
    return "–" if x is None else f"{100 * x:.{d}f}%"


def pair(det, fa):
    """'detection / false alarms' (false alarms '–' for a set without normal requests)."""
    return f"{pct(det)} / {pct(fa, 2)}"


def linear_table():
    head = ["Version", "Validation", "Injected test"] + [s[2] for s in SETS]
    rows = []
    for v in range(1, 7):
        m, e = man(f"baseline-v{v}"), man(f"baseline-v{v}", "eval")
        if m is None or e is None:
            continue
        opt = "C" if "C" in m["validation"] else "B"
        val = m["validation"][opt]
        inj = e["results"]["injected-test"][opt]
        cells = [f"v{v}" + (" (option B)" if opt == "B" else ""),
                 pair(val["detection"], val["false_alarms"]),
                 pair(inj["detection"], inj["false_alarms"])]
        for src, var, _ in SETS:
            r = e["results"][src][var][opt]
            r = r.get("model_or_rule", r)
            cells.append(pair(r["detection"], r["false_alarms"]))
        rows.append(cells)
    return head, rows


def main_vs_cnn():
    d = man("deser-rule-v1-v6")["results"]
    c = man("cnn-final-val30")["results"]
    cd = man("cnn-final-val30-deser-rule")["results"]["2026"]
    rows = []
    for key, label in (("validation", "Validation (v6 / val30 set)"), ("injected-test", "Injected test")):
        bk = d[key]["by_kind"]
        lin = pair(bk["attack"]["model_or_rule_or_path"], bk["normal"]["model_or_rule_or_path"])
        cr = next(x for x in c[key] if x["seed"] == 2026)["distinct"]
        cr = cr.get("C_or_rule", cr["C"])
        rows.append([label, lin, pair(cr["detection"], cr["false_alarms"]) + " ¹"])
    for src, var, label in SETS:
        a = d[src][var]["model_or_rule_or_path"]
        b = cd[src][var]["model_or_rule_or_path"]
        rows.append([label, pair(a["detection"], a["false_alarms"]),
                     pair(b["detection"], b["false_alarms"])])
    return ["Set", "Main system: baseline-v6 OR path OR deser", "CNN final OR path OR deser"], rows


def openappsec_table():
    lin = man("openappsec-compare-v6-rules")["results"]
    cnn = man("openappsec-compare-cnn-final-rules")["results"]
    rows = []
    for src, var, label in SETS:
        if src not in lin:
            continue
        v = var if var in lin[src] else "original"
        r, rc = lin[src][v], cnn[src][v]
        oa = r["openappsec"]["High"]
        ours = r["ours"].get("C_or_deser_or_path", r["ours"]["C"])
        oc = rc["ours"].get("C_or_deser_or_path", rc["ours"]["C"])
        rq = r["requests"]
        rows.append([label, f"{rq['attack']:,} / {rq['normal']:,}",
                     pair(oa["detection"], oa["false_alarms"] if rq["normal"] else None),
                     pair(ours["detection"], ours["false_alarms"] if rq["normal"] else None),
                     pct(r["ours"]["C"]["detection_at_openappsec_false_alarms"]["High"])
                     if rq["normal"] else "–",
                     pair(oc["detection"], oc["false_alarms"] if rq["normal"] else None)])
    head = ["Set", "Attacks / normal sent", "open-appsec High", "baseline-v6 OR rules",
            "baseline-v6 at open-appsec's false alarms", "CNN final OR rules"]
    return head, rows


def table(head, rows):
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(out)


def profile_part():
    f = man("site-profile-final-v1")
    if f is None:
        return ["Not run yet (`scripts/site_profile_final.py`)."]
    combo = f["configuration"]["combo"]
    lines = [f"Configuration `{combo}`: exact values per (site, path template, location, name), a "
             f"value is known from at least {f['configuration']['k']} different units, cap = "
             f"threshold + {f['configuration']['cap_offset']}. Validation sites only; units = "
             "requests (one recorded browser session per site).", ""]
    head = ["Seed", "False alarms before → after", "Cut", "Cut without top 2 sites",
            "Attack detection before → after", "Hard attacks before → after",
            "Attacks, contaminated learning"]
    rows = []
    for s, r in f["by_seed"].items():
        x = r[combo]
        rows.append([s, f"{pct(x['fa_base'], 2)} → {pct(x['fa'], 2)}", pct(x["fa_cut"]),
                     pct(x["fa_cut_without_top2"]),
                     f"{pct(x['det_base_attack'], 2)} → {pct(x['det_attack'], 2)}",
                     f"{pct(x['det_base_attack-hard'], 2)} → {pct(x['det_attack-hard'], 2)}",
                     pct(x["det_contam_attack"], 2)])
    lines += [table(head, rows), ""]
    s0 = str(f["seeds"][0])
    rows = [[nm, f"{pct(x['fa'], 2)}", pct(x["fa_cut"]), pct(x["fa_cut_without_top2"]),
             f"{100 * x['loss_attack']:.2f}", f"{100 * x['loss_hard']:.2f}"]
            for nm, x in f["by_seed"][s0].items()]
    lines += [f"The final configuration against M1 and M2 (the shape keys of v2), same k and cap "
              f"(seed {s0}):", "",
              table(["Combination", "False alarms after", "Cut", "Cut without top 2",
                     "Attack loss (points)", "Hard loss (points)"], rows), ""]
    sim = f["simulation"]
    rows = [[k_, pct(v["fa_cut"]), f"{100 * v['loss_attack']:.2f}"]
            for k_, v in sim["fa_cut_by_clients"].items()]
    lines += ["Simulated clients (seed 2026):", "",
              table(["Clients", "Cut", "Attack loss (points)"], rows), "",
              f"Poisoning: {sim['poison_targets']} detected attacks at or below the cap; attacks "
              "hidden when m attacker clients send each one during learning:", "",
              table(["m = " + m for m in sim["hidden_by_attacker_clients"]],
                    [[str(h) for h in sim["hidden_by_attacker_clients"].values()]]), "",
              f"Component check: `SiteProfile`, run request by request, lowered "
              f"{f['component_check']['lowered']:,} of {f['component_check']['requests']:,} "
              f"requests, with {f['component_check']['differences']} differences from the "
              "vectorized code.", ""]
    t = man("site-profile-final-testsets-v1")
    if t is not None:
        rows = []
        for src, r in t["results"].items():
            rows.append([src, pair(r["stage1"]["detection"], r["stage1"]["false_alarms"]),
                         pair(r["learn all"]["detection"], r["learn all"]["false_alarms"]),
                         pair(r["learn normal-labeled only"]["detection"],
                              r["learn normal-labeled only"]["false_alarms"])
                         if "learn normal-labeled only" in r else "–"])
        lines += ["Test sets (reporting only; each set is one site, units = requests, evaluation "
                  "half only, so stage 1 differs from table 2):", "",
                  table(["Set", "Stage 1", "Stage 2, learn all", "Stage 2, learn normal-labeled "
                         "only"], rows), ""]
    return lines


def build():
    parts = ["# Final results of all models", "",
             "Generated by `scripts/final_results.py` from the manifests in "
             "`data/processed/model/`; do not edit by hand. Each cell is **detection / false "
             "alarms**. The test sets never set a threshold or a choice. Details and the "
             "reasons for each decision: [model results](model-results.md), "
             "[site profile](site-profile.md), [CNN](cnn-model.md), "
             "[open-appsec comparison](openappsec-comparison.md).", "",
             "## 1. Linear model, v1 to v6", "",
             "Option C, threshold at 1% false alarms on the validation normals (\"distinct\" "
             "method from v4 on). Model OR path rule from v3 on (validation and injected test: "
             "model only). Each version has its own validation set.", ""]
    parts += [table(*linear_table()), ""]
    parts += ["## 2. Main system and the second model", "",
              "The main system is `baseline-v6` OR path rule OR deser rule. The CNN is the final "
              "byte CNN (`cnn-final-val30`, seed 2026, its validation is the val30 set); it fails "
              "the injected-test guard, so it is the second model.", ""]
    inj = man("deser-rule-v1-v6")["results"]["injected-test"]["by_kind"]["normal"]
    parts += [table(*main_vs_cnn()), "",
              "¹ CNN OR path rule only (its deser-rule run covers the test sets). On the injected "
              f"test the deser rule alone marks {pct(inj['rule'], 2)} of the normal requests (a "
              "real Java object in a cookie of one injected-test site): the main system has "
              f"{pct(inj['model'], 2)} model false alarms there, {pct(inj['model_or_rule_or_path'], 2)} "
              "with both rules.", ""]
    parts += ["## 3. open-appsec on the same samples", "",
              "Samples sent through open-appsec (NGINX) and scored by our models. open-appsec "
              "at High = its default blocking level. The fifth column moves our threshold so "
              "that we have at most as many false alarms as open-appsec (model only).", ""]
    parts += [table(*openappsec_table()), ""]
    parts += ["## 4. Site profile (stage 2), final configuration", "",
              "Experimental; not part of the main system. See [site profile](site-profile.md#"
              "final-configuration).", ""]
    parts += profile_part()
    return "\n".join(parts).rstrip() + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    text = build()
    if args.check:
        old = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        sys.exit(0 if old == text else 1)
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {cf.rel(OUT)} ({len(text.splitlines())} lines)")


if __name__ == "__main__":
    main()
