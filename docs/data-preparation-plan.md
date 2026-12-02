# Data preparation plan: one common format

Goal: convert every dataset in `data/raw/` into the record types defined in
[common-format.md](common-format.md), and split every request into the fields that the
application reads. Later steps (injecting attacks, feature extraction, training,
cross-dataset testing) then read one format instead of thirteen.

Training data comes first, as the project brief assigns it: open-appsec normal requests and
the six attack-value sources. Test sets follow in step 8.

This plan makes data decisions only. It does not choose the model, its features, its
hyperparameters, its threshold, the train/test split or which fields the model uses.

## Rules

- `data/raw/` is never modified.
- A converter changes the format only. Dropping, deduplicating and relabeling happen in their
  own steps, and each of those reports what it removed and why.
- Every output folder holds a `manifest.json`: script name and hash, input files and their
  hashes, records read, written and skipped (with reasons), and counts per label and type.
- New behaviour goes in new scripts. Recorded experiments in `archive/` depend on the hashes of
  `extract_features.py` and the training scripts, so those are not edited.
- Outputs go under `data/processed/common/` and are git-ignored, because of size and because
  several sources have no license. Manifests are committed, so anyone can check that their
  rebuilt files match.
- Scripts must also run on a small machine: 7 GB RAM, 4 cores, about 16 GB free disk. Large
  inputs are streamed, never loaded whole.

## Steps

| # | Step                                                                                                                 | Output                                                    | Status |
| - | -------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------- | ------ |
| 1 | Define the common format                                                                                             | `docs/common-format.md`                                   | Done   |
| 2 | Shared helpers: record builders, validator, manifest writer, `.gitignore` rules, tests                               | `scripts/common_format.py`, `tests/test_common_format.py` | Done   |
| 3 | Convert open-appsec legitimate (normal requests)                                                                     | `common/openappsec-legit-v1/`                             | Done   |
| 4 | Split request records into field records. Run it on open-appsec first, then on each test set after step 8            | `common/<source>-fields-v1/`                              | Done   |
| 5 | Convert the attack-value sources, one at a time (5a–5f below)                                                        | `common/<source>-v1/`                                     | Done   |
| 6 | Merge attack values: exact deduplication across sources, label conflicts, counts                                     | `common/attack-values-v1/`                                | Done   |
| 7 | Hand review: random sample per source and type; fix mappings; label the two unlabeled SecLists files                 | [attack-values-review.md](attack-values-review.md)        | Done   |
| 8 | Convert test sets to the request format: CSIC, SR-BH (+ X-WAD), ECML/PKDD, ModSec-WP, ATRDF, 30-day ModSecurity logs | `common/<source>-v1/`                                     | Done   |
| 9 | Overlap check: remove training values, requests and fields that also appear in any test set                          | `common/overlap-v1/`                                      | Done   |

Folder paths in the table are relative to `data/processed/`.

## What each step has to handle

### Step 3: open-appsec legitimate

- 692 JSON files, one per site, about 1.04M requests, 7.3 GB unpacked. The largest file is
  734 MB, so the JSON array is read incrementally, straight from the zip.
- Each record is `{method, url, headers, data}`. `url` becomes `request_target` (checked to be
  relative), the `headers` object becomes a list of pairs, `data` becomes `body`.
- `group` is the file name without `.json` (one site per file). Label 0.
- Output is gzip-compressed JSONL.
- The manifest reports per-site counts, methods, how many requests have a query or body, body
  kinds (empty, form, JSON, other) and the exact-duplicate count. Duplicates are counted, not
  removed.
- Result: 1,040,242 requests from 692 sites. GET 741,100, POST 295,304, others 3,838.
  Bodies: empty 799,688, JSON 186,528, raw 29,594, form 24,432. 568,267 requests have a query.
  73,955 requests are exact copies of an earlier one, and 275,094 are copies when headers are
  not compared. They are kept.

### Step 4: split requests into fields

The field format, the list of locations and the decoding rules are in
[common-format.md](common-format.md#field-records). Decisions taken on 24 November 2026:

- The request record stays as it is. Field records are a separate output, so the split rules
  can change without converting the raw data again, and the injection step still has the full
  request.
- One field for each input the application reads: the path, each query parameter, each form
  parameter, each JSON leaf value, each cookie pair and each header.
- The path is one field. It is not split at `/`, because `../../etc/passwd` must stay together.
- The Referer is parsed like a request URL: its host, its path and each of its query
  parameters become separate fields. A Referer that is not a URL (`' OR 1=1--`) becomes one
  field.
- A URL inside a parameter value (`redirect_to=https://site.com/?a=1`) stays one field.
- Every header becomes a field, `Host` included. Which header fields the model uses is a
  training decision. Two options are planned for comparison:
  - Option A: only `User-Agent`, `Referer` and `Cookie`, as in the project brief.
  - Option B: all headers except fixed browser headers (`Host`, `Content-Length`,
    `Connection`, `Accept`, `Accept-Encoding`, `Accept-Language`, `sec-ch-*`, `sec-fetch-*`, …).
- Each value is decoded one time, as a server does. Repeated decoding, and counting the
  layers, belong to feature extraction.
- Parameter, cookie and header names are kept for reports. They are never model inputs.
- Field labels: 0 for every field of a normal request; 1 for an injected field; `null` when the
  source does not show where the attack is.
- Empty values are skipped and counted.
- Size: the first estimate was 20 million field records. The real count is 56,876,593 fields
  from 1,040,242 requests, because browsing traffic has many cookies (about 20 per request)
  and some JSON bodies have thousands of leaves. Output is gzip-compressed. Duplicates (the same
  `User-Agent` in many requests) are counted here and handled when training data is sampled.

Known limits of field-level detection. These go into the final report:

- A format error with no attack text (letters in a phone-number field, as in some CSIC
  "anomalous" requests) cannot be seen without the parameter name.
- An attack split across two or more fields can look normal in each field.
- Each field is one more chance for a false alarm. With 0.1% false alarms per field, a
  request with 20 fields has about 2%. The threshold is therefore set per request.
- Attacks inside names (NoSQL `user[$ne]=1`, a JSON key `$ne`) are not seen while names are
  not model inputs. The splitter keeps the names, so a later experiment can test this.

### Step 5: attack values

| Step | Source | Records | What to handle |
|---|---|---|---|
| 5a | open-appsec malicious | 73,924 | Each payload is sent twice, as `GET /?p=…` and as a POST body `p=…`. Keep one value per pair after checking both copies match. Form-decode once (`+` is a space). Type from file name: cmdexe, log4shell, shellshock, sqli, traversal, xss, xxe |
| 5b | modsec-learn | 19,623 | Every value is `p=<form-encoded>`; form-decode once. All SQLi |
| 5c | HttpParams | 31,067 rows | Keep the 11,763 `anom` rows (sqli 10,852, xss 532, path-traversal 290, cmdi 89). Drop the 19,304 `norm` rows: they were copied from CSIC, which is a test set |
| 5d | GoTestWAF | ~170 payloads + 47 benign texts | YAML. `false-pos/texts.yml` gives label 0. Three files (`owasp-api/rest.yml`, `owasp-api/soap.yml`, `owasp/xss-scripting.yml`) fail strict YAML parsing on `\'`; fix with one documented replacement and count it. Keep `encoder` and `placeholder` in `meta`. Flag the `RawRequest` cases, which hold whole `name=value` bodies |
| 5e | SecLists | ~70 files | One value per line, type from folder or file name. `big-list-of-naughty-strings.txt` and `fuzz-Bo0oM.txt` get `label: null` until step 7. Lists of bare file paths (`LFI-etc-files-of-all-linux-packages.txt`, `Windows-Paths.txt`) are flagged for review: a path is only an attack in the right parameter |
| 5f | PayloadsAllTheThings | ~37k lines | v1 reads only the `Intruder/` and `Intruders/` lists. The `.md` code blocks are skipped because they mix payloads with shell commands, code and prose. `dotdotpwn.txt` alone has 21,144 lines |

Line-based sources (SecLists, PayloadsAllTheThings) are percent-decoded one time, because the
lists are made to be pasted into a URL. Empty lines and comment lines are skipped and counted.
A line that starts with `#` stays when it holds payload characters (`#<script>`). The rules
from the step 7 review are in [attack-values-review.md](attack-values-review.md).

### Step 6: merge

- Deduplication key: the exact `value` string. The first occurrence is kept and every source
  that had it is listed in `meta.sources`.
- A value labeled 0 in one source and 1 in another is excluded and listed in the report.
- The report shows counts per type and per source, and the value-length distribution.
- Path traversal will dominate (dotdotpwn 21k, open-appsec traversal 14k). Type balance is
  handled when training data is sampled, not here.

### Step 8: test sets

Order: CSIC (a new parser; the one in `archive/` is not used), SR-BH, ECML/PKDD, ModSec-WP
(needs `openpyxl`), ATRDF (needs `7z`, installed), 30-day ModSecurity logs. All six are in
`scripts/convert_test_sets.py`. The field mappings are in
[the research report](../reports/HTTP%20request%20datasets%20for%20IDS.md), section "Most
conversions take one script".

After each conversion, run the step 4 splitter on it. Where the source shows the attack
position (ECML/PKDD `attackIntervall`, the ModSecurity logs' `found within ARGS:…`), set the
matching field's label to 1.

Results:

| Test set | Requests | Normal | Attack | Fields | Attack position |
| --- | --- | --- | --- | --- | --- |
| CSIC 2010 | 97,065 | 72,000 | 25,065 | 1,401,775 | Not known |
| SR-BH 2020 | 907,813 | 525,193 | 382,620 | 6,515,476 | Not known |
| ECML/PKDD 2007 | 50,116 | 35,006 | 15,110 | 2,627,862 | 15,973 fields with label 1 |
| ModSec-WP | 27,686 | 9,125 | 18,561 | 136,776 | Not known |
| ATRDF | 459,049 | 391,747 | 67,302 | 6,511,295 | Not known |
| ModSecurity logs (30 days) | 61,036 | 0 | 61,036 | 435,974 | 61,415 fields with label 1 |

Decisions and findings:

- CSIC: 36,000 + 36,000 normal and 25,065 anomalous requests, as published. CSIC has no
  attack types, so `attack_types` is empty.
- SR-BH: label 0 when `000 - Normal` is 1, else label 1. CAPEC map: 242, 88 and 248 give
  `cmdi`; 126 gives `path-traversal`; 66 gives `sqli`; 34 gives `crlf`; all others give
  `other`. The CAPEC columns are in `meta.capec`. 2 rows have no usable request line and are
  skipped.
- SR-BH and X-WAD: X-WAD's `original_index` counts data rows from 1. With this offset, all
  126,003 indexes fall on normal rows, as they must (X-WAD relabels normal rows only). Without
  it, only 72% do. `meta.xwad_mislabeled` marks these rows; the label is not changed.
- ECML/PKDD: 406 attacks have a broken relative target (`..%c0%af../winnt/system32/cmd.exe`).
  They are kept. Each `attackIntervall` becomes a spec in `meta.attack_fields`: the parameter
  or cookie that overlaps the interval, the path, or the header. An interval with no positions
  (`uri`, `query`) covers the whole part. It gives a spec only when that part has one field;
  otherwise the fields stay `null`.
- ModSec-WP: the sheet has one row per CRS message (108,883 rows). Rows are grouped by
  `transaction_id` into 27,686 requests. Only `Host` and `User-Agent` are recorded. Types:
  rce gives `cmdi`, fileinclusion-ldf gives `path-traversal`, bruteforce gives `other`.
- ATRDF: only the four `dataset_N_train` files. The `val` files have no `Attack_Tag`, so their
  labels are not known. Types: RCE gives `cmdi`, LOG4J gives `log4shell`, Log Forging gives
  `crlf`, Cookie Injection gives `other`. Some "RCE" samples are template injection or XSS; the
  source's type is kept.
- ModSecurity logs: 151,845 transactions. Only the 61,036 with a CRS injection tag
  (`attack-sqli`, `attack-xss`, `attack-rce`, `attack-lfi`, …) are kept, with label 1. The
  others are skipped, because CRS did not see an attack but that does not make them normal.
  - The labels come from CRS 3.2.3, not from a person. Some can be false positives.
  - Rule 930130 (access to `/.env`, `/.git/`, `wp-config.php`) is a file probe, not path
    traversal. It gets type `other`; this gives 50,613 of the 61,036 requests.
  - Some transaction IDs have a letter in front (`--Ab2818f23-A--`). The parser reads them.
  - ModSecurity names JSON array items after their array (`data.data.value` for
    `data[0].value`). The converter maps these names to the splitter's key paths. A name
    that fits more than one array item gives no spec.
  - Field labels must be exact. These CRS targets give a spec: `ARGS:<name>`,
    `REQUEST_COOKIES:<name>`, `REQUEST_HEADERS:<name>`, `REQUEST_FILENAME` (the path),
    `REQUEST_BODY` (a raw body only), and `REQUEST_URI` when there is no query. These targets
    cover several fields and give no spec, so their fields stay `null`: `REQUEST_URI` with a
    query, and the full `Cookie` header. The manifest counts them. A first version gave
    label 1 to all fields of such a part, and values such as `1` and `true` became attack
    fields.
  - A spec that matches more than one field (`?Itemid=91&Itemid=../../etc/passwd`, where CRS
    names only `ARGS:Itemid`) gives no label 1. The splitter counts these specs.
  - 1,692 requests have a `Content-Length` but no body in the log (mostly multipart).
    `meta.body_not_logged` marks them. In 1,541 of them the attack was in that body, so no
    field gets label 1. Evaluation should leave these out or report them apart. In 80 more
    requests the spec finds no field (for example a `REQUEST_BODY` target on a form body, or
    a Referer that is a URL); their fields stay `null`.

### Step 9: overlap check

Needs step 8. Hash every training value, request and field, look each one up in every test
set, and remove matches from training. HttpParams is the main suspect because it was built
partly from CSIC.

Rules (`scripts/check_overlap.py`), all on exact text:

- Attack values: a training value equal to the value of any test-set field, of any label, is
  removed. The manifest gives the test labels of each match.
- Normal requests: an open-appsec request equal to a test request (method, target, headers
  and body) is left out. Matches without the headers are only counted: requests such as
  `GET /` are in every data set, and in the ModSecurity logs the attack can be in a header.
- Normal fields: an open-appsec field equal to a test field with label 1 is left out. Normal
  fields are not compared with label-0 or `null` test fields. Common values such as
  `keep-alive` or `gzip, deflate` are in every data set and tell the model nothing about a
  test attack.

Training files after this step:

- Attack values: `common/overlap-v1/attack-values.jsonl`.
- Normal requests and fields: `common/openappsec-legit-v1/` and
  `common/openappsec-legit-fields-v1/`, without the IDs in
  `common/overlap-v1/openappsec-legit-excluded.jsonl`.

Results:

- Attack values: 1,723 of 119,786 are removed (1,381 with label 1, 326 `null`, 16 label 0).
  118,063 are kept: 111,349 with label 1, 230 with label 0, 6,484 `null`.

  | Test set | Removed values | With label 1 |
  | --- | --- | --- |
  | ModSec-WP | 1,467 | 1,280 |
  | ModSecurity logs | 141 | 77 |
  | ECML/PKDD | 131 | 22 |
  | SR-BH | 92 | 39 |
  | CSIC | 18 | 3 |
  | ATRDF | 5 | 2 |

  A value can be in more than one test set.
- ModSec-WP shares the most values with the training lists: SecLists 1,293, open-appsec
  malicious 1,129, PayloadsAllTheThings 292. Its attacks were probably made from the same
  public lists. Without this step, its results would be too high.
- HttpParams and CSIC share no values, now that step 5c drops the `norm` rows.
- Normal requests: no open-appsec request is equal to a test request. 6,603 have the same
  method, target and body as a test request (mostly `GET /`); they are kept.
- Normal fields: no open-appsec field is equal to a label-1 test field. The first run found
  6.7 million, because whole-part CRS targets had given label 1 to values such as `1`, `true`
  and `/` (see step 8, ModSecurity logs).

## After this plan

Injecting attack values into fields of normal requests, selecting the header fields (option A
or B above), feature extraction and training. See the project brief and the research report.
