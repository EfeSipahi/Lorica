# Attack values: review notes (step 7)

This file records the hand review of the six attack-value sources (step 7 of the
[plan](data-preparation-plan.md)) and the rules that came from it. The rules are in
`scripts/convert_attack_values.py`. A value that must not be used yet keeps its record, gets
`label: null` and gets `meta.excluded_reason`. A value that stays in the data but needs care
gets a marker in `meta.flags`.

Counts are from the manifests in `data/processed/common/<source>-v1/` and
`data/processed/common/attack-values-v1/`.

## Method

- For each source and type, we read a random sample of values, and the first and last lines of
  each list file.
- We looked for values that are not attacks: comments, headings, templates, single characters,
  names, file paths.
- Each finding became a rule for a file, a section or a pattern. We did not edit single values
  by hand, so a rerun gives the same result.

## Decoding

| Source | Decoding of `value` |
|---|---|
| open-appsec malicious, modsec-learn | Unwrap `p=`, then form-decode one time (`+` is a space). The original text is in `meta.raw` |
| SecLists, PayloadsAllTheThings (line lists) | Percent-decode one time (`+` stays). These lists are made to be pasted into a URL. The original line is in `meta.raw` when decoding changed it |
| HttpParams, GoTestWAF, big-list-of-naughty-strings | No decoding. They hold plain strings |

A payload that is encoded two times on purpose (`%2527`) keeps its second layer (`%27`).

## Rules for all sources

| Rule | Result | Why |
|---|---|---|
| Empty line | Skipped and counted | An empty value cannot hold an attack |
| Comment line: one or more `#`, a space, then text with no payload characters (`<>'=;\|&$` and others) | Skipped and counted | Headings in SecLists and PayloadsAllTheThings. Lines such as `#<script>` are payloads and stay |
| Label-1 value with 2 characters or fewer after strip (`A`, `ls`, `0.9`) | `label: null`, reason "too short to carry an attack on its own" | Such values are also normal input |
| Label-1 value with an unfilled `{file}` placeholder (any case) | `label: null`, reason "template with an unfilled {file} placeholder" | A template is not a payload. 247 in HttpParams, 1,799 in PayloadsAllTheThings |
| Path-traversal value that is a plain file path with no `..` (`/etc/passwd`, `C:\boot.ini`) | Stays label 1, flag `bare-path` | A file path is an attack only in a parameter that takes a file name. Training can leave these out. 15,473 values after the merge |

## Source rules

### open-appsec malicious

- Each payload is in the data two times: `GET /?p=…` and a POST body `p=…`. All 36,962 pairs
  have the same value, so one value per pair is kept.
- Type from the file name: cmdexe and shellshock give `cmdi`, traversal gives
  `path-traversal`, and log4shell, sqli, xss and xxe keep their names.

### modsec-learn

- All values are SQL injection.

### HttpParams

- Only the 11,763 `anom` rows are kept. The 19,304 `norm` rows are dropped, because they were
  copied from CSIC, which is a test set.

### GoTestWAF

- `\'` is replaced by `'` in three YAML files (`owasp-api/rest.yml`, `owasp-api/soap.yml`,
  `owasp/xss-scripting.yml`), so that strict YAML parsing works. The manifest counts the
  3 replacements.
- `false-pos` texts get label 0 (47 values).
- `RawRequest` bodies: the value after `=` is form-decoded.
- Some payloads are padded to 8–128 KB on purpose, to test WAF body limits. They are kept.
  They are the longest attack values (maximum 131,125 characters). Training can cut or skip
  them.
- Scanner `User-Agent` strings get type `other`.

### SecLists

| File or section | Decision |
|---|---|
| `big-list-of-naughty-strings.txt` | Label per section (table below) |
| `fuzz-Bo0oM.txt` | `null`: file paths that scanners probe (forced browsing). They do not carry an injection in a parameter value |
| `JSON.Fuzzing.txt` | `null`: JSON structure probes, not attacks |
| `Metacharacters.fuzzdb.txt` | `null`: single characters and numbers |
| `XML-FUZZ.txt`, lines after `## Element and Attrib Values` | `null`: fuzz values for XML elements and attributes, mostly not attacks |
| `Databases/SQLi/NoSQL.txt` | `nosqli` |
| Other `Databases/` files, `login_bypass.txt` | `sqli` |
| `LFI/` | `path-traversal` |
| `XSS/`, `URI-XSS.fuzzdb.txt`, `HTML5sec-Injections-Jhaddix.txt` | `xss` |
| `command-injection-commix.txt` | `cmdi` |
| `UnixAttacks.fuzzdb.txt`, `Windows-Attacks.fuzzdb.txt`, `FormatString-Jhaddix.txt` | `other` |
| `LDAP.Fuzzing.txt` | `ldapi` |
| `template-engines-*.txt` | `ssti` |
| `SSI-Injection-Jhaddix.txt` | `ssi` |
| `XML-FUZZ.txt`, `XXE-Fuzzing.txt` | `xxe` |

big-list-of-naughty-strings, per section:

| Label | Sections |
|---|---|
| 0 (benign) | Reserved Strings, Numeric Strings, Unicode sections, Two-Byte Characters, Emoji, Right-To-Left Strings, Zalgo Text, MSDOS/Windows Special Filenames, Scunthorpe Problem, Human injection, Is this a comment?, and similar text sections |
| 1 | Script Injection (`xss`), SQL Injection (`sqli`), Server Code Injection and Command Injection (Ruby) (`cmdi`), XXE Injection (`xxe`), File Inclusion (`path-traversal`), Known CVEs and Vulnerabilities (`cmdi`) |
| `null` | Special Characters, Quotation Marks (same characters as injection probes), Unwanted Interpolation, IRC specific strings, Terminal escape codes, iOS Vulnerabilities, LLM prompt injection (out of scope) |

A line in an attack section must show an attack sign (`<`, `>`, `javascript:`, `alert`, an
event handler, or a character such as `'"$();|&`). If it does not, it gets `null` with the
reason "in an attack section, but no attack characters".

### PayloadsAllTheThings

- Only the `Intruder/` and `Intruders/` lists are read. The `.md` files mix payloads with
  shell commands, code and prose.
- Type from the folder name.
- These lists get `null`: `LDAP_attributes.txt` (attribute names),
  `jsonp_endpoint.txt` (endpoint URLs), `php-filter-iconv.txt` (parts of filter chains), and
  the two event handler lists (names alone).

## Merge (step 6)

- 119,790 distinct values; 4 values are left out because one source labels them 0 and
  another labels them 1: `null`, `NULL`, `TRUE`, `FALSE`. They are weak values with no attack
  text.
- After the merge: 112,730 values with label 1, 246 with label 0, 6,810 with `null`.
- Types (label 1): path-traversal 44,800, sqli 32,669, xss 24,465, cmdi 9,624,
  other 362, open-redirect 297, ssti 144, xxe 139, log4shell 110, ssi 75, nosqli 27,
  ldapi 11, crlf 7.
- Length of label-1 values: median 56, 95th percentile 203, maximum 131,125 characters.
- Path traversal is 40% of all attack values. Type balance is a training decision.

## Overlap with the test sets (step 9)

1,723 values are also field values in a test set, and `scripts/check_overlap.py` removes
them. Most are in ModSec-WP (1,467). Training uses
`data/processed/common/overlap-v1/attack-values.jsonl`: 118,063 values, 111,349 of them with
label 1. The [plan](data-preparation-plan.md#step-9-overlap-check) has the table.

## Open points

- `bare-path` values: use them only in parameters that take a file name, or leave them out.
- The padded GoTestWAF payloads: cut, keep or leave out.
- Rare types (crlf 7, ldapi 11, nosqli 27) are too small for a per-type result. Report them
  together as `other` or name the small count in the report.
