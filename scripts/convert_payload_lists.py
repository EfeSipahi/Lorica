"""Convert SecLists (Fuzzing/) and PayloadsAllTheThings (Intruder files) to attack value records.

Only the files in FILES are read, each with one attack type; every other file is left out.
One payload per line. A line is skipped when it is empty, shorter than 3 or longer than
MAX_LENGTH characters, a '# ...' comment, filler (one letter repeated, as in '/AAAA...'), or
holds no character other than letters, digits and spaces (plain words such as 'admin' or
'which nc' are not attacks on their own). '{FILE}' placeholders are filled with a file name
from TARGET_FILES (rotating by line). Log4j payloads come from PayloadsAllTheThings'
Log4Shell.md: every ${...jndi...} expression in it.

commix generates thousands of variants that differ only in a random 6-letter token and in
digits; only the first payload of each such variant group is kept, and meta.group holds the
group so the split keeps a group in one split.

Files left out after hand review: Web-files.txt (ordinary web paths), php-filter-iconv.txt
(charset names), SQL-Injection (a cheat sheet with prose), XSS-With-Context-Jhaddix.txt
(payloads mixed with 'Exploit Name:' metadata lines).

Both repositories are MIT licensed (LICENSE in each). Payloads are stored as they are; some
lists hold them percent-encoded already.

Usage: python scripts/convert_payload_lists.py [--seclists data/raw/seclists-p7]
       [--patt data/raw/payloadsallthethings-p7]
"""

import argparse
import collections
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Output, value_record  # noqa: E402

NAME = 'payload-lists'
MAX_LENGTH = 4096
PLAIN = re.compile(r'^[A-Za-z0-9 ]*$')
JNDI = re.compile(r'\$\{[^\s`"]*jndi[^\s`"]*\}')
COMMENT = re.compile(r'^#\s+[A-Za-z]')
FILLER = re.compile(r'^/?([A-Za-z])\1{20,}$')
TARGET_FILES = ('etc/passwd', 'windows/win.ini', 'etc/hosts', 'boot.ini')
COMMIX_TOKEN = re.compile(r'[A-Z]{6}')
DIGITS = re.compile(r'\d+')

SQLI_SECLISTS = [
    'Databases/SQLi/Generic-SQLi.txt', 'Databases/SQLi/SQLi-Polyglots.txt',
    'Databases/SQLi/Generic-BlindSQLi.fuzzdb.txt', 'Databases/SQLi/MySQL-SQLi-Login-Bypass.fuzzdb.txt',
    'Databases/SQLi/MySQL.fuzzdb.txt', 'Databases/SQLi/sqli.auth.bypass.txt',
    'Databases/SQLi/MSSQL.fuzzdb.txt', 'Databases/SQLi/Oracle.fuzzdb.txt',
    'Databases/SQLi/quick-SQLi.txt', 'Databases/Postgres-Enumeration.fuzzdb.txt',
    'Databases/MySQL-Read-Local-Files.fuzzdb.txt', 'Databases/db2enumeration.fuzzdb.txt',
    'Databases/MSSQL-Enumeration.fuzzdb.txt', 'login_bypass.txt',
] + [f'Databases/SQLi/sqlmap-risk-classified/{r}-Risk-Payloads/{f}.txt'
     for r, fs in (('Low', ('boolean_blind', 'error_based', 'inline_query', 'stacked_queries',
                            'time_blind')),
                   ('Medium', ('stacked_queries', 'time_blind')),
                   ('High', ('boolean_blind', 'error_based', 'time_blind')))
     for f in fs]
XSS_SECLISTS = [f'XSS/robot-friendly/{f}' for f in (
    'XSS-OFJAAAH.txt', 'XSS-Fuzzing.txt', 'XSS-Bypass-Strings-BruteLogic.txt',
    'XSS-EnDe-evation.txt', 'XSS-RSNAKE.txt', 'XSS-Jhaddix.txt', 'XSS-Cheat-Sheet-PortSwigger.txt',
    'xss-without-parentheses-semi-colons-portswigger.txt', 'XSS-payloadbox.txt',
    'XSS-EnDe-xssAttacks.txt', 'XSS-EnDe-mario.txt', 'XSS-Vectors-Mario.txt', 'XSS-Somdev.txt',
    'XSS-EnDe-h4k.txt', 'XSS-BruteLogic.txt')] + [
    'XSS/Polyglots/XSS-innerht-ml.txt',
    'XSS/Polyglots/XSS-Polyglots.txt', 'XSS/Polyglots/XSS-Polyglots-Dmiessler.txt',
    'XSS/Polyglots/XSS-Polyglot-Ultimate-0xsobky.txt', 'HTML5sec-Injections-Jhaddix.txt',
    'URI-XSS.fuzzdb.txt']
FILES = (
    [('seclists', f'Fuzzing/{p}', 'sqli') for p in SQLI_SECLISTS]
    + [('seclists', 'Fuzzing/Databases/SQLi/NoSQL.txt', 'nosqli')]
    + [('seclists', f'Fuzzing/{p}', 'xss') for p in XSS_SECLISTS]
    + [('seclists', f'Fuzzing/LFI/{p}', 'path-traversal') for p in (
        'LFI-Jhaddix.txt', 'LFI-LFISuite-pathtotest.txt', 'LFI-LFISuite-pathtotest-huge.txt',
        'LFI-linux-and-windows_by-1N3@CrowdShield.txt', 'Linux/LFI-gracefulsecurity-linux.txt',
        'Windows/Windows-LFI-Payloads_by-adeadfed.txt')]
    + [('seclists', 'Fuzzing/command-injection-commix.txt', 'cmdi'),
       ('seclists', 'Fuzzing/LDAP.Fuzzing.txt', 'ldapi'),
       ('seclists', 'Fuzzing/SSI-Injection-Jhaddix.txt', 'ssi'),
       ('seclists', 'Fuzzing/XXE-Fuzzing.txt', 'xxe'),
       ('seclists', 'Fuzzing/template-engines-expression.txt', 'ssti'),
       ('seclists', 'Fuzzing/FormatString-Jhaddix.txt', 'other')]
    + [('patt', f'Command Injection/Intruder/{f}', 'cmdi')
       for f in ('command-execution-unix.txt', 'command_exec.txt')]
    + [('patt', f'Directory Traversal/Intruder/{f}', 'path-traversal')
       for f in ('deep_traversal.txt', 'directory_traversal.txt', 'dotdotpwn.txt',
                 'traversals-8-deep-exotic-encoding.txt')]
    + [('patt', f'File Inclusion/Intruders/{f}', 'path-traversal')
       for f in ('BSD-files.txt', 'JHADDIX_LFI.txt', 'LFI-FD-check.txt',
                 'LFI-WindowsFileCheck.txt', 'Linux-files.txt', 'List_Of_File_To_Include.txt',
                 'List_Of_File_To_Include_NullByteAdded.txt', 'Mac-files.txt', 'Traversal.txt',
                 'Windows-files.txt', 'dot-slash-PathTraversal_and_LFI_pairing.txt',
                 'simple-check.txt')]
    + [('patt', f'LDAP Injection/Intruder/{f}', 'ldapi')
       for f in ('LDAP_FUZZ.txt', 'LDAP_FUZZ_SMALL.txt')]
    + [('patt', f'NoSQL Injection/Intruder/{f}', 'nosqli') for f in ('MongoDB.txt', 'NoSQL.txt')]
    + [('patt', f'Open Redirect/Intruder/{f}', 'open-redirect')
       for f in ('Open-Redirect-payloads.txt', 'open_redirect_wordlist.txt', 'openredirects.txt')]
    + [('patt', f'SQL Injection/Intruder/{f}', 'sqli') for f in (
        'Auth_Bypass.txt', 'Auth_Bypass2.txt', 'FUZZDB_MSSQL-WHERE_Time.txt', 'FUZZDB_MSSQL.txt',
        'FUZZDB_MSSQL_Enumeration.txt', 'FUZZDB_MYSQL.txt', 'FUZZDB_MySQL-WHERE_Time.txt',
        'FUZZDB_MySQL_ReadLocalFiles.txt', 'FUZZDB_Oracle.txt', 'FUZZDB_Postgres_Enumeration.txt',
        'Generic_ErrorBased.txt', 'Generic_Fuzz.txt', 'Generic_TimeBased.txt',
        'Generic_UnionSelect.txt', 'SQLi_Polyglots.txt',
        'payloads-sql-blind-MSSQL-INSERT', 'payloads-sql-blind-MSSQL-WHERE',
        'payloads-sql-blind-MySQL-INSERT', 'payloads-sql-blind-MySQL-ORDER_BY',
        'payloads-sql-blind-MySQL-WHERE')]
    + [('patt', 'Server Side Template Injection/Intruder/ssti.fuzz', 'ssti'),
       ('patt', 'Server Side Include Injection/Files/ssi_esi.txt', 'ssi'),
       ('patt', 'CRLF Injection/Files/crlfinjection.txt', 'crlf')]
    + [('patt', f'XSS Injection/Intruders/{f}', 'xss') for f in (
        '0xcela_event_handlers.txt', 'BRUTELOGIC-XSS-JS.txt', 'BRUTELOGIC-XSS-STRINGS.txt',
        'IntrudersXSS.txt', 'JHADDIX_XSS.txt', 'MarioXSSVectors.txt', 'RSNAKE_XSS.txt',
        'XSSDetection.txt', 'XSS_Polyglots.txt', 'port_swigger_xss_cheatsheet_event_handlers.txt',
        'xss_alert.txt', 'xss_alert_identifiable.txt', 'xss_payloads_quick.txt',
        'xss_swf_fuzz.txt')]
    + [('patt', f'XXE Injection/Intruders/{f}', 'xxe')
       for f in ('XXE_Fuzzing.txt', 'xml-attacks.txt')]
)
LOG4SHELL = ('patt', 'CVE Exploits/Log4Shell.md', 'log4shell')


def payloads(path, regex=None):
    """(line number, payload) pairs of a list file; with regex, every match in the file."""
    with open(path, encoding='utf-8', errors='replace', newline='') as f:
        for n, line in enumerate(f, start=1):
            line = line.rstrip('\r\n')
            if regex is None:
                yield n, line
            else:
                for match in regex.findall(line):
                    yield n, match


def skip_reason(payload):
    if payload.strip() == '':
        return 'empty'
    if len(payload.strip()) < 3:
        return 'too_short'
    if len(payload) > MAX_LENGTH:
        return 'too_long'
    if COMMENT.match(payload):
        return 'comment'
    if FILLER.match(payload):
        return 'filler'
    if PLAIN.match(payload):
        return 'plain_text'
    return None


def commix_group(payload):
    return 'commix:' + DIGITS.sub('0', COMMIX_TOKEN.sub('X', payload)).lower()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--seclists', default='data/raw/seclists-p7')
    parser.add_argument('--patt', default='data/raw/payloadsallthethings-p7')
    parser.add_argument('--root', default='data/processed')
    args = parser.parse_args(argv)
    roots = dict(seclists=args.seclists, patt=args.patt)
    entries = [(s, p, t, None) for s, p, t in FILES] + [LOG4SHELL + (JNDI,)]
    paths = [os.path.join(roots[s], p) for s, p, _, _ in entries]
    missing = [p for p in paths if not os.path.exists(p)]
    if missing:
        raise FileNotFoundError(f'missing list files: {missing}')
    notes = ['SecLists and PayloadsAllTheThings, both MIT; only the files listed in FILES',
             'lines that are empty, too long or only letters/digits/spaces are skipped',
             'log4shell: ${...jndi...} expressions from PayloadsAllTheThings Log4Shell.md']
    per_file = collections.Counter()
    with Output(NAME, 'values.jsonl.gz', __file__, paths, args.root, notes) as out:
        for (source, rel, attack_type, regex), path in zip(entries, paths):
            seen, groups = set(), set()
            commix = rel.endswith('command-injection-commix.txt')
            for n, payload in payloads(path, regex):
                out.read()
                if '{FILE}' in payload:
                    payload = payload.replace('{FILE}', TARGET_FILES[n % len(TARGET_FILES)])
                reason = skip_reason(payload)
                if reason is None and payload in seen:
                    reason = 'duplicate_in_file'
                meta = dict(list_source=source)
                if reason is None and commix:
                    meta['group'] = commix_group(payload)
                    if meta['group'] in groups:
                        reason = 'commix_variant'
                    groups.add(meta['group'])
                if reason:
                    out.skip(reason)
                    continue
                seen.add(payload)
                per_file[f'{source}:{rel}'] += 1
                out.write(value_record(f'{NAME}:{source}:{rel}:{n}:{len(seen)}', NAME,
                                       f'{source}/{rel}', payload, 1, attack_type, meta=meta))
        out.extra = dict(per_file=dict(sorted(per_file.items())))


if __name__ == '__main__':
    main()
