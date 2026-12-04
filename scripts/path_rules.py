"""Sensitive-path rule (baseline-v3, change 3): requests for files that leak secrets or server state.

Scanners ask for files that no browser asks for: version control folders, deployment and
credential files, backup copies of configuration, database dumps and server status pages. The
value model cannot find these requests, because they carry no payload.

The list comes from general knowledge of such probes (for example the OWASP Web Security
Testing Guide, "Review Old Backup and Unreferenced Files", and common scanner word lists). It was
written before the baseline-v3 test results and was not taken from any test set. The rule is
reported apart from the model: model alone, rule alone, and model OR rule.

The rule looks only at the path field (after the same extra decoding and lower case as the
model) and matches the last part of the path or a folder name.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import model_features as mf  # noqa: E402

RULE_VERSION = 1

# (name, pattern). The patterns run on the normalized path (lower case, decoded).
_SEG = r"(?:^|/)"   # start of a path segment
_END = r"(?:$|[;?#])"
PATTERNS = [
    ("dotenv", _SEG + r"\.env(?:[._~-][^/]*)?" + _END),
    ("vcs", _SEG + r"\.(?:git|svn|hg|bzr|cvs)(?:/|" + _END + ")"),
    ("git-credentials", _SEG + r"\.git-credentials" + _END),
    ("ds-store", _SEG + r"\.ds_store" + _END),
    ("htaccess", _SEG + r"\.ht(?:access|passwd)" + _END),
    ("home-dotfolders", _SEG + r"\.(?:aws|ssh|docker|kube|gnupg|azure|config/gcloud)(?:/|" + _END + ")"),
    ("home-dotfiles", _SEG + r"\.(?:npmrc|pypirc|netrc|pgpass|bash_history|zsh_history|mysql_history"
     r"|psql_history|history|s3cfg|boto|dockercfg)" + _END),
    ("ssh-keys", _SEG + r"id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?" + _END),
    ("wp-config", _SEG + r"wp-config\.php"),
    ("config-backup", _SEG + r"[^/]*\.(?:php|inc|ini|conf|cfg|config|ya?ml|json|xml|asp|aspx|jsp)"
     r"(?:\.(?:bak|old|orig|save|swp|swo|tmp|backup|dist|copy)|~)" + _END),
    ("backup-file", _SEG + r"[^/]+\.(?:bak|old|orig|swp|swo)" + _END),
    ("db-dump", _SEG + r"[^/]*\.(?:sql|sql\.gz|sql\.zip|sql\.bz2|sqlite|sqlite3|mdb)" + _END),
    ("site-archive", _SEG + r"(?:backup|backups|dump|db|database|site|www|html|htdocs|public_html)"
     r"\.(?:zip|tar|tar\.gz|tgz|rar|7z|gz)" + _END),
    ("server-status", _SEG + r"server-(?:status|info)" + _END),
    ("phpinfo", _SEG + r"php_?info\.php" + _END),
    ("web-config", _SEG + r"web\.config" + _END),
    ("ide-config", _SEG + r"(?:\.idea|\.vscode)(?:/|" + _END + ")"),
    ("sftp-config", _SEG + r"sftp-config\.json" + _END),
    ("ci-config", _SEG + r"(?:docker-compose|\.travis|\.gitlab-ci|\.circleci/config)\.ya?ml" + _END),
    ("log-file", _SEG + r"(?:error_log|error\.log|debug\.log|access\.log|access_log)" + _END),
    ("spring-actuator", _SEG + r"actuator/(?:env|heapdump|configprops|mappings|trace|httptrace"
     r"|loggers|threaddump|jolokia|beans|gateway/routes)" + _END),
    ("heapdump", _SEG + r"(?:heapdump|jolokia)(?:/|" + _END + ")"),
    ("phpunit-rce", _SEG + r"vendor/phpunit/"),
]
_COMPILED = [(name, re.compile(pattern)) for name, pattern in PATTERNS]


def match(path: str):
    """Name of the first pattern that matches the path value, or None."""
    text = mf.normalize(path)
    for name, rx in _COMPILED:
        if rx.search(text):
            return name
    return None


def request_match(fields):
    """Name of the first pattern that matches a path field of the request, or None.

    fields: [location, name, value, ...] lists, as in the field files."""
    for f in fields:
        if f[0] == "path":
            hit = match(f[2])
            if hit:
                return hit
    return None
