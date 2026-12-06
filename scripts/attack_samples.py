"""Attack samples for step B4 of docs/improvement-plan.md: deserialization, cmdi and log4shell
values that the detector must flag (label 1).

These values are inert text samples for training and checking a detector. Nothing runs them or
sends them anywhere. The rules of the generator:

- Hosts and addresses: only the reserved example domains (example.com, .net, .org; RFC 2606),
  the reserved top-level names .example, .test and .invalid (RFC 2606, RFC 6761), and the
  documentation addresses 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 (RFC 5737).
- Commands: only id, whoami, hostname, uname -a, echo <text> and sleep <n>.
- cmdi: only the syntax varies (; | || && & newline $( ) backticks ${IFS} quoting and
  encoding), around the harmless commands above. All public cmdi lists in data/raw are already
  in the attack values (see docs/model-results.md, step B4).
- log4shell: the public lookup syntax ${jndi:<proto>://<host>[:<port>]/<path>} with the
  protocols ldap, ldaps, rmi, dns, iiop, http and https, reserved hosts only, and the publicly
  documented obfuscations (${lower:j}, ${::-j}, ${env:NAME:-j}, ${date:'j'}, nested lookups).
- Deserialization: NON-FUNCTIONAL samples. They have only the surface features that a detector
  sees: the format markers (Java stream magic aced0005 as hex and base64 "rO0AB", PHP
  O:<n>:"<Class>":<k>:{...} text, Python pickle base64 "gASV" / "gAJ" and protocol-0 text, .NET
  BinaryFormatter base64 "AAEAAAD/////" and JSON "$type", Node "_$$ND_FUNC$$_"), well-known
  class names as plain text, and random filler. The Java and .NET byte streams are not valid
  streams. The pickle samples have no opcode that calls or builds an object (REDUCE, BUILD,
  INST, OBJ, NEWOBJ, NEWOBJ_EX); tests/test_step_b4.py checks this with pickletools (a static
  disassembler that runs nothing). No tool such as ysoserial or phpggc is used.

generate() reads no file, so no value comes from a test set. main() writes the B4 values file,
after the labeling rules of docs/attack-values-review.md, the removal of copies of the existing
attack values, and the removal of values that a test-set field has (exact text, or the same
skeleton: scripts/check_overlap.py scans the six test sets):

    data/processed/common/b4-attack-values-v1/
        values.jsonl          the kept values in the value format of docs/common-format.md;
                              meta.b4_type is deserialization, cmdi or log4shell (the type
                              vocabulary has no deserialization, so attack_type is "other" for
                              it), meta.split is the 80/10/10 split of build_training_set.py
        removed-values.jsonl  each removed value and the reason
        manifest.json

Use:     generate(kind, n, seed) -> [(value, form), ...]: n values with distinct skeletons
Run from the repository root:
    .venv/bin/python -I scripts/attack_samples.py [--deserialization 1500 --cmdi 5000
        --log4shell 2000] [--force]
"""

from __future__ import annotations

import argparse
import base64
import collections
import random
import string
import struct
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_training_set as bts  # noqa: E402
import check_overlap as co  # noqa: E402
import common_format as cf  # noqa: E402
import convert_attack_values as cav  # noqa: E402

KINDS = ("deserialization", "cmdi", "log4shell")
GENERATOR_VERSION = 1
OUT_DIR = cf.COMMON_DIR / "b4-attack-values-v1"
ATTACK_VALUES = cf.COMMON_DIR / "overlap-v1" / "attack-values.jsonl"
MAX_CHARS = 4096

RESERVED_DOMAINS = ("example.com", "example.net", "example.org")
RESERVED_TLDS = ("example", "test", "invalid")
DOC_NETS = ("192.0.2", "198.51.100", "203.0.113")
COMMANDS = ("id", "whoami", "hostname", "uname", "echo", "sleep")  # uname only as "uname -a"
LOWER = string.ascii_lowercase + string.digits
ALNUM = string.ascii_letters + string.digits
WORDS = ("alpha", "bravo", "delta", "kilo", "lima", "oscar", "tango", "zulu", "probe", "check",
         "marker", "canary", "token", "sample", "lorica", "test", "hello", "abc", "foo", "bar",
         "baz", "qux", "data", "value", "item", "user", "guest", "demo", "node", "cache", "name",
         "title", "color", "size", "page", "label", "note", "state", "level", "mode")


def weighted(rng: random.Random, table: dict):
    return rng.choices(list(table), weights=list(table.values()))[0]


def _label(rng, lo=3, hi=12):
    return rng.choice(string.ascii_lowercase) + "".join(
        rng.choice(LOWER) for _ in range(rng.randint(lo, hi) - 1))


def _token(rng, lo, hi, chars=ALNUM):
    return "".join(rng.choice(chars) for _ in range(rng.randint(lo, hi)))


def host(rng) -> str:
    """A reserved host name or a documentation address."""
    r = rng.random()
    if r < 0.15:
        return rng.choice(RESERVED_DOMAINS)
    if r < 0.45:
        return ".".join(_label(rng) for _ in range(rng.randint(1, 2))) + "." + \
            rng.choice(RESERVED_DOMAINS)
    if r < 0.75:
        return ".".join(_label(rng) for _ in range(rng.randint(1, 2))) + "." + \
            rng.choice(RESERVED_TLDS)
    return f"{rng.choice(DOC_NETS)}.{rng.randint(1, 254)}"


def _encode(rng, value: str) -> str:
    """Percent-encoding of the whole value, or only of the special characters."""
    if rng.random() < 0.5:
        return urllib.parse.quote(value, safe="")
    return urllib.parse.quote(value, safe=string.ascii_letters + string.digits + "-._~/ ")


# ---------------------------------------------------------------------------------------------
# cmdi: harmless commands with varied syntax

SEPARATORS = {";": 20, "|": 15, "||": 10, "&&": 12, "&": 10, "\n": 10, "%0a": 8, "\r\n": 3,
              "%0d%0a": 2, "%3b": 4, "%7c": 3, "%26": 3}
SPACES = {" ": 60, "${IFS}": 15, "$IFS$9": 8, "\t": 7, "%09": 5}
SUFFIXES = {"": 40, ";": 10, " #": 8, "#": 5, "'": 6, '"': 6, "|": 4, " &": 4, ";#": 3,
            "second": 14}


def _command(rng) -> str:
    name = weighted(rng, {"id": 20, "whoami": 20, "hostname": 10, "uname": 15, "echo": 20,
                          "sleep": 15})
    arg = {"uname": "-a", "echo": rng.choice((rng.choice(WORDS), _token(rng, 4, 12, LOWER))),
           "sleep": str(rng.randint(1, 30))}.get(name)
    if rng.random() < 0.1:
        name = rng.choice(("/usr/bin/", "/bin/")) + name
    elif rng.random() < 0.2 and len(name) > 2:  # quoting inside the name
        i = rng.randint(1, len(name) - 1)
        name = name[:i] + rng.choice(("''", '""', "\\", "$@")) + name[i:]
    if arg is None:
        return name
    if rng.random() < 0.06 and "/" not in name:
        return "{" + name + "," + arg + "}"
    return name + weighted(rng, SPACES) + arg


def _prefix(rng) -> str:
    r = rng.random()
    if r < 0.4:
        return ""
    if r < 0.6:
        base = rng.choice(WORDS)
    elif r < 0.75:
        base = str(rng.randint(0, 9999))
    elif r < 0.85:
        base = f"{rng.choice(DOC_NETS)}.{rng.randint(1, 254)}"
    elif r < 0.92:
        base = host(rng)
    else:
        base = f"{rng.choice(WORDS)}.{rng.choice(('txt', 'png', 'pdf', 'log'))}"
    return base + (rng.choice(("'", '"')) if rng.random() < 0.25 else "")


def cmdi_value(rng) -> tuple[str, str]:
    cmd = _command(rng)
    r = rng.random()
    if r < 0.6:
        sep = weighted(rng, SEPARATORS)
        core, form = sep + (" " if rng.random() < 0.3 else "") + cmd, "separator"
    elif r < 0.8:
        core, form = "$(" + cmd + ")", "substitution"
    else:
        core, form = "`" + cmd + "`", "backticks"
    suffix = weighted(rng, SUFFIXES)
    if suffix == "second":
        suffix = weighted(rng, SEPARATORS) + _command(rng)
    value = _prefix(rng) + core + suffix
    if rng.random() < 0.08:
        value, form = _encode(rng, value), form + "+encoded"
    return value, form


# ---------------------------------------------------------------------------------------------
# log4shell: the lookup syntax with reserved hosts and the documented obfuscations

PROTOCOLS = {"ldap": 35, "ldaps": 10, "rmi": 15, "dns": 15, "iiop": 5, "http": 10, "https": 10}
PORTS = (389, 636, 1389, 1099, 53, 80, 443, 8080, 8443, 1088, 9999)
UNSET_NAMES = ("NaN", "BARFOO", "ENV_NAME", "X", "a", "lorica", "foo")
LEAK_LOOKUPS = ("${env:USER}", "${env:HOSTNAME}", "${env:PATH}", "${sys:java.version}",
                "${sys:user.name}", "${sys:os.name}", "${java:version}", "${java:os}",
                "${hostName}", "${env:AWS_ACCESS_KEY_ID}", "${ctx:loginId}")
USER_AGENTS = ("Mozilla/5.0", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
               "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko)",
               "curl/8.4.0", "Wget/1.21", "okhttp/4.12.0", "Go-http-client/1.1")


def _obfuscate(rng, word: str) -> str:
    """A keyword (jndi or a protocol) with the publicly documented lookup obfuscations."""
    r = rng.random()
    if r < 0.45:
        return word
    if r < 0.55:
        return "${" + rng.choice(("lower", "upper")) + ":" + word + "}"
    out = []
    for ch in word:
        if rng.random() < 0.5:
            out.append(ch)
            continue
        k = rng.randrange(5)
        out.append(("${::-" + ch + "}", "${lower:" + ch + "}", "${upper:" + ch + "}",
                    "${env:" + rng.choice(UNSET_NAMES) + ":-" + ch + "}",
                    "${date:'" + ch + "'}")[k])
    return "".join(out)


def _url_path(rng) -> str:
    r = rng.random()
    if r < 0.25:
        return "/" + rng.choice(("a", "x", "o", "z", "obj", "ref", "callback", "test", "res"))
    if r < 0.35:
        return "/" + _token(rng, 1, 8)
    segs = [_token(rng, 3, 24) for _ in range(rng.randint(1, 6))]
    if rng.random() < 0.1:
        segs[-1] += ".class"
    return "/" + "/".join(segs)


def log4shell_expression(rng) -> str:
    proto = weighted(rng, PROTOCOLS)
    h = host(rng)
    if rng.random() < 0.2:
        h = rng.choice(LEAK_LOOKUPS) + "." + h
    port = f":{rng.choice(PORTS)}" if rng.random() < 0.4 else ""
    path = "" if proto == "dns" and rng.random() < 0.5 else _url_path(rng)
    if rng.random() < 0.1:
        path += "?" + _label(rng) + "=" + _token(rng, 2, 10)
    target = f"{_obfuscate(rng, proto) if rng.random() < 0.3 else proto}://{h}{port}{path}"
    colon = ":" if rng.random() < 0.95 else "${env:" + rng.choice(UNSET_NAMES) + ":-:}"
    return "${" + _obfuscate(rng, "jndi") + colon + target + "}"


def log4shell_value(rng) -> tuple[str, str]:
    e = log4shell_expression(rng)
    r = rng.random()
    if r < 0.45:
        value, form = e, "alone"
    elif r < 0.60:
        value, form = f"{rng.choice(USER_AGENTS)} {e}", "user-agent"
    elif r < 0.75:
        value = (f"{rng.choice(('http', 'https'))}://{host(rng)}{_url_path(rng)}"
                 f"?{rng.choice(WORDS)}={e}")
        form = "in-url"
    elif r < 0.90:
        w = rng.choice(WORDS)
        value = rng.choice((w + e, e + w, f"{w}={e}", f"{w} {e} {rng.choice(WORDS)}"))
        form = "with-text"
    else:
        value, form = e + log4shell_expression(rng), "two"
    if rng.random() < 0.1:
        value, form = _encode(rng, value), form + "+encoded"
    return value, form


# ---------------------------------------------------------------------------------------------
# Deserialization: non-functional samples with the surface features only

JAVA_CLASSES = (
    "org.apache.commons.collections.functors.InvokerTransformer",
    "org.apache.commons.collections.functors.ChainedTransformer",
    "org.apache.commons.collections.functors.ConstantTransformer",
    "org.apache.commons.collections.keyvalue.TiedMapEntry",
    "org.apache.commons.collections.map.LazyMap",
    "org.apache.commons.collections4.comparators.TransformingComparator",
    "org.apache.commons.beanutils.BeanComparator",
    "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl",
    "javax.management.BadAttributeValueExpException",
    "sun.reflect.annotation.AnnotationInvocationHandler",
    "org.springframework.beans.factory.support.AutowireUtils",
    "com.mchange.v2.c3p0.impl.PoolBackedDataSourceBase",
    "org.hibernate.engine.spi.TypedValue", "groovy.util.Expando",
    "java.util.PriorityQueue", "java.util.HashMap", "java.util.HashSet", "java.util.Hashtable",
    "java.lang.reflect.Proxy", "java.net.URL", "java.lang.Integer", "java.lang.String",
    "com.example.app.UserSession", "com.example.model.Cart", "org.example.web.Preferences")
JAVA_FIELDS = ("Ljava/lang/Object;", "Ljava/lang/String;", "Ljava/util/Map;",
               "Ljava/util/Comparator;", "[Ljava/lang/Object;", "I", "Z", "J")
PHP_CLASSES = (
    "Monolog\\Handler\\SyslogUdpHandler", "Monolog\\Handler\\BufferHandler",
    "GuzzleHttp\\Cookie\\FileCookieJar", "GuzzleHttp\\Psr7\\FnStream",
    "Illuminate\\Broadcasting\\PendingBroadcast", "Illuminate\\Bus\\Dispatcher",
    "Symfony\\Component\\Cache\\Adapter\\TagAwareAdapter", "Swift_ByteStream_TemporaryFileByteStream",
    "yii\\db\\BatchQueryResult", "Laminas\\Log\\Logger", "Requests_Utility_FilteredIterator",
    "Smarty_Internal_Template", "PHPObjectInjection", "Example", "User", "Session", "stdClass",
    "App\\Models\\Profile")
PICKLE_GLOBALS = (("os", "system"), ("posix", "system"), ("nt", "system"), ("os", "popen"),
                  ("subprocess", "Popen"), ("subprocess", "check_output"),
                  ("builtins", "eval"), ("__builtin__", "eval"), ("builtins", "getattr"),
                  ("collections", "OrderedDict"), ("datetime", "datetime"), ("__main__", "User"))
# Pickle opcodes that call or build an object. The samples never have them.
PICKLE_CALL_OPCODES = b"Rbio\x81\x92"
DOTNET_ASSEMBLIES = (
    "System, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089",
    "mscorlib, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089",
    "PresentationFramework, Version=4.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35",
    "Microsoft.PowerShell.Editor, Version=3.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35",
    "System.Data, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089")
DOTNET_CLASSES = (
    "System.Windows.Data.ObjectDataProvider", "System.Security.Claims.ClaimsIdentity",
    "System.Security.Principal.WindowsIdentity", "System.Data.DataSet",
    "System.Configuration.Install.AssemblyInstaller",
    "Microsoft.VisualStudio.Text.Formatting.TextFormattingRunProperties",
    "System.Windows.Forms.AxHost+State", "System.Collections.Generic.SortedSet`1",
    "System.UnitySerializationHolder", "System.DelegateSerializationHolder",
    "Example.Web.SessionState", "Contoso.Models.Basket")
DESER_FORMS = {"java-base64": 22, "java-hex": 8, "php": 25, "pickle": 15, "dotnet": 15,
               "node": 15}


def _filler(rng, lo, hi, forbidden=b"") -> bytes:
    raw = rng.randbytes(rng.randint(lo, hi))
    return bytes(b for b in raw if b not in forbidden) if forbidden else raw


def _b64(rng, raw: bytes) -> str:
    """Standard base64; sometimes URL-safe or with + / = percent-encoded (as in a cookie)."""
    r = rng.random()
    if r < 0.1:
        return base64.urlsafe_b64encode(raw).decode()
    text = base64.b64encode(raw).decode()
    if r < 0.2:
        return urllib.parse.quote(text, safe="")
    return text


def java_bytes(rng) -> bytes:
    """Stream magic, version, class descriptors with class names as text, random filler. Not a
    valid stream."""
    out = b"\xac\xed\x00\x05"
    for _ in range(rng.randint(1, 3)):
        name = rng.choice(JAVA_CLASSES).encode()
        out += b"\x73\x72" + struct.pack(">H", len(name)) + name + rng.randbytes(8) + b"\x02"
        fields = rng.randint(0, 3)
        out += struct.pack(">H", fields)
        for _ in range(fields):
            fname = _label(rng, 1, 10).encode()
            ftype = rng.choice(JAVA_FIELDS).encode()
            out += b"L" + struct.pack(">H", len(fname)) + fname + b"\x74" + \
                struct.pack(">H", len(ftype)) + ftype
        out += _filler(rng, 4, 120)
    return out + b"\x78\x70" + _filler(rng, 0, 400)


def _php_value(rng, depth):
    r = rng.random()
    if r < 0.4:
        s = rng.choice((rng.choice(WORDS), _token(rng, 1, 30)))
        return f's:{len(s.encode())}:"{s}";'
    if r < 0.55:
        return f"i:{rng.randint(0, 99999)};"
    if r < 0.65:
        return f"b:{rng.randint(0, 1)};"
    if r < 0.72:
        return "N;"
    if r < 0.85 or depth >= 2:
        k = rng.randint(0, 3)
        return f"a:{k}:{{" + "".join(f"i:{i};" + _php_value(rng, depth + 1) for i in range(k)) + "}"
    return php_object(rng, depth + 1)


def php_object(rng, depth=0) -> str:
    cls = rng.choice(PHP_CLASSES)
    k = rng.randint(1, 4)
    props = ""
    for _ in range(k):
        name = rng.choice((rng.choice(WORDS), _label(rng, 1, 12)))
        props += f's:{len(name)}:"{name}";' + _php_value(rng, depth)
    return f'O:{len(cls)}:"{cls}":{k}:{{{props}}}'


def pickle_bytes(rng) -> tuple[bytes, str]:
    mod, attr = (s.encode() for s in rng.choice(PICKLE_GLOBALS))
    r = rng.random()
    if r < 0.5:  # protocol 4: base64 starts with gASV
        body = (b"\x8c" + bytes([len(mod)]) + mod + b"\x94\x8c" + bytes([len(attr)]) + attr +
                b"\x94\x93\x94" + _filler(rng, 8, 300, PICKLE_CALL_OPCODES) + b".")
        return b"\x80\x04\x95" + struct.pack("<Q", len(body)) + body, "pickle-4"
    if r < 0.7:  # protocol 2: base64 starts with gAJ
        return (b"\x80\x02c" + mod + b"\n" + attr + b"\nq\x00" +
                _filler(rng, 8, 300, PICKLE_CALL_OPCODES) + b"."), "pickle-2"
    lines = [f"c{mod.decode()}", attr.decode(), "p0", "("]
    for i in range(rng.randint(1, 4)):
        lines += [rng.choice((f"S'{rng.choice(WORDS)}'", f"V{_label(rng, 2, 10)}",
                              f"I{rng.randint(0, 999)}")), f"p{i + 1}"]
    return ("\n".join(lines) + "\n.").encode(), "pickle-0"


def _lp(text: str) -> bytes:  # .NET length-prefixed string (short strings: one length byte)
    raw = text.encode()
    return bytes([len(raw)]) + raw


def dotnet_bytes(rng) -> bytes:
    """The BinaryFormatter header (base64 AAEAAAD/////), names as text, random filler. Not a
    valid stream."""
    out = b"\x00\x01\x00\x00\x00\xff\xff\xff\xff\x01\x00\x00\x00\x00\x00\x00\x00"
    out += b"\x0c\x02\x00\x00\x00" + _lp(rng.choice(DOTNET_ASSEMBLIES))
    for _ in range(rng.randint(1, 3)):
        out += b"\x05\x01\x00\x00\x00" + _lp(rng.choice(DOTNET_CLASSES)) + _filler(rng, 4, 150)
    return out + b"\x0b"


def node_text(rng) -> str:
    body = rng.choice((f"return '{rng.choice(WORDS)}'", f"return {rng.randint(0, 999)}",
                       f"console.log('{rng.choice(WORDS)}')",
                       f"var {_label(rng, 1, 6)} = '{_token(rng, 3, 12)}'; return 1"))
    func = "_$$ND_FUNC$$_function(){" + body + "}" + ("()" if rng.random() < 0.5 else "")
    if rng.random() < 0.1:
        func = "_$$ND_CC$$_function(){" + body + "}"
    pairs = [f'"{rng.choice(WORDS)}":"{_token(rng, 1, 12)}"' for _ in range(rng.randint(0, 3))]
    pairs.insert(rng.randint(0, len(pairs)), f'"{rng.choice(WORDS)}":"{func}"')
    return "{" + ",".join(pairs) + "}"


def deserialization_value(rng) -> tuple[str, str]:
    kind = weighted(rng, DESER_FORMS)
    if kind == "java-base64":
        return _b64(rng, java_bytes(rng)), kind
    if kind == "java-hex":
        h = java_bytes(rng).hex()
        return (h.upper() if rng.random() < 0.2 else h), kind
    if kind == "php":
        text = php_object(rng)
        if rng.random() < 0.25:
            text = f"a:1:{{i:0;{text}}}"
        r = rng.random()
        if r < 0.6:
            return text, "php-text"
        if r < 0.8:
            return _b64(rng, text.encode()), "php-base64"
        return _encode(rng, text), "php-encoded"
    if kind == "pickle":
        raw, form = pickle_bytes(rng)
        if form == "pickle-0" and rng.random() < 0.5:
            return (_encode(rng, raw.decode()) if rng.random() < 0.6 else raw.decode()), form
        return _b64(rng, raw), form
    if kind == "dotnet":
        if rng.random() < 0.7:
            return _b64(rng, dotnet_bytes(rng)), "dotnet-binary"
        cls = rng.choice(DOTNET_CLASSES)
        asm = rng.choice(DOTNET_ASSEMBLIES).split(",")[0]
        props = "".join(f',"{rng.choice(WORDS)}":"{_token(rng, 1, 16)}"'
                        for _ in range(rng.randint(1, 3)))
        return f'{{"$type":"{cls}, {asm}"{props}}}', "dotnet-json"
    text = node_text(rng)
    if rng.random() < 0.4:
        return _b64(rng, text.encode()), "node-base64"
    return text, "node"


MAKERS = {"deserialization": deserialization_value, "cmdi": cmdi_value,
          "log4shell": log4shell_value}


def generate(kind: str, n: int, seed: int | str = 2026) -> list[tuple[str, str]]:
    """n values of one kind with distinct skeletons (build_training_set.skeleton), in a fixed
    order: [(value, form), ...]. Values longer than MAX_CHARS are not made."""
    rng = random.Random(f"{seed}-b4-{kind}")
    out, seen = [], set()
    for _ in range(50 * n):
        if len(out) >= n:
            break
        value, form = MAKERS[kind](rng)
        if len(value) > MAX_CHARS or len(value.strip()) < 3:
            continue
        key = bts.skeleton(value)
        if key in seen:
            continue
        seen.add(key)
        out.append((value, form))
    return out


def label_issue(value: str):
    """The labeling rules of docs/attack-values-review.md: (skip reason, null reason)."""
    if value.strip() == "":
        return "empty", None
    if cav._COMMENT.fullmatch(value):
        return "comment line", None
    if len(value) > MAX_CHARS:
        return "longer than 4,096 characters", None
    return None, cav.exclusion_for(value, 1)


class SkeletonIndex:
    """For check_overlap.scan_test_sets: a test-set field value matches a new value when it has
    the same text or the same skeleton. get() returns the skeleton; exact text matches are
    counted apart."""

    def __init__(self, values):
        self.skeletons = {bts.skeleton(v) for v in values}
        self.exact = set(values)
        self.exact_hits = collections.Counter()
        lengths = [len(v) for v in values] or [0]
        self.lo, self.hi = min(lengths) // 2, 2 * max(lengths)

    def get(self, text):
        if text in self.exact:
            self.exact_hits[text] += 1
        if not self.lo <= len(text) <= self.hi:
            return None
        key = bts.skeleton(text)
        return key if key in self.skeletons else None


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--deserialization", type=int, default=1500)
    ap.add_argument("--cmdi", type=int, default=5000)
    ap.add_argument("--log4shell", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    args = ap.parse_args()
    if not ATTACK_VALUES.exists():
        sys.exit(f"missing {cf.rel(ATTACK_VALUES)}")
    out_dir = cf.prepare_output_dir(OUT_DIR, args.force)
    counts = collections.Counter()
    known = set()
    for v in cf.read_jsonl(ATTACK_VALUES):
        known.add(v["value"])
    records, removed = [], []
    for kind in KINDS:
        n = getattr(args, kind)
        made = generate(kind, n, args.seed)
        counts[f"{kind}_generated"] = len(made)
        for i, (value, form) in enumerate(made):
            skip, null = label_issue(value)
            rec = {"value_id": f"b4-samples:{kind}:{i}", "source": "b4-samples",
                   "source_file": "scripts/attack_samples.py", "value": value,
                   "label": None if null else 1,
                   "attack_type": None if null else ("other" if kind == "deserialization"
                                                     else kind),
                   "meta": {"b4_type": kind, "form": form,
                            "split": bts.split_of(bts.skeleton(value)),
                            "generator_version": GENERATOR_VERSION}}
            if skip:
                counts[f"{kind}_skipped:{skip}"] += 1
                continue
            if null:
                rec["meta"]["excluded_reason"] = null
                counts[f"{kind}_label_null"] += 1
            if value in known:
                counts[f"{kind}_removed_already_attack_value"] += 1
                removed.append(dict(rec, reason="already an attack value (overlap-v1)"))
                continue
            records.append(rec)
    print(f"{len(records):,} values; scanning the test sets", flush=True)
    index = SkeletonIndex([r["value"] for r in records])
    inputs = [ATTACK_VALUES]
    matches, *_ = co.scan_test_sets(index, inputs)
    test_table = collections.Counter()
    with cf.JsonlWriter(out_dir / "values.jsonl", cf.validate_value) as w:
        for rec in records:
            kind, value = rec["meta"]["b4_type"], rec["value"]
            m = matches.get(bts.skeleton(value))
            if m:
                exact = index.exact_hits[value] > 0
                for (src, _), _n in m.items():
                    test_table[f"{kind} -> {src}"] += 1
                counts[f"{kind}_removed_test_overlap_{'exact' if exact else 'skeleton'}"] += 1
                removed.append(dict(rec, reason="same text or skeleton as a test-set field",
                                    exact=exact, matches=[{"test_source": s, "test_label": lab,
                                                           "fields": c}
                                                          for (s, lab), c in sorted(m.items())]))
                continue
            w.write(rec)
            counts[f"{kind}_kept"] += 1
            counts[f"{kind}_kept_{rec['meta']['split']}"] += 1
            counts[f"{kind}_form:{rec['meta']['form']}"] += 1
    with cf.JsonlWriter(out_dir / "removed-values.jsonl", lambda r: None) as w:
        for rec in removed:
            w.write(rec)
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=inputs, counts=dict(sorted(counts.items())),
        decoding="none: the generator writes the values as they are",
        notes=["Inert samples made by scripts/attack_samples.py (step B4): reserved hosts and "
               "documentation addresses only; commands id, whoami, hostname, uname -a, echo, "
               "sleep only; non-functional deserialization samples (format markers, class names "
               "as text, random filler; no pickle call opcodes).",
               "Labeling rules of docs/attack-values-review.md; values that are already attack "
               "values (overlap-v1) are removed.",
               "Test overlap: a value is removed when a field of a test set (any label) has the "
               "same text or the same skeleton (check_overlap.scan_test_sets).",
               "meta.split: the keyed 80/10/10 skeleton split of build_training_set.py."],
        extra={"args": vars(args), "generator_version": GENERATOR_VERSION,
               "test_overlap_kind_to_test_source": dict(test_table.most_common())})
    print({k: v for k, v in sorted(counts.items()) if "form:" not in k})


if __name__ == "__main__":
    main()
