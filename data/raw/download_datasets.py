#!/usr/bin/env python3
"""
Downloads datasets for the per-value HTTP model into data/raw/.

Safe to rerun:
- Completed downloads are skipped using MD5 checksums.
- Interrupted downloads can resume.
- Git repositories are sparse-cloned to retain only requested files.

DATASETS.md next to this file documents each dataset.
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
import time
import urllib.request
import urllib.error
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent
FAILED: list[str] = []


# ---------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------

def md5_file(path: Path) -> str:
    digest = hashlib.md5()

    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def is_complete(path: Path, expected_md5: str) -> bool:
    return path.exists() and md5_file(path) == expected_md5


def format_size(size: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]

    for unit in units:
        if size < 1024 or unit == units[-1]:
            return f"{size:.2f} {unit}"
        size /= 1024

    return f"{size:.2f} TB"


# ---------------------------------------------------------------------
# Downloads
# ---------------------------------------------------------------------

def download_file(url: str, destination: Path) -> None:
    """
    Download a file, resuming if a partial file exists.

    If the server doesn't support HTTP Range requests, the download
    restarts from the beginning.
    """

    destination.parent.mkdir(parents=True, exist_ok=True)

    existing_size = destination.stat().st_size if destination.exists() else 0

    headers = {
        "User-Agent": "Lorica-Dataset-Downloader/1.0"
    }

    if existing_size:
        headers["Range"] = f"bytes={existing_size}-"

    request = urllib.request.Request(url, headers=headers)

    try:
        response = urllib.request.urlopen(request, timeout=60)

    except urllib.error.HTTPError as e:
        # A server may reject a Range request if the partial file
        # already contains the entire file. Restart in that case.
        if e.code == 416 and existing_size:
            destination.unlink(missing_ok=True)
            download_file(url, destination)
            return

        raise

    with response:
        status = response.status

        # 206 = Partial Content, so append.
        # 200 = server ignored Range, so overwrite.
        mode = "ab" if status == 206 and existing_size else "wb"

        if mode == "wb":
            existing_size = 0

        total = response.headers.get("Content-Length")
        total = int(total) + existing_size if total else None

        downloaded = existing_size

        with destination.open(mode) as f:
            while True:
                chunk = response.read(1024 * 1024)

                if not chunk:
                    break

                f.write(chunk)
                downloaded += len(chunk)

                if total:
                    percent = downloaded / total * 100
                    print(
                        f"\r  {format_size(downloaded)} / "
                        f"{format_size(total)} ({percent:.1f}%)",
                        end="",
                        flush=True,
                    )
                else:
                    print(
                        f"\r  Downloaded {format_size(downloaded)}",
                        end="",
                        flush=True,
                    )

    print()


def fetch(directory: str, filename: str, url: str, expected_md5: str) -> bool:
    """Download and verify a file."""

    destination = ROOT / directory / filename

    destination.parent.mkdir(parents=True, exist_ok=True)

    print(f"== {directory}/{filename}")

    if is_complete(destination, expected_md5):
        print("already complete")
        return True

    try:
        download_file(url, destination)

        actual_md5 = md5_file(destination)

        if actual_md5 == expected_md5:
            print("MD5 OK")
            return True

        print(f"MD5 mismatch!")
        print(f"  Expected: {expected_md5}")
        print(f"  Actual:   {actual_md5}")

        # A complete but invalid file shouldn't be resumed.
        destination.unlink(missing_ok=True)

    except Exception as e:
        print(f"Download failed: {e}")

    FAILED.append(
        f"{directory}/{filename} "
        "(run again to retry)"
    )

    return False


# ---------------------------------------------------------------------
# Sparse Git cloning
# ---------------------------------------------------------------------

def clone(
    directory: str,
    repo_url: str,
    prefix: str,
    *patterns: str,
) -> bool:
    """
    Sparse-clone a Git repository and retain only matching files.

    Uses:
        git clone --depth 1 --filter=blob:none --no-checkout
        git sparse-checkout set --no-cone
        git checkout
    """

    destination = ROOT / directory
    temporary = ROOT / f"{directory}.part"

    print(f"== {directory}")

    if destination.exists():
        print("already exists, skipping (delete the folder to download again)")
        return True

    # Clean up leftovers from a previous failed attempt.
    if temporary.exists():
        shutil.rmtree(temporary, ignore_errors=True)

    try:
        subprocess.run(
            [
                "git",
                "clone",
                "-q",
                "--depth",
                "1",
                "--filter=blob:none",
                "--no-checkout",
                repo_url,
                str(temporary),
            ],
            check=True,
        )

        subprocess.run(
            [
                "git",
                "-C",
                str(temporary),
                "sparse-checkout",
                "set",
                "--no-cone",
                *patterns,
            ],
            check=True,
        )

        subprocess.run(
            ["git", "-C", str(temporary), "checkout", "-q"],
            check=True,
        )

        source = temporary / prefix if prefix else temporary

        if not source.exists():
            raise FileNotFoundError(
                f"Sparse checkout prefix doesn't exist: {source}"
            )

        destination.mkdir(parents=True, exist_ok=True)

        # Move the selected contents into the destination.
        for item in source.iterdir():
            if item.name == ".git":
                continue

            shutil.move(str(item), str(destination / item.name))

        # Retain the repository's root LICENSE if present.
        license_file = temporary / "LICENSE"

        if license_file.exists():
            shutil.move(
                str(license_file),
                str(destination / "LICENSE"),
            )

        shutil.rmtree(temporary, ignore_errors=True)

        return True

    except Exception as e:
        print(f"Clone failed: {e}")

        shutil.rmtree(temporary, ignore_errors=True)
        shutil.rmtree(destination, ignore_errors=True)

        FAILED.append(directory)

        return False


# ---------------------------------------------------------------------
# Dataset definitions
# ---------------------------------------------------------------------

def download_datasets() -> None:

    print(f"Started: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print()

    # -------------------------------------------------------------
    # Attack strings
    # -------------------------------------------------------------

    fetch(
        "open-appsec",
        "malicious.zip",
        "https://downloads.openappsec.io/waf-comparison-project/malicious.zip",
        "9fa7acec948a2b5c9f728d6fa06f8cad",
    )

    clone(
        "httpparams",
        "https://github.com/Morzeux/HttpParamsDataset.git",
        "",
        "/payload_full.csv",
        "/LICENSE",
    )

    clone(
        "gotestwaf",
        "https://github.com/wallarm/gotestwaf.git",
        "testcases",
        "/testcases/",
        "/LICENSE",
    )

    payload_categories = [
        "Client Side Path Traversal",
        "Command Injection",
        "CRLF Injection",
        "CSS Injection",
        "CSV Injection",
        "CVE Exploits",
        "Directory Traversal",
        "DOM Clobbering",
        "Encoding Transformations",
        "File Inclusion",
        "GraphQL Injection",
        "HTTP Parameter Pollution",
        "Insecure Deserialization",
        "LaTeX Injection",
        "LDAP Injection",
        "NoSQL Injection",
        "Open Redirect",
        "ORM Leak",
        "Prototype Pollution",
        "SAML Injection",
        "Server Side Include Injection",
        "Server Side Request Forgery",
        "Server Side Template Injection",
        "SQL Injection",
        "XPATH Injection",
        "XSLT Injection",
        "XSS Injection",
        "XXE Injection",
    ]

    payload_patterns = []

    for category in payload_categories:
        payload_patterns.extend([
            f"/{category}/*.md",
            f"/{category}/Intruder*/",
        ])

    clone(
        "payloadsallthethings",
        "https://github.com/swisskyrepo/PayloadsAllTheThings.git",
        "",
        *payload_patterns,
        "/LICENSE",
    )

    clone(
        "seclists",
        "https://github.com/danielmiessler/SecLists.git",
        "Fuzzing",
        "/Fuzzing/Databases/",
        "!/Fuzzing/Databases/OracleDB-SID.txt",
        "/Fuzzing/LFI/",
        "/Fuzzing/XSS/Polyglots/",
        "/Fuzzing/XSS/robot-friendly/",
        "/Fuzzing/big-list-of-naughty-strings.txt",
        "/Fuzzing/command-injection-commix.txt",
        "/Fuzzing/FormatString-Jhaddix.txt",
        "/Fuzzing/fuzz-Bo0oM.txt",
        "/Fuzzing/HTML5sec-Injections-Jhaddix.txt",
        "/Fuzzing/JSON.Fuzzing.txt",
        "/Fuzzing/LDAP.Fuzzing.txt",
        "/Fuzzing/login_bypass.txt",
        "/Fuzzing/Metacharacters.fuzzdb.txt",
        "/Fuzzing/SSI-Injection-Jhaddix.txt",
        "/Fuzzing/template-engines-expression.txt",
        "/Fuzzing/template-engines-identification.txt",
        "/Fuzzing/UnixAttacks.fuzzdb.txt",
        "/Fuzzing/URI-XSS.fuzzdb.txt",
        "/Fuzzing/Windows-Attacks.fuzzdb.txt",
        "/Fuzzing/XML-FUZZ.txt",
        "/Fuzzing/XXE-Fuzzing.txt",
        "!README.md",
        "/LICENSE",
    )

    clone(
        "fwaf",
        "https://github.com/faizann24/Fwaf-Machine-Learning-driven-Web-Application-Firewall.git",
        "",
        "/goodqueries.txt",
        "/badqueries.txt",
    )

    clone(
        "modsec-learn-dataset",
        "https://github.com/pralab/modsec-learn-dataset.git",
        "malicious",
        "/malicious/sqli_kaggle/sqli_parsed.json",
        "/malicious/sqlmap/sqli_parsed.json",
    )

    # -------------------------------------------------------------
    # Test sets
    # -------------------------------------------------------------

    print("== owasp")

    owasp_dir = ROOT / "owasp"

    if owasp_dir.exists():
        print("already exists, skipping")
    else:
        if fetch(
            ".",
            "owasp.zip",
            "https://zenodo.org/api/records/17178461/files/owasp.zip/content",
            "95b7a8237abc163d8ca31e49f7318efd",
        ):
            try:
                with zipfile.ZipFile(ROOT / "owasp.zip") as archive:
                    archive.extractall(owasp_dir)

                (ROOT / "owasp.zip").unlink(missing_ok=True)

            except Exception as e:
                print(f"OWASP extraction failed: {e}")
                FAILED.append("owasp")

    fetch(
        "sr-bh-2020",
        "data_capec_multilabel.csv",
        "https://dataverse.harvard.edu/api/access/datafile/6319496",
        "173ec515308bdce5aec19cfd5b792596",
    )

    fetch(
        "sr-bh-2020",
        "mislabeled_indexes.csv",
        "https://raw.githubusercontent.com/mattebit/x-wad/main/experiments/srbh2020/mislabeled_indexes.csv",
        "974262238819ac6e4764cc7491319325",
    )

    clone(
        "csic-2010",
        "https://github.com/msudol/Web-Application-Attack-Datasets.git",
        "OriginalDataSets/csic_2010",
        "/OriginalDataSets/csic_2010/*.txt",
    )

    clone(
        "ecml-pkdd-2007",
        "https://github.com/msudol/Web-Application-Attack-Datasets.git",
        "OriginalDataSets/ecml_pkdd",
        "/OriginalDataSets/ecml_pkdd/learning_dataset_xml.zip",
    )

    fetch(
        "modsec-wp",
        "combined_final_dataset_augmented.xlsx",
        "https://zenodo.org/api/records/21872151/files/combined_final_dataset_augmented.xlsx/content",
        "6d02547829e0b460ef6473d5603a84db",
    )

    clone(
        "atrdf",
        "https://github.com/ArielCyber/Cisco_Ariel_Uni_API_security_challenge.git",
        "Datasets",
        "/Datasets/*.7z",
    )

    # -------------------------------------------------------------
    # Normal examples for training (largest file, last)
    # -------------------------------------------------------------

    fetch(
        "open-appsec",
        "legitimate.zip",
        "https://downloads.openappsec.io/waf-comparison-project/legitimate.zip",
        "2997f8697bdeec5cc9cb6064023b17d7",
    )


# ---------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------

def main() -> int:

    download_datasets()

    print()
    print(f"Finished: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print()

    total_size = 0

    for item in ROOT.iterdir():
        if item.is_dir() and not item.name.endswith(".part"):
            size = sum(
                f.stat().st_size
                for f in item.rglob("*")
                if f.is_file()
            )

            total_size += size

            print(f"{item.name:35} {format_size(size)}")

    print(f"\nTotal: {format_size(total_size)}")

    if not FAILED:
        print("\nAll downloads OK.")
        return 0

    print("\nFAILED (run the script again to retry):")

    for item in FAILED:
        print(f"  {item}")

    return 1


if __name__ == "__main__":
    sys.exit(main())