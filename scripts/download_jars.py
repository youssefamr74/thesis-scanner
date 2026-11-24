"""
Download JARs from Maven Central for the benign datasets (B1, B2).

Reads a text file with one "groupId:artifactId" per line, finds the latest
release of each library, downloads its JAR, and records it in data/manifest.csv
with its SHA-256 hash. Safe to re-run: JARs already in the manifest are skipped.

Usage (from the project root):
    python scripts/download_jars.py scripts/benign_b1.txt --set B1
    python scripts/download_jars.py scripts/benign_b2_hard_negatives.txt --set B2

Only uses the Python standard library, so no pip install is needed.
"""

import argparse
import csv
import hashlib
import re
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_REPO = "https://repo1.maven.org/maven2"
USER_AGENT = "msc-thesis-dataset-builder/0.1"
MANIFEST_COLUMNS = [
    "sha256", "set", "label", "group_id", "artifact_id", "version",
    "file", "size_bytes", "source_url", "downloaded_at",
]
# Pre-release markers: skip versions like 2.0.0-RC1, 6.0.0-M3 or 1.0-beta2.
# Checked per version part, so "3.1.0.RELEASE" is still treated as stable.
PRE_RELEASE = re.compile(r"^(alpha|beta|rc|cr|m|ea|snapshot|preview|milestone)\d*$")


def http_get(url: str, retries: int = 3) -> bytes:
    """GET a URL with a few retries. Raises HTTPError for 404 so callers can skip."""
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=60) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise
            if attempt == retries:
                raise
        except (urllib.error.URLError, TimeoutError):
            if attempt == retries:
                raise
        time.sleep(2 * attempt)
    raise RuntimeError("unreachable")


def is_stable(version: str) -> bool:
    parts = re.split(r"[.\-_]", version.lower())
    return not any(PRE_RELEASE.match(p) for p in parts)


def latest_stable_version(repo: str, group: str, artifact: str) -> str | None:
    """Read maven-metadata.xml and return the newest stable version."""
    url = f"{repo}/{group.replace('.', '/')}/{artifact}/maven-metadata.xml"
    root = ET.fromstring(http_get(url))
    release = root.findtext("versioning/release")
    if release and is_stable(release):
        return release
    # Fall back to the last stable version in the list (the list is oldest to newest)
    versions = [v.text for v in root.findall("versioning/versions/version") if v.text]
    stable = [v for v in versions if is_stable(v)]
    return stable[-1] if stable else None


def load_manifest(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def append_manifest(path: Path, row: dict) -> None:
    new_file = not path.exists()
    with path.open("a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=MANIFEST_COLUMNS)
        if new_file:
            writer.writeheader()
        writer.writerow(row)


def read_coordinates(list_file: Path) -> list[tuple[str, str]]:
    coords = []
    for line in list_file.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()  # allow comments
        if not line:
            continue
        group, artifact = line.split(":")[:2]
        coords.append((group.strip(), artifact.strip()))
    return coords


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("list_file", type=Path, help="text file with groupId:artifactId per line")
    parser.add_argument("--set", required=True, help="dataset name, e.g. B1 or B2")
    parser.add_argument("--label", default="benign", help="label written to the manifest (default: benign)")
    parser.add_argument("--out", type=Path, default=Path("data/jars"), help="root folder for JARs")
    parser.add_argument("--manifest", type=Path, default=Path("data/manifest.csv"))
    parser.add_argument("--repo", default=DEFAULT_REPO, help="Maven repository base URL")
    parser.add_argument("--delay", type=float, default=0.5, help="seconds between requests (be polite)")
    args = parser.parse_args()

    out_dir = args.out / args.set
    out_dir.mkdir(parents=True, exist_ok=True)
    args.manifest.parent.mkdir(parents=True, exist_ok=True)

    already = {(r["group_id"], r["artifact_id"]) for r in load_manifest(args.manifest) if r["set"] == args.set}
    coords = read_coordinates(args.list_file)
    ok, skipped, failed = 0, 0, []

    for i, (group, artifact) in enumerate(coords, 1):
        tag = f"[{i}/{len(coords)}] {group}:{artifact}"
        if (group, artifact) in already:
            print(f"{tag}  already downloaded, skipping")
            skipped += 1
            continue
        try:
            try:
                version = latest_stable_version(args.repo, group, artifact)
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    raise ValueError("library not found (check the groupId:artifactId)") from e
                raise
            if version is None:
                raise ValueError("no stable version found")
            url = f"{args.repo}/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.jar"
            data = http_get(url)
        except urllib.error.HTTPError as e:
            reason = "no JAR for this library (POM only?)" if e.code == 404 else f"HTTP {e.code}"
            print(f"{tag}  FAILED: {reason}")
            failed.append((group, artifact, reason))
            time.sleep(args.delay)
            continue
        except Exception as e:  # network problems, bad XML, etc.
            print(f"{tag}  FAILED: {e}")
            failed.append((group, artifact, str(e)))
            time.sleep(args.delay)
            continue

        file_path = out_dir / f"{group}__{artifact}-{version}.jar"
        file_path.write_bytes(data)
        append_manifest(args.manifest, {
            "sha256": hashlib.sha256(data).hexdigest(),
            "set": args.set,
            "label": args.label,
            "group_id": group,
            "artifact_id": artifact,
            "version": version,
            "file": file_path.as_posix(),
            "size_bytes": len(data),
            "source_url": url,
            "downloaded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        })
        print(f"{tag}  {version}  ({len(data) / 1024:.0f} KB)")
        ok += 1
        time.sleep(args.delay)

    print()
    print(f"Done. Downloaded: {ok}, already had: {skipped}, failed: {len(failed)}")
    for group, artifact, reason in failed:
        print(f"  failed: {group}:{artifact}  ({reason})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
