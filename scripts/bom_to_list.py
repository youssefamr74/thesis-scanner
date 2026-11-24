"""
Build the big benign library list (B1) from the Spring Boot BOM.

The Spring Boot BOM (org.springframework.boot:spring-boot-dependencies) is the official list of
libraries that Spring Boot supports and tests together. It also imports other BOMs (Jackson,
Netty, Micrometer, ...), and this script follows those too.

Writes one "groupId:artifactId" per line, ready for download_jars.py.

Usage (from the project root):
    python scripts/bom_to_list.py
    python scripts/bom_to_list.py --version 3.5.0          # a specific Spring Boot version
    python scripts/download_jars.py scripts/benign_b1_bom.txt --set B1

Libraries listed in the B2 hard-negative list are left out, so no JAR ends up in two sets.
"""

import argparse
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

# Reuse the HTTP and version helpers from the downloader (same folder)
from download_jars import DEFAULT_REPO, http_get, latest_stable_version, read_coordinates

NS = {"m": "http://maven.apache.org/POM/4.0.0"}
PLACEHOLDER = re.compile(r"\$\{([^}]+)\}")


def fetch_pom(repo: str, group: str, artifact: str, version: str) -> ET.Element:
    url = f"{repo}/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.pom"
    return ET.fromstring(http_get(url))


def text(el: ET.Element | None, path: str) -> str | None:
    if el is None:
        return None
    found = el.find(path, NS)
    return found.text.strip() if found is not None and found.text else None


def load_properties(repo: str, pom: ET.Element, depth: int = 0) -> dict[str, str]:
    """Properties of a POM, including the ones inherited from its parent POMs."""
    props: dict[str, str] = {}
    parent = pom.find("m:parent", NS)
    if parent is not None and depth < 5:
        pg, pa, pv = text(parent, "m:groupId"), text(parent, "m:artifactId"), text(parent, "m:version")
        if pg and pa and pv:
            try:
                props.update(load_properties(repo, fetch_pom(repo, pg, pa, pv), depth + 1))
            except Exception as e:
                print(f"  (could not read parent {pg}:{pa}:{pv}: {e})")
            props["project.parent.version"] = pv
    for p in pom.findall("m:properties/*", NS):
        name = p.tag.split("}", 1)[-1]
        props[name] = (p.text or "").strip()
    group = text(pom, "m:groupId") or (text(parent, "m:groupId") if parent is not None else None)
    version = text(pom, "m:version") or (text(parent, "m:version") if parent is not None else None)
    if group:
        props["project.groupId"] = group
    if version:
        props["project.version"] = version
    return props


def resolve(value: str | None, props: dict[str, str]) -> str | None:
    """Replace ${...} placeholders, several rounds because properties can point to properties."""
    if value is None:
        return None
    for _ in range(10):
        new = PLACEHOLDER.sub(lambda m: props.get(m.group(1), m.group(0)), value)
        if new == value:
            break
        value = new
    return None if PLACEHOLDER.search(value) else value


def collect(repo: str, group: str, artifact: str, version: str,
            seen_boms: set[str], out: set[tuple[str, str]], depth: int = 0) -> None:
    key = f"{group}:{artifact}"
    if key in seen_boms or depth > 4:
        return
    seen_boms.add(key)
    print(f"{'  ' * depth}reading BOM {group}:{artifact}:{version}")

    pom = fetch_pom(repo, group, artifact, version)
    props = load_properties(repo, pom)
    before = len(out)

    for dep in pom.findall("m:dependencyManagement/m:dependencies/m:dependency", NS):
        g = resolve(text(dep, "m:groupId"), props)
        a = resolve(text(dep, "m:artifactId"), props)
        if not g or not a:
            continue
        dep_type = text(dep, "m:type") or "jar"
        scope = text(dep, "m:scope") or ""

        if dep_type == "pom" and scope == "import":
            # Another BOM: follow it
            v = resolve(text(dep, "m:version"), props)
            if v is None:
                v = latest_stable_version(repo, g, a)
            if v:
                try:
                    collect(repo, g, a, v, seen_boms, out, depth + 1)
                except Exception as e:
                    print(f"{'  ' * (depth + 1)}could not read BOM {g}:{a}:{v}: {e}")
            continue
        if dep_type != "jar" or text(dep, "m:classifier"):
            continue  # POM-only entries and extra classifier JARs (sources, tests, natives)
        out.add((g, a))

    print(f"{'  ' * depth}  +{len(out) - before} libraries (total {len(out)})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", help="Spring Boot version (default: latest stable)")
    parser.add_argument("--out", type=Path, default=Path("scripts/benign_b1_bom.txt"))
    parser.add_argument("--exclude", type=Path, nargs="*", default=[Path("scripts/benign_b2_hard_negatives.txt")],
                        help="lists whose libraries must NOT be in the output")
    parser.add_argument("--repo", default=DEFAULT_REPO)
    args = parser.parse_args()

    group, artifact = "org.springframework.boot", "spring-boot-dependencies"
    version = args.version or latest_stable_version(args.repo, group, artifact)
    if not version:
        sys.exit("Could not find a Spring Boot version")

    libraries: set[tuple[str, str]] = set()
    collect(args.repo, group, artifact, version, set(), libraries)

    excluded = set()
    for f in args.exclude:
        if f.exists():
            excluded.update(read_coordinates(f))
    kept = sorted(libraries - excluded)

    lines = [
        f"# B1 from the Spring Boot BOM {group}:{artifact}:{version} and the BOMs it imports",
        f"# {len(kept)} libraries ({len(libraries & excluded)} left out because they are in the B2 list)",
        *[f"{g}:{a}" for g, a in kept],
    ]
    args.out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print()
    print(f"Wrote {len(kept)} libraries to {args.out}")
    print(f"Next: python scripts/download_jars.py {args.out.as_posix()} --set B1")
    return 0


if __name__ == "__main__":
    sys.exit(main())