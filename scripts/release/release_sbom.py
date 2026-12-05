"""Bind the CycloneDX inventory to the intended release and exact source."""
import argparse
import json
from pathlib import Path
import re

MODULE = "github.com/B-A-M-N/ocliv"
SOURCE = "https://" + MODULE
SPEC = "1.6"
RELEASE_TAG = re.compile(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
COMMIT = re.compile(r"[a-f0-9]{40}")


def source_url(commit):
    return f"{SOURCE}/tree/{commit}"


def validate_bom(bom, version, commit):
    if (bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != SPEC
            or type(bom.get("version")) is not int or bom["version"] < 1
            or not COMMIT.fullmatch(commit)
            or not (version == commit or RELEASE_TAG.fullmatch(version))):
        raise ValueError("invalid CycloneDX release metadata")
    root = bom.get("metadata", {}).get("component", {})
    expected_ref = f"pkg:golang/{MODULE}@{version}?type=module"
    source_ref = {"type": "vcs", "url": source_url(commit)}
    if (root.get("type") != "application" or root.get("name") != MODULE
            or root.get("version") != version or root.get("bom-ref") != expected_ref
            or root.get("purl") != expected_ref or source_ref not in root.get("externalReferences", [])):
        raise ValueError("missing or incorrect SBOM root version and source identity")

    refs = {expected_ref}
    modules = set()
    for item in bom.get("components", []):
        name, component_version = item.get("name"), item.get("version")
        ref = item.get("bom-ref")
        if (not isinstance(name, str) or not name or not isinstance(component_version, str)
                or not component_version or not isinstance(ref, str) or not ref or ref in refs
                or (name, component_version) in modules
                or ref != f"pkg:golang/{name}@{component_version}?type=module"
                or not item.get("purl", "").startswith(f"pkg:golang/{name}@{component_version}?")):
            raise ValueError("invalid or duplicate SBOM dependency component")
        refs.add(ref)
        modules.add((name, component_version))
    if not modules:
        raise ValueError("SBOM dependency inventory is empty")

    graph = {}
    for node in bom.get("dependencies", []):
        ref, children = node.get("ref"), node.get("dependsOn", [])
        if (not isinstance(ref, str) or ref not in refs or ref in graph or not isinstance(children, list)
                or any(not isinstance(child, str) or child not in refs or child == ref for child in children)
                or len(children) != len(set(children))):
            raise ValueError("invalid or duplicate SBOM dependency relationship")
        graph[ref] = children
    if graph.keys() != refs:
        raise ValueError("SBOM is missing dependency graph entries")
    pending = [expected_ref]
    reachable = set()
    while pending:
        ref = pending.pop()
        if ref not in reachable:
            reachable.add(ref)
            pending.extend(graph[ref])
    if reachable != refs:
        raise ValueError("SBOM dependency graph contains disconnected components")
    return modules


def bind_bom(bom, version, commit):
    root = bom["metadata"]["component"]
    if root["name"] != MODULE:
        raise ValueError("unexpected SBOM root module")
    previous = root["bom-ref"]
    current = f"pkg:golang/{MODULE}@{version}?type=module"
    root.update(version=version, purl=current, **{"bom-ref": current})
    refs = root.get("externalReferences", [])
    root["externalReferences"] = [ref for ref in refs if ref.get("type") != "vcs"]
    root["externalReferences"].append({"type": "vcs", "url": source_url(commit)})
    for node in bom["dependencies"]:
        if node["ref"] == previous:
            node["ref"] = current
        if "dependsOn" in node:
            node["dependsOn"] = [current if ref == previous else ref for ref in node["dependsOn"]]
    return validate_bom(bom, version, commit)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sbom", type=Path)
    parser.add_argument("version")
    parser.add_argument("commit")
    parser.add_argument("build_info", type=Path, nargs="+")
    args = parser.parse_args()
    bom = json.loads(args.sbom.read_text())
    modules = bind_bom(bom, args.version, args.commit)
    for info in args.build_info:
        lines = [line.split("\t") for line in info.read_text().splitlines() if line.startswith("\tdep\t")]
        compiled = {(row[2], row[3]) for row in lines}
        if not compiled or compiled - modules:
            raise ValueError(f"SBOM does not cover the compiled Go dependencies in {info.name}")
    args.sbom.write_text(json.dumps(bom, indent=2) + "\n")


if __name__ == "__main__":
    main()
