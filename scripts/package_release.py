"""Package the host release binary with its documentation and JSON schemas."""
import hashlib
import platform
import subprocess
import zipfile
from pathlib import Path


def main():
    root = Path(__file__).resolve().parents[1]
    os_name = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"arm64": "aarch64", "amd64": "x86_64"}.get(machine, machine)
    suffix = ".exe" if os_name == "windows" else ""
    binary = root / "target" / "release" / ("duckdb-forensics" + suffix)
    version = subprocess.check_output([binary, "--version"], text=True).strip().split()[-1]
    release = root / "target" / "dist"
    release.mkdir(parents=True, exist_ok=True)
    name = f"duckdb-forensics-v{version}-{os_name}-{arch}"
    path = release / (name + ".zip")
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as package:
        package.write(binary, f"{name}/{binary.name}")
        for file in ["LICENSE", "README.md", "README.zh-CN.md", "FORMAT_NOTES.md", "CHANGELOG.md"]:
            package.write(root / file, f"{name}/{file}")
        for file in ["CONTRIBUTING.md", "scripts/recovery_demo.py", "docs/assets/mark.svg", "docs/assets/demo.gif"]:
            package.write(root / file, f"{name}/{file}")
        for schema in sorted((root / "schemas").glob("*.schema.json")):
            package.write(schema, f"{name}/schemas/{schema.name}")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    path.with_suffix(".zip.sha256").write_text(f"{digest}  {path.name}\n", encoding="ascii")
    print(path, digest)


if __name__ == "__main__":
    main()
