#!/usr/bin/env python3
"""Write the file that installed applications read to find a newer version.

update_manifest.py <folder of installers and signatures> <version> <address of the files>
"""
import json
import pathlib
import sys

# Tauri asks for "{system}-{processor}-{installer}".
FILES = {
    "windows-x86_64-nsis": "*_x64-setup.exe",
    "darwin-aarch64-app": "*.app.tar.gz",
    "linux-x86_64-appimage": "*_amd64.AppImage",
    "linux-x86_64-deb": "*_amd64.deb",
}


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    folder, version, address = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3].rstrip("/")
    platforms = {}
    for platform, pattern in FILES.items():
        found = list(folder.glob(pattern))
        if len(found) != 1:
            sys.exit(f"{platform}: expected one {pattern}, found {len(found)}")
        signature = folder / f"{found[0].name}.sig"
        platforms[platform] = {
            "url": f"{address}/{found[0].name}",
            "signature": signature.read_text(encoding="utf-8").strip(),
        }
    manifest = json.dumps({"version": version, "platforms": platforms}, indent=2)
    (folder / "latest.json").write_text(manifest + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
