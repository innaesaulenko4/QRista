"""Prepare reviewable local APK and source artifacts without modifying the original project."""
import hashlib
import json
import shutil
import zipfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
outputs = root.parent / "outputs" / "QRista"
outputs.mkdir(parents=True, exist_ok=True)
apk = root / "app/build/outputs/apk/demo/app-demo.apk"
if not apk.is_file():
    raise SystemExit("Build the demo APK before packaging.")
secret_lines = (root / "secrets.properties").read_text(encoding="utf-8-sig").splitlines()
secret = next(line.split("=", 1)[1].strip() for line in secret_lines if line.startswith("YANDEX_API_KEY="))
excluded_names = {"local.properties", "secrets.properties"}
excluded_parts = {".gradle", "build", ".git", ".idea", "__pycache__"}

def source_files(folder):
    return sorted(p for p in folder.rglob("*") if p.is_file()
                  and not (set(p.relative_to(folder).parts) & excluded_parts)
                  and p.name not in excluded_names
                  and p.suffix not in {".keystore", ".jks", ".pyc"})

files = source_files(root)
for file in files:
    data = file.read_bytes()
    if secret.encode() in data or secret.encode("utf-16le") in data:
        raise SystemExit("Credential found in a distributable source file; packaging stopped.")
with zipfile.ZipFile(apk) as archive:
    for name in archive.namelist():
        data = archive.read(name)
        if secret.encode() in data or secret.encode("utf-16le") in data:
            raise SystemExit("Plaintext credential found in APK; packaging stopped.")

apk_out = outputs / "QRista.apk"
shutil.copy2(apk, apk_out)
source_out = outputs / "QRista-source.zip"
with zipfile.ZipFile(source_out, "w", zipfile.ZIP_DEFLATED) as archive:
    for file in files:
        archive.write(file, "QRista/" + file.relative_to(root).as_posix())
print(json.dumps({"apk": str(apk_out), "apk_bytes": apk_out.stat().st_size,
                  "sha256": hashlib.sha256(apk_out.read_bytes()).hexdigest(),
                  "source_archive": str(source_out), "source_files": len(files)}, ensure_ascii=False))

