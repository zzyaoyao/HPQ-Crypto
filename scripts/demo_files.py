"""Generate four synthetic documents and test every HPQC suite on disk."""
import csv
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile
from PIL import Image, ImageDraw

from src.file_crypto import decrypt_file, encrypt_file, sha256_file
from src.protocol_header import Suite
from src.recipient_keys import RecipientKeys


def samples(root: Path) -> list[Path]:
    """Make a UTF-8 text, PNG, PDF and ZIP fixture."""
    text = root / "sample.txt"
    text.write_text("HPQ-Crypto | 文件恢复测试\n", encoding="utf-8")
    pic = Image.new("RGB", (480, 160), "#103454")
    draw = ImageDraw.Draw(pic)
    draw.text((30, 36), "HPQ-Crypto", fill="white", font_size=36)
    draw.text((31, 94), "Phase 3 / File round trip", fill="#81e6c7", font_size=20)
    png, pdf, archive = (root / f"sample.{ext}" for ext in ("png","pdf","zip"))
    pic.save(png)
    pic.save(pdf, "PDF")
    with ZipFile(archive, "w") as z:
        for f in (text, png, pdf):
            z.write(f, f.name)
    return [text, png, pdf, archive]


def main() -> None:
    """Leave only a unique CSV report. All sample files are disposable."""
    from uuid import uuid4
    rows = []
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        sources = samples(root)
        for suite in Suite:
            keys = RecipientKeys.generate(suite)
            pub = keys.public_bundle()
            for source in sources:
                folder = root / suite.name
                out = folder / (source.name + ".hpq")
                restored = folder / source.name
                encrypt_file(source, out, pub.to_bytes(), expected=suite, trusted_id=pub.key_id)
                decrypt_file(out, restored, keys, expected=suite)
                a, b = sha256_file(source), sha256_file(restored)
                if a != b or source.read_bytes() != restored.read_bytes():
                    raise SystemExit("File mismatch")
                n, m = source.stat().st_size, out.stat().st_size
                rows.append([suite.name, source.name, n, m, m-n, a, b, "PASS"])
                print(f"{suite.name:12} {source.name:12} +{m-n:4} B  PASS")
    report = Path("results/raw") / f"phase3_{uuid4().hex[:12]}.csv"
    report.parent.mkdir(parents=True, exist_ok=True)
    with report.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["suite","sample","input_bytes","package_bytes","extra_bytes",
                         "original_sha256","restored_sha256","byte_match"])
        writer.writerows(rows)
    print(f"{len(rows)}/20 PASS | {report}")


if __name__ == "__main__":
    main()
