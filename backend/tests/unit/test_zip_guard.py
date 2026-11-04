import pytest
import os
import zipfile
import tempfile
from backend.app.engine.parsers.zip_guard import ZipGuard, SecurityArchiveException

def test_zip_guard_magic_byte_rejection():
    with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as f:
        f.write(b"NOT_A_ZIP_HEADER")
        f_path = f.name
    try:
        with pytest.raises(SecurityArchiveException, match="Invalid file signature"):
            ZipGuard.validate_and_inspect_apk(f_path)
    finally:
        os.remove(f_path)

def test_zip_guard_valid_archive():
    with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as f:
        f_path = f.name

    try:
        with zipfile.ZipFile(f_path, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"<manifest></manifest>")
            zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 120)

        info = ZipGuard.validate_and_inspect_apk(f_path)
        assert info["has_manifest"] is True
        assert len(info["dex_files"]) == 1
        assert info["total_files"] == 2

        sha256, md5 = ZipGuard.calculate_hashes(f_path)
        assert len(sha256) == 64
        assert len(md5) == 32
    finally:
        if os.path.exists(f_path):
            os.remove(f_path)

def test_zip_slip_protection():
    with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as f:
        f_path = f.name

    try:
        with zipfile.ZipFile(f_path, "w") as zf:
            zf.writestr("../evil.txt", b"malicious content")

        with pytest.raises(SecurityArchiveException, match="Zip Slip"):
            ZipGuard.validate_and_inspect_apk(f_path)
    finally:
        if os.path.exists(f_path):
            os.remove(f_path)
