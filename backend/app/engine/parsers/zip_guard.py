import os
import zipfile
import hashlib
from typing import Tuple, Dict, Any, List
from backend.app.core.config import settings
from backend.app.core.logging import logger

class SecurityArchiveException(Exception):
    pass

class ZipGuard:
    @staticmethod
    def calculate_hashes(file_path: str) -> Tuple[str, str]:
        sha256 = hashlib.sha256()
        md5 = hashlib.md5()
        with open(file_path, "rb") as f:
            while chunk := f.read(65536):
                sha256.update(chunk)
                md5.update(chunk)
        return sha256.hexdigest(), md5.hexdigest()

    @staticmethod
    def validate_and_inspect_apk(file_path: str) -> Dict[str, Any]:
        """
        Validates magic bytes, checks for Zip Slip, Zip Bomb, and returns metadata.
        """
        file_size = os.path.getsize(file_path)
        max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
        if file_size > max_bytes:
            raise SecurityArchiveException(f"File size ({file_size} bytes) exceeds limit ({max_bytes} bytes)")

        # Verify Zip Magic Bytes
        with open(file_path, "rb") as f:
            magic = f.read(4)
            if magic != b"PK\x03\x04":
                raise SecurityArchiveException("Invalid file signature. File is not a valid ZIP/APK archive.")

        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                total_uncompressed = 0
                file_count = 0
                namelist = zf.namelist()
                
                for info in zf.infolist():
                    file_count += 1
                    total_uncompressed += info.file_size
                    
                    # Zip Slip Protection: Path traversal check
                    target_name = info.filename
                    if target_name.startswith("/") or target_name.startswith("\\") or ".." in target_name.split("/"):
                        raise SecurityArchiveException(f"Zip Slip attack detected in member: {target_name}")

                # Zip Bomb Protection
                if file_size > 0:
                    ratio = total_uncompressed / file_size
                    if ratio > settings.MAX_UNCOMPRESSED_RATIO and total_uncompressed > 50 * 1024 * 1024:
                        raise SecurityArchiveException(
                            f"Zip Bomb detected! Compression ratio {ratio:.1f} exceeds threshold {settings.MAX_UNCOMPRESSED_RATIO}"
                        )
                
                if total_uncompressed > settings.MAX_UNCOMPRESSED_BYTES:
                    raise SecurityArchiveException(
                        f"Uncompressed archive size ({total_uncompressed} bytes) exceeds safety limit"
                    )

                has_manifest = "AndroidManifest.xml" in namelist
                dex_files = [name for name in namelist if name.endswith(".dex")]

                return {
                    "file_size": file_size,
                    "total_uncompressed": total_uncompressed,
                    "total_files": file_count,
                    "has_manifest": has_manifest,
                    "dex_files": dex_files,
                }
        except zipfile.BadZipFile as e:
            raise SecurityArchiveException(f"Corrupted or malformed ZIP archive: {str(e)}")

    @staticmethod
    def safe_extract(file_path: str, destination_dir: str, members: List[str] = None) -> None:
        """
        Extracts files safely ensuring no path traversal occurs.
        """
        os.makedirs(destination_dir, exist_ok=True)
        dest_abs = os.path.abspath(destination_dir)

        with zipfile.ZipFile(file_path, "r") as zf:
            target_members = [zf.getinfo(m) for m in members] if members else zf.infolist()
            for member in target_members:
                target_path = os.path.abspath(os.path.join(dest_abs, member.filename))
                # Enforce commonpath confinement
                if os.path.commonpath([dest_abs, target_path]) != dest_abs:
                    raise SecurityArchiveException(f"Attempted directory traversal in {member.filename}")
                zf.extract(member, dest_abs)
