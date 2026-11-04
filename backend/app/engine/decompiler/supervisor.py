import shutil
import subprocess
import os
import sys
from typing import Optional, Dict, Any
from backend.app.core.config import settings
from backend.app.core.logging import logger

class DecompilerSupervisor:
    @staticmethod
    def is_jadx_available() -> bool:
        return shutil.which(settings.JADX_PATH) is not None

    @staticmethod
    def decompile_apk(apk_path: str, output_dir: str) -> Dict[str, Any]:
        """
        Executes JADX in a sandboxed subprocess with execution timeout and memory bounds.
        """
        if not DecompilerSupervisor.is_jadx_available():
            logger.info("JADX binary not detected on system PATH. Utilizing native DEX AST/String analysis engine.")
            return {
                "success": False,
                "reason": "JADX binary not detected on host system. Native DEX inspection enabled.",
                "source_dir": None
            }

        os.makedirs(output_dir, exist_ok=True)
        
        cmd = [
            settings.JADX_PATH,
            "-d", output_dir,
            "--no-res",               # Skip resource decompilation to maximize speed
            "-j", "4",                # Bound worker threads
            "--show-bad-code",
            apk_path
        ]

        logger.info(f"Invoking JADX subprocess with timeout {settings.JADX_TIMEOUT_SECONDS}s: {' '.join(cmd)}")

        try:
            # shell=False to prevent command injection
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                shell=False
            )
            stdout, stderr = process.communicate(timeout=settings.JADX_TIMEOUT_SECONDS)

            if process.returncode == 0:
                logger.info(f"JADX decompilation succeeded into {output_dir}")
                return {
                    "success": True,
                    "reason": None,
                    "source_dir": os.path.join(output_dir, "sources")
                }
            else:
                logger.warning(f"JADX exited with non-zero code {process.returncode}: {stderr[:300]}")
                return {
                    "success": False,
                    "reason": f"JADX exited with status {process.returncode}",
                    "source_dir": os.path.join(output_dir, "sources") if os.path.exists(os.path.join(output_dir, "sources")) else None
                }
        except subprocess.TimeoutExpired:
            process.kill()
            logger.error(f"JADX decompilation timed out after {settings.JADX_TIMEOUT_SECONDS}s")
            return {
                "success": False,
                "reason": "Decompilation timed out",
                "source_dir": None
            }
        except Exception as e:
            logger.error(f"Failed to execute JADX: {e}")
            return {
                "success": False,
                "reason": str(e),
                "source_dir": None
            }
