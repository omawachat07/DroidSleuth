# DroidSleuth — Security Threat Model (Self-Protection)

## 1. Context & Scope
DroidSleuth processes untrusted binary Android APK files from the public internet. Every upload must be treated as actively hostile.

## 2. STRIDE Threat Assessment

| Threat Category | Specific Attack Vector | Potential Impact | Defensive Countermeasure in DroidSleuth |
| :--- | :--- | :--- | :--- |
| **Tampering / RCE** | **Zip Slip Path Traversal** | Overwriting system files or backend code via entries like `../../app/main.py`. | Normalize all target paths with `os.path.commonpath`. Reject any zip member that attempts to escape the designated extraction root. |
| **Denial of Service** | **Decompression Bomb (Zip Bomb)** | A 1MB archive containing recursive or 100GB null-byte streams exhausts worker disk/memory. | Inspect uncompressed sizes in the zip central directory before decompression. Reject archives exceeding 300MB uncompressed size or a 10:1 compression ratio. |
| **Elevation / RCE** | **Command Injection** | Crafted filenames (`app; rm -rf / ;.apk`) passed to subprocesses. | Discard user-supplied filenames for internal processing. Files are assigned UUIDs (`{analysis_id}.apk`). All subprocesses are executed with array parameters and `shell=False`. |
| **Denial of Service** | **Decompiler Infinite Loops / OOM** | Obfuscated Dalvik bytecode causing JADX to loop or exceed memory. | Subprocess supervision enforcing a 120s timeout and a 2048MB JVM heap limit (`-Xmx2048m`). Subprocess trees are terminated with `SIGKILL` on timeout. |
| **Information Disclosure** | **Sensitive Data Leakage in Logs** | Hardcoded secrets extracted from APKs appearing in application logs. | Mask and redact secret strings in logs. Evidence is written directly to the database and displayed only within authorized finding views. |
| **Host Compromise** | **Accidental APK Execution** | Executing native binaries (`.so`) or installing APKs on the host. | Strictly static analysis. No dynamic execution, no emulator invocation, no binary loading. |
