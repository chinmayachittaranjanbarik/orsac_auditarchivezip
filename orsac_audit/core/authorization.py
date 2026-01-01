from pathlib import Path
import sys

def enforce_authorization(auth_file):
    if not auth_file:
        print("[!] Authorization file missing. Scan aborted.")
        sys.exit(1)

    path = Path(auth_file)
    if not path.exists():
        print("[!] Authorization file not found. Scan aborted.")
        sys.exit(1)

    print(f"[+] Authorization file verified: {path}")
