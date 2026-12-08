import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "Bearer Token": r"Bearer\s+[A-Za-z0-9\-._~+/]+=*",
    "Generic API Key Assignment": r"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}['\"]",
}


def scan_file(file_path: Path) -> list[dict]:
    findings = []
    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        return [{"file": str(file_path), "line": 0, "rule": "Read Error", "detail": str(exc)}]

    for line_num, line in enumerate(content.splitlines(), start=1):
        for rule_name, regex in PATTERNS.items():
            if re.search(regex, line):
                findings.append({
                    "file": str(file_path),
                    "line": line_num,
                    "rule": rule_name,
                    "detail": line.strip()[:120],
                })
    return findings


def scan_target(target: str) -> list[dict]:
    path = Path(target)
    if not path.exists():
        return [{"file": target, "line": 0, "rule": "Not Found", "detail": "Target path does not exist"}]

    if path.is_file():
        return scan_file(path)

    results = []
    for item in path.rglob("*"):
        if item.is_file() and ".git" not in item.parts:
            results.extend(scan_file(item))
    return results


def check_url(url: str, timeout: int = 8) -> dict:
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "API-Secret-Guard/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {"url": url, "status": resp.status, "ok": 200 <= resp.status < 400}
    except urllib.error.HTTPError as exc:
        return {"url": url, "status": exc.code, "ok": False, "error": exc.reason}
    except Exception as exc:
        return {"url": url, "status": None, "ok": False, "error": str(exc)}


def main() -> int:
    if len(sys.argv) < 3:
        print("Usage:")
        print("  python3 guard.py scan <file_or_folder>")
        print("  python3 guard.py check <https://url>")
        return 1

    command = sys.argv[1].lower()
    target = sys.argv[2]

    if command == "scan":
        findings = scan_target(target)
        print(json.dumps({"command": "scan", "target": target, "findings_count": len(findings), "findings": findings}, indent=2))
        return 0

    if command == "check":
        result = check_url(target)
        print(json.dumps({"command": "check", "result": result}, indent=2))
        return 0

    print(f"Unknown command: {command}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
