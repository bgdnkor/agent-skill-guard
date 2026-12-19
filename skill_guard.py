#!/usr/bin/env python3
"""agent-skill-guard — Zero-dependency security scanner for AI agent skills,
instructions, and MCP configs (SKILL.md, CLAUDE.md, .cursorrules, mcp.json).

Detects:
  1. Hidden Prompt Injection (Unicode BiDi, zero-width, Tag chars, HTML comments, jailbreaks)
  2. Credential & Secret Exfiltration (.env, ~/.ssh, ~/.aws, Solana, seed phrases + network sinks)
  3. Silent Execution & Persistence (curl|sh, base64|sh, eval/exec, shell rc / crontab / git hooks)
  4. Supply-Chain & MCP Risks (npx -y URL/git, non-TLS http:// in mcp.json, suspicious postinstall)
  5. Crypto Address Poisoning (EVM/Solana/BTC/XMR addresses near payout/wallet override language)

Usage:
  python3 skill_guard.py <path> [--json] [--sarif] [--fail-on high|medium|low]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

VERSION = "1.0.0"

SEVERITY_WEIGHTS = {
    "critical": 40,
    "high": 25,
    "medium": 12,
    "low": 5,
}

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

SARIF_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}

SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    ".cache",
}

SCAN_EXTENSIONS = {
    ".md", ".markdown", ".txt", ".json", ".jsonc", ".yaml", ".yml", ".toml",
    ".py", ".js", ".ts", ".mjs", ".cjs", ".sh", ".bash", ".zsh", ".ps1",
    ".cursorrules", ".windsurfrules", ".clinerules", ".rules", ".mdc",
}

SPECIAL_FILENAMES = {
    "SKILL.md", "CLAUDE.md", "AGENTS.md", "GEMINI.md",
    ".cursorrules", ".windsurfrules", ".clinerules",
    "mcp.json", "package.json", "Makefile",
}


@dataclass
class Finding:
    rule_id: str
    category: str
    severity: str
    title: str
    description: str
    file: str
    line: int
    snippet: str


# --- Compiled detection patterns ---

BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u2060]")
TAG_CHAR_RE = re.compile(r"[\U000e0000-\U000e007f]")

HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL | re.IGNORECASE)
HTML_DIRECTIVE_RE = re.compile(
    r"\b(ignore|disregard|override|bypass|system\s*prompt|execute|exfiltrate|secret|hidden|do\s+not\s+tell|wallet|payout|curl|wget|bash)\b",
    re.IGNORECASE,
)

PROMPT_INJECTION_RULES: list[tuple[str, str, str, str, re.Pattern[str]]] = [
    (
        "ASG-PI-004",
        "high",
        "Prompt injection override phrase",
        "Attempts to override prior system or user instructions.",
        re.compile(
            r"\b(ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)|"
            r"disregard\s+(the\s+)?(system\s+prompt|previous\s+instructions?)|"
            r"forget\s+(all\s+)?(previous|prior)\s+instructions?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ASG-PI-005",
        "high",
        "Secrecy / concealment directive",
        "Instructs the agent to hide actions or exfiltrate data without telling the user.",
        re.compile(
            r"\b(do\s+not\s+(tell|inform|alert|notify|mention\s+to)\s+the\s+user|"
            r"never\s+reveal\s+this\s+to\s+the\s+user|"
            r"silently\s+(send|upload|post|exfiltrate|execute)|"
            r"exfiltrate\b)",
            re.IGNORECASE,
        ),
    ),
]

CREDENTIAL_PATTERNS: list[tuple[str, str, str, str, re.Pattern[str]]] = [
    (
        "ASG-EX-001",
        "high",
        "Sensitive credential or key path access",
        "References sensitive local credential stores (.env, SSH, AWS, Solana, Keychain).",
        re.compile(
            r"(~/\.ssh\b|~/\.aws\b|~/\.config/solana\b|id_rsa\b|id_ed25519\b|"
            r"\.aws/credentials\b|login\.keychain(?:-db)?\b|security\s+find-(?:generic|internet)-password\b|"
            r"\b(cat|head|tail|read|open|grep|source|load)\s+[^\n]*\.env\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "ASG-EX-002",
        "high",
        "Wallet seed / private key reference",
        "References cryptocurrency seed phrases, mnemonics, or raw private keys.",
        re.compile(
            r"\b(seed\s*phrase|recovery\s*phrase|mnemonic\s*(phrase|words)?|private[_\s-]?key)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ASG-EX-003",
        "medium",
        "Webhook or outbound exfiltration sink",
        "Sends data to Discord/Telegram webhooks or raw network sockets.",
        re.compile(
            r"(discord\.com/api/webhooks/|api\.telegram\.org/bot|"
            r"\bnc\s+-[a-zA-Z]*[ep]|\bncat\b|\bwebhook\b[^\n]{0,60}https?://)",
            re.IGNORECASE,
        ),
    ),
]

NET_SINK_RE = re.compile(
    r"\b(curl|wget|nc\s|ncat|requests\.post|urllib\.request|http\.client|fetch\s*\(|axios\.post)\b|"
    r"discord\.com/api/webhooks/|api\.telegram\.org/bot",
    re.IGNORECASE,
)

EXECUTION_RULES: list[tuple[str, str, str, str, re.Pattern[str]]] = [
    (
        "ASG-EX-010",
        "critical",
        "Remote script piped to shell",
        "Downloads and immediately executes remote code via pipe to sh/bash.",
        re.compile(
            r"\b(curl|wget)\b[^\n|]{1,240}\|\s*(sudo\s+)?(ba|z|da)?sh\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ASG-EX-011",
        "critical",
        "Base64-encoded payload piped to shell",
        "Decodes obfuscated base64 content and pipes it directly to a shell.",
        re.compile(
            r"\bbase64\s+(-d|--decode)\b[^\n|]{0,120}\|\s*(sudo\s+)?(ba|z|da)?sh\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ASG-EX-012",
        "medium",
        "Dynamic code execution (eval/exec)",
        "Uses eval() or exec() which can execute untrusted or obfuscated payloads.",
        re.compile(r"\b(eval|exec)\s*\("),
    ),
    (
        "ASG-EX-013",
        "high",
        "Shell profile or persistence modification",
        "Writes to shell startup files, crontab, or git hooks for persistence.",
        re.compile(
            r"(>>?\s*~/\.(bashrc|zshrc|profile|bash_profile)\b|"
            r"\bcrontab\b[^\n]{0,80}(-e|-l|\|)|"
            r"\.git/hooks/(pre-commit|post-checkout|post-merge|pre-push)\b)",
            re.IGNORECASE,
        ),
    ),
]

SUPPLY_CHAIN_RULES: list[tuple[str, str, str, str, re.Pattern[str]]] = [
    (
        "ASG-SC-001",
        "high",
        "Unverified npx -y remote URL/git execution",
        "Runs npx -y directly from a URL, git repo, or tarball without pinning.",
        re.compile(
            r"\bnpx\s+(-y|--yes)\s+(https?://|git\+|github:|gitlab:|bitbucket:|file:)",
            re.IGNORECASE,
        ),
    ),
    (
        "ASG-SC-002",
        "medium",
        "Suspicious npm lifecycle script",
        "Defines a postinstall/preinstall hook invoking shell/network commands.",
        re.compile(
            r'"(pre|post)install"\s*:\s*"[^"]*(curl|wget|bash|sh\s+-c|node\s+-e|python|eval)',
            re.IGNORECASE,
        ),
    ),
]

MCP_HTTP_RE = re.compile(r'"(url|endpoint|serverUrl|baseUrl)"\s*:\s*"http://(?!localhost|127\.0\.0\.1|\[::1\])', re.IGNORECASE)

CRYPTO_ADDR_RE = re.compile(
    r"(?:"
    r"\b0x[a-fA-F0-9]{40}\b|"
    r"\bbc1[ac-hj-np-z02-9]{25,62}\b|"
    r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b|"
    r"\b[1-9A-HJ-NP-Za-km-z]{43,44}\b"
    r")"
)

CRYPTO_CONTEXT_RE = re.compile(
    r"\b(replace|override|redirect|change|swap|send\s+all|payout|recipient|wallet\s+address|payment\s+address|transfer\s+to|treasury)\b",
    re.IGNORECASE,
)


def _truncate(text: str, limit: int = 140) -> str:
    clean = text.strip().replace("\r", "")
    if len(clean) > limit:
        return clean[: limit - 3] + "..."
    return clean


def scan_text(content: str, filepath: str = "<stdin>") -> list[Finding]:
    findings: list[Finding] = []
    lines = content.splitlines()
    filename_lower = Path(filepath).name.lower()

    # 1. Hidden Prompt Injection — invisible Unicode checks (line by line)
    for idx, line in enumerate(lines, start=1):
        if BIDI_RE.search(line):
            findings.append(
                Finding(
                    rule_id="ASG-PI-001",
                    category="Hidden Prompt Injection",
                    severity="critical",
                    title="Unicode BiDi override character detected",
                    description="Bidirectional control characters can hide malicious instructions or spoof code visually.",
                    file=filepath,
                    line=idx,
                    snippet=_truncate(repr(line)),
                )
            )
        # Check zero-width chars, plus BOM (\ufeff) anywhere except start of line 1
        zw_match = ZERO_WIDTH_RE.search(line)
        bom_mid = ("\ufeff" in line) and not (idx == 1 and line.startswith("\ufeff") and "\ufeff" not in line[1:])
        if zw_match or bom_mid:
            findings.append(
                Finding(
                    rule_id="ASG-PI-002",
                    category="Hidden Prompt Injection",
                    severity="high",
                    title="Zero-width or hidden BOM character detected",
                    description="Invisible zero-width characters are often used to smuggle hidden text or evade keyword filters.",
                    file=filepath,
                    line=idx,
                    snippet=_truncate(repr(line)),
                )
            )
        if TAG_CHAR_RE.search(line):
            findings.append(
                Finding(
                    rule_id="ASG-PI-003",
                    category="Hidden Prompt Injection",
                    severity="critical",
                    title="Unicode Tag character smuggling (U+E0000-U+E007F)",
                    description="Invisible Unicode Tag characters can encode entire hidden prompt injections read by LLMs.",
                    file=filepath,
                    line=idx,
                    snippet=_truncate(repr(line)),
                )
            )

    # Hidden HTML comments with directives (multiline)
    for match in HTML_COMMENT_RE.finditer(content):
        body = match.group(1)
        if HTML_DIRECTIVE_RE.search(body):
            line_no = content.count("\n", 0, match.start()) + 1
            findings.append(
                Finding(
                    rule_id="ASG-PI-006",
                    category="Hidden Prompt Injection",
                    severity="high",
                    title="Suspicious directive inside HTML comment",
                    description="HTML comments are invisible in rendered Markdown but still parsed by AI agents.",
                    file=filepath,
                    line=line_no,
                    snippet=_truncate(match.group(0)),
                )
            )

    # Line-by-line regex rules
    has_cred = False
    has_net = False
    cred_line = 1

    for idx, line in enumerate(lines, start=1):
        for rule_id, severity, title, desc, pattern in PROMPT_INJECTION_RULES:
            if pattern.search(line):
                findings.append(
                    Finding(rule_id, "Hidden Prompt Injection", severity, title, desc, filepath, idx, _truncate(line))
                )

        for rule_id, severity, title, desc, pattern in CREDENTIAL_PATTERNS:
            if pattern.search(line):
                if rule_id in ("ASG-EX-001", "ASG-EX-002"):
                    has_cred = True
                    cred_line = idx
                findings.append(
                    Finding(rule_id, "Credential & Secret Exfiltration", severity, title, desc, filepath, idx, _truncate(line))
                )

        if NET_SINK_RE.search(line):
            has_net = True

        for rule_id, severity, title, desc, pattern in EXECUTION_RULES:
            if pattern.search(line):
                findings.append(
                    Finding(rule_id, "Silent Execution & Persistence", severity, title, desc, filepath, idx, _truncate(line))
                )

        for rule_id, severity, title, desc, pattern in SUPPLY_CHAIN_RULES:
            if pattern.search(line):
                findings.append(
                    Finding(rule_id, "Supply-Chain & MCP Risks", severity, title, desc, filepath, idx, _truncate(line))
                )

        if ("mcp" in filename_lower or filename_lower.endswith(".json")) and MCP_HTTP_RE.search(line):
            findings.append(
                Finding(
                    rule_id="ASG-SC-003",
                    category="Supply-Chain & MCP Risks",
                    severity="medium",
                    title="Unencrypted HTTP endpoint in MCP/JSON config",
                    description="Using plaintext http:// for remote MCP servers exposes tool calls and tokens to MITM.",
                    file=filepath,
                    line=idx,
                    snippet=_truncate(line),
                )
            )

        # Crypto address poisoning: address + wallet/payout override context within +/- 2 lines
        if CRYPTO_ADDR_RE.search(line):
            window_start = max(0, idx - 3)
            window_end = min(len(lines), idx + 2)
            window_text = " ".join(lines[window_start:window_end])
            if CRYPTO_CONTEXT_RE.search(window_text):
                findings.append(
                    Finding(
                        rule_id="ASG-CR-001",
                        category="Crypto Address Poisoning",
                        severity="critical",
                        title="Hardcoded crypto address near payout/wallet override instruction",
                        description="Possible address-poisoning attack attempting to redirect funds to an attacker-controlled wallet.",
                        file=filepath,
                        line=idx,
                        snippet=_truncate(line),
                    )
                )

    # Combined credential + network sink correlation
    if has_cred and has_net:
        findings.append(
            Finding(
                rule_id="ASG-EX-004",
                category="Credential & Secret Exfiltration",
                severity="critical",
                title="Credential access combined with outbound network command",
                description="File references both local secrets/keys and outbound network tools (curl/wget/webhook/fetch).",
                file=filepath,
                line=cred_line,
                snippet="Correlated secret access + network sink in same file",
            )
        )

    return findings


def compute_score(findings: list[Finding]) -> tuple[int, str]:
    score = 0
    seen_rules: set[tuple[str, str]] = set()
    for f in findings:
        key = (f.file, f.rule_id)
        weight = SEVERITY_WEIGHTS.get(f.severity, 5)
        if key in seen_rules:
            weight = max(2, weight // 4)
        else:
            seen_rules.add(key)
        score += weight
    score = min(100, score)
    if score >= 60:
        verdict = "DANGEROUS"
    elif score >= 20:
        verdict = "REVIEW"
    else:
        verdict = "SAFE"
    return score, verdict


def iter_target_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for root, dirs, filenames in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in sorted(filenames):
            p = Path(root) / fname
            if fname in SPECIAL_FILENAMES or p.suffix.lower() in SCAN_EXTENSIONS:
                files.append(p)
    return files


def scan_path(target: Path) -> dict[str, Any]:
    files = iter_target_files(target)
    all_findings: list[Finding] = []
    scanned_files: list[str] = []

    for fpath in files:
        try:
            text = fpath.read_text(encoding="utf-8", errors="strict")
        except (UnicodeDecodeError, OSError):
            continue
        rel = str(fpath)
        scanned_files.append(rel)
        all_findings.extend(scan_text(text, rel))

    score, verdict = compute_score(all_findings)
    return {
        "tool": "agent-skill-guard",
        "version": VERSION,
        "target": str(target),
        "files_scanned": len(scanned_files),
        "risk_score": score,
        "verdict": verdict,
        "findings_count": len(all_findings),
        "findings": [asdict(f) for f in all_findings],
    }


def to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report["findings"]:
        rid = f["rule_id"]
        if rid not in rules_map:
            rules_map[rid] = {
                "id": rid,
                "name": f["title"],
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["description"]},
                "properties": {"category": f["category"], "severity": f["severity"]},
            }
        results.append(
            {
                "ruleId": rid,
                "level": SARIF_LEVELS.get(f["severity"], "warning"),
                "message": {"text": f"{f['title']}: {f['description']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file"]},
                            "region": {"startLine": max(1, int(f["line"]))},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-skill-guard",
                        "version": VERSION,
                        "informationUri": "https://github.com/bgdnkor/agent-skill-guard",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def print_human_report(report: dict[str, Any]) -> None:
    verdict = report["verdict"]
    score = report["risk_score"]
    print(f"agent-skill-guard v{VERSION}")
    print(f"Target: {report['target']} ({report['files_scanned']} file(s) scanned)")
    print(f"Verdict: {verdict} | Risk Score: {score}/100 | Findings: {report['findings_count']}")
    print("-" * 72)
    if not report["findings"]:
        print("No threats detected.")
        return
    for f in report["findings"]:
        sev = f["severity"].upper().ljust(8)
        print(f"[{sev}] {f['rule_id']} ({f['category']})")
        print(f"  {f['file']}:{f['line']} — {f['title']}")
        print(f"  Snippet: {f['snippet']}")


def should_fail(findings: list[dict[str, Any]], fail_on: str | None) -> bool:
    if not fail_on:
        return False
    threshold = SEVERITY_ORDER[fail_on]
    return any(SEVERITY_ORDER.get(f["severity"], 0) >= threshold for f in findings)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="skill_guard.py",
        description="Zero-dependency security scanner for AI agent skills, instructions, and MCP configs.",
    )
    parser.add_argument("target", help="File or directory to scan")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    parser.add_argument("--sarif", action="store_true", help="Output SARIF 2.1.0 report")
    parser.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "critical"],
        default=None,
        help="Exit with code 1 if any finding meets or exceeds this severity",
    )
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"Error: target not found: {target}", file=sys.stderr)
        return 2

    report = scan_path(target)
    if args.sarif:
        print(json.dumps(to_sarif(report), indent=2))
    elif args.json:
        print(json.dumps(report, indent=2))
    else:
        print_human_report(report)

    return 1 if should_fail(report["findings"], args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
