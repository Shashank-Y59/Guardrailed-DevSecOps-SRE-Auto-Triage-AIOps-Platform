import re
from typing import Dict, List

SECRET_PATTERNS = [
    (re.compile(r"(?i)(bearer\s+)[a-z0-9._\-]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(password|token|secret|api_key)=([^\s&]+)"), r"\1=[REDACTED]"),
    (re.compile(r"postgres(?:ql)?://[^\s]+"), "postgresql://[REDACTED]"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "[REDACTED_EMAIL]"),
]

def scrub_and_dedupe(lines: List[str]) -> List[str]:
    counts: Dict[str, int] = {}
    for raw in lines:
        cleaned = raw.strip()
        for pattern, replacement in SECRET_PATTERNS:
            cleaned = pattern.sub(replacement, cleaned)
        counts[cleaned] = counts.get(cleaned, 0) + 1
    return [f"(x{count}) {line}" for line, count in counts.items()]
