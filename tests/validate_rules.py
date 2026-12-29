"""Static checks for the .spl rules. Standard library only, no Splunk needed.

This is not an SPL parser and does not run any search. It catches the mistakes
that are easy to make by hand: wrong comment syntax, unbalanced quotes, unquoted
dotted field names in eval, regexes that do not compile, and a README that no
longer matches the rules.

Usage: python tests/validate_rules.py
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

HEADER_FIELDS = ["Detection Rule", "Author", "MITRE ATT&CK", "Severity", "Description"]
SECTIONS = [
    "TUNING PARAMETERS", "FALSE POSITIVES", "RECOMMENDED RESPONSE",
    "INVESTIGATION QUERIES", "DATA SOURCES REQUIRED",
]
SEVERITIES = {"Critical", "High", "Medium", "Low"}

# Techniques the rules map to. IDs and names checked against ATT&CK Enterprise v20.2.
# Look a technique up on attack.mitre.org before adding it here.
ATTACK = {
    "T1003.001": "OS Credential Dumping: LSASS Memory",
    "T1021.002": "Remote Services: SMB/Windows Admin Shares",
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
    "T1078.004": "Valid Accounts: Cloud Accounts",
    "T1098.003": "Account Manipulation: Additional Cloud Roles",
    "T1110": "Brute Force",
    "T1110.001": "Brute Force: Password Guessing",
    "T1110.003": "Brute Force: Password Spraying",
    "T1136.001": "Create Account: Local Account",
    "T1496.001": "Resource Hijacking: Compute Hijacking",
    "T1530": "Data from Cloud Storage",
    "T1543.003": "Create or Modify System Process: Windows Service",
    "T1547.001": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
    "T1548.005": "Abuse Elevation Control Mechanism: Temporary Elevated Cloud Access",
    "T1550.002": "Use Alternate Authentication Material: Pass the Hash",
    "T1569.002": "System Services: Service Execution",
    "T1651": "Cloud Administration Command",
}
TECHNIQUE_ID = re.compile(r"\bT\d[\d.]*\d\b")
VALID_ID = re.compile(r"T\d{4}(\.\d{3})?")

COMMANDS = {
    "bin", "eval", "eventstats", "fillnull", "iplocation", "lookup", "rename",
    "rex", "sort", "stats", "streamstats", "table", "where",
}


def split_spl(text):
    """Split SPL into (code, comments, strings, errors).

    In `code`, comments become a space, "strings" become "" and 'quoted fields'
    become '', so later checks only see bare syntax.
    """
    code, comments, strings, errors = [], [], [], []
    i = 0
    while i < len(text):
        if text.startswith("```", i):
            end = text.find("```", i + 3)
            if end == -1:
                errors.append("comment is never closed")
                break
            comments.append(text[i + 3:end])
            code.append(" ")
            i = end + 3
        elif text[i] in "\"'":
            quote, j = text[i], i + 1
            while j < len(text) and text[j] != quote:
                j += 2 if text[j] == "\\" else 1
            if j >= len(text):
                errors.append(f"unbalanced {quote} quote")
                break
            if quote == '"':
                strings.append(text[i + 1:j])
            code.append(quote * 2)
            i = j + 1
        else:
            code.append(text[i])
            i += 1
    return "".join(code), comments, strings, errors


def check_brackets(code):
    pairs = {")": "(", "]": "[", "}": "{"}
    stack = []
    for char in code:
        if char in "([{":
            stack.append(char)
        elif char in pairs and (not stack or stack.pop() != pairs[char]):
            return [f"unbalanced {char}"]
    return [f"unbalanced {stack[-1]}"] if stack else []


def regexes(text):
    """Regex literals passed to rex, match() and mvfind(), after SPL unescaping."""
    literal = r'"((?:\\.|[^"\\])*)"'
    field = r"(?:'[^']*'|\w+)"
    found = re.findall(r"\brex field=\w+\s+" + literal, text)
    found += re.findall(r"\b(?:match|mvfind)\(\s*" + field + r"\s*,\s*" + literal, text)
    # SPL turns \\ into \ and \" into " before the regex engine sees the string.
    return [re.sub(r'\\([\\"])', r"\1", regex) for regex in found]


def check_query(text, code):
    errors = []
    stages = [stage.strip() for stage in code.split("|")]
    if not re.match(r"\(*\s*index=", stages[0]):
        errors.append("query must start with an index= search")
    for stage in stages[1:]:
        command = (stage.split() or [""])[0]
        if command not in COMMANDS:
            errors.append(f"unexpected command '{command}'")
        if command in ("eval", "where"):
            for name in re.findall(r"\b[A-Za-z_]\w*\.[A-Za-z_][\w.{}]*", stage):
                errors.append(f"dotted field {name} needs single quotes in {command}")
        if command == "sort" and "streamstats" in code and "_time" in stage and " 0 " not in stage:
            errors.append("sort before streamstats needs 0, or it stops at 10,000 rows")
    for regex in regexes(text):
        try:
            re.compile(regex.replace("(?<", "(?P<"))
        except re.error as exc:
            errors.append(f"regex does not compile ({exc}): {regex}")
    return errors


def check_rule(path):
    """Return (technique IDs from the header, list of errors)."""
    text = path.read_text(encoding="utf-8")
    errors = []
    if re.search(r"^\s*/\*|\*/\s*$", text, re.M):
        errors.append("uses /* */ comments; SPL comments are triple backticks")
    code, comments, strings, split_errors = split_spl(text)
    errors += split_errors
    if len(comments) < 2:
        return set(), errors + ["needs a metadata comment first and a notes comment last"]
    header, notes = comments[0], comments[-1]

    for field in HEADER_FIELDS:
        if not re.search(rf"^{re.escape(field)}: *\S", header, re.M):
            errors.append(f"header field '{field}' is missing")
    severity = re.search(r"^Severity: *(.*?) *$", header, re.M)
    if severity and severity.group(1) not in SEVERITIES:
        errors.append(f"unknown severity '{severity.group(1)}'")
    for section in SECTIONS:
        if not re.search(rf"^{section}:", notes, re.M):
            errors.append(f"section '{section}' is missing")

    for technique in set(TECHNIQUE_ID.findall(header + notes + " ".join(strings))):
        if not VALID_ID.fullmatch(technique):
            errors.append(f"malformed technique ID {technique}")
    mapped = set(TECHNIQUE_ID.findall(header))
    for technique in mapped:
        if technique not in ATTACK:
            errors.append(f"{technique} is not in the checked ATT&CK list")
        elif f"{technique} - {ATTACK[technique]}" not in header:
            errors.append(f"{technique} should be named '{ATTACK[technique]}'")
    for technique in set(TECHNIQUE_ID.findall(" ".join(strings))) - mapped:
        errors.append(f"query outputs {technique}, which the header does not list")

    errors += check_brackets(code)
    if not split_errors:
        errors += check_query(text, code)
    return mapped, errors


def check_readme(rules):
    """The rule index and the coverage table must match the files."""
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    errors = []
    linked = set(re.findall(r"\]\(([\w/-]+\.spl)\)", text))
    for path in sorted(set(rules) - linked):
        errors.append(f"{path} is not in the rule index")
    for path in sorted(linked - set(rules)):
        errors.append(f"links to {path}, which does not exist")
    for count in re.findall(r"\b(\d+) (?:Splunk )?(?:SPL )?(?:detection )?rules\b", text):
        if int(count) != len(rules):
            errors.append(f"says {count} rules, but there are {len(rules)}")

    expected = {(t, Path(p).name) for p, ids in rules.items() for t in ids}
    listed = set()
    for technique, name, files in re.findall(r"^\| (T[\d.]+) \| (.+?) \| .+? \| (.+?) \|\s*$", text, re.M):
        if ATTACK.get(technique) != name:
            errors.append(f"coverage table names {technique} '{name}'")
        listed |= {(technique, f) for f in re.findall(r"`([\w]+\.spl)`", files)}
    for technique, name in sorted(expected - listed):
        errors.append(f"coverage table is missing {name} under {technique}")
    for technique, name in sorted(listed - expected):
        errors.append(f"coverage table lists {name} under {technique}, but its header does not")
    return errors


def main():
    paths = sorted(ROOT.glob("*/*.spl"))
    failures, rules = [], {}
    for path in paths:
        name = path.relative_to(ROOT).as_posix()
        rules[name], errors = check_rule(path)
        failures += [f"{name}: {error}" for error in errors]
    failures += [f"README.md: {error}" for error in check_readme(rules)]
    if not paths:
        failures.append("no .spl files found")

    for failure in failures:
        print(f"FAIL {failure}")
    print(f"{len(paths)} rules checked, {len(failures)} problem(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
