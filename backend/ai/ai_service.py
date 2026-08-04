import os
import re
import json
from dotenv import load_dotenv
from ai.prompts import (
    SYSTEM_PROMPT,
    FULL_ANALYSIS_PROMPT,
    SUMMARY_PROMPT,
    CHAT_PROMPT,
)
from config import AI_MODEL

load_dotenv()
load_dotenv(os.path.join(os.path.dirname(__file__), "..", ".env"))
load_dotenv(os.path.join(os.path.dirname(__file__), "..", "..", ".env"))

API_KEY = os.getenv("OPENROUTER_API_KEY", "")
MODEL = AI_MODEL
client = None

def _get_client():
    """Lazy OpenAI/OpenRouter client — local reasoning works even if offline."""
    global client
    if client is not None:
        return client
    if not API_KEY:
        raise RuntimeError("OPENROUTER_API_KEY not found in .env")
    try:
        from openai import OpenAI
    except ImportError as e:
        raise RuntimeError("openai package not installed") from e
    client = OpenAI(
        api_key=API_KEY,
        base_url="https://openrouter.ai/api/v1",
    )
    return client

FALLBACK_MODELS = [
    MODEL,
    "meta-llama/llama-3.1-8b-instruct",
    "mistralai/mistral-7b-instruct",
    "google/gemma-2-9b-it",
]

LOCAL_REASONING = {
    "HARDCODED_PASSWORD": (
        "Hardcoding passwords embeds secrets in source control and build artifacts. "
        "Anyone with repository or binary access can extract credentials and gain "
        "unauthorized access to systems or data stores."
    ),
    "API_KEY": (
        "Hardcoded API keys can be scraped from repositories, CI logs, or client bundles. "
        "Attackers reuse the key to consume quotas, call private APIs, or exfiltrate data "
        "until the key is rotated and restricted."
    ),
    "AWS_ACCESS_KEY": (
        "Exposed AWS access keys frequently lead to account compromise. Attackers can "
        "provision resources, read storage buckets, or create new IAM users. Rotate the "
        "key immediately and review CloudTrail activity."
    ),
    "JWT_SECRET": (
        "A leaked JWT signing secret allows attackers to forge valid tokens for any user, "
        "completely bypassing authentication and authorization controls."
    ),
    "SQL_INJECTION": (
        "Building SQL statements with string concatenation allows attackers to inject "
        "malicious SQL. Impact ranges from authentication bypass to full database "
        "read/write and data destruction."
    ),
    "XSS": (
        "Assigning unsanitized data to innerHTML enables cross-site scripting. Attackers "
        "can run scripts in victims' browsers to steal session cookies or perform actions "
        "as the user."
    ),
    "EVAL": (
        "eval() executes arbitrary code from a string. If that string includes untrusted "
        "input, attackers achieve remote code execution inside the application process."
    ),
    "EXEC": (
        "exec() runs arbitrary Python statements. User-controlled input passed to exec "
        "enables full remote code execution on the server."
    ),
    "OS_SYSTEM": (
        "os.system() invokes a system shell. Unvalidated input enables command injection, "
        "letting attackers run OS commands with the privileges of the application."
    ),
    "SUBPROCESS": (
        "Using subprocess with shell=True passes the command through a shell. Untrusted "
        "arguments can inject additional commands and compromise the host."
    ),
    "MD5": (
        "MD5 is cryptographically broken and must not be used for passwords or integrity "
        "protection. Prefer SHA-256 for hashing and bcrypt/argon2 for password storage."
    ),
    "SHA1": (
        "SHA-1 is deprecated for security-sensitive hashing. Use SHA-256 for general "
        "hashing and a password-specific algorithm (bcrypt/argon2) for credentials."
    ),
    "DEBUG_TRUE": (
        "Debug mode in production exposes stack traces and interactive debuggers, which "
        "can leak secrets and in some frameworks allow remote code execution."
    ),
    "HTTP_URL": (
        "Plain HTTP can be intercepted on the network (MITM). Sensitive traffic including "
        "tokens and passwords should only use HTTPS."
    ),
    "PICKLE": (
        "pickle can execute arbitrary code during deserialization. Never unpickle data "
        "from untrusted sources; prefer JSON or another safe data format."
    ),
    "YAML_LOAD": (
        "yaml.load without SafeLoader can construct arbitrary Python objects and execute "
        "code. Always use yaml.safe_load() for untrusted input."
    ),
    "HARDCODED_SECRET": (
        "Hardcoded secrets and tokens in source are often leaked via git history or builds. "
        "Attackers reuse them to access APIs and user data."
    ),
    "HARDCODED_DB_PASSWORD": (
        "Database passwords in source code can be extracted from repositories. "
        "Move them to environment variables or a secrets manager."
    ),
    "PRIVATE_KEY": (
        "Private keys in repositories allow attackers to impersonate services or decrypt traffic. "
        "Rotate immediately and remove from history."
    ),
    "SHELL_TRUE": (
        "shell=True passes commands through a system shell, enabling command injection "
        "when arguments include untrusted input."
    ),
    "WEAK_RANDOM": (
        "The random module is not cryptographically secure. Security-sensitive values "
        "such as tokens and reset codes should be generated with the secrets module."
    ),
}

LOCAL_REWRITE = {
    "HARDCODED_PASSWORD": 'password = os.environ.get("DB_PASSWORD")  # load from env / secrets manager',
    "API_KEY": 'api_key = os.environ.get("API_KEY")  # never hardcode keys in source',
    "AWS_ACCESS_KEY": '# Prefer IAM roles; otherwise load from environment\naws_key = os.environ.get("AWS_ACCESS_KEY_ID")',
    "JWT_SECRET": 'jwt_secret = os.environ.get("JWT_SECRET")',
    "SQL_INJECTION": 'cursor.execute("SELECT * FROM users WHERE username = ?", (username,))',
    "XSS": "element.textContent = userInput  # or sanitize/escape before using innerHTML",
    "EVAL": "import ast\nresult = ast.literal_eval(data)  # literals only; never eval untrusted input",
    "EXEC": "# Do not exec untrusted input — validate and use explicit logic instead",
    "OS_SYSTEM": 'subprocess.run(["echo", user_input], shell=False, check=False)',
    "SUBPROCESS": 'subprocess.run(["ls", path], shell=False, check=False)',
    "MD5": "hashlib.sha256(data.encode()).hexdigest()  # or bcrypt for passwords",
    "SHA1": "hashlib.sha256(data.encode()).hexdigest()",
    "DEBUG_TRUE": "DEBUG = False  # never enable debug in production",
    "HTTP_URL": 'url = "https://example.com/api"  # use HTTPS',
    "PICKLE": "obj = json.loads(data)  # avoid pickle for untrusted data",
    "YAML_LOAD": "config = yaml.safe_load(data)",
    "HARDCODED_SECRET": 'secret = os.environ.get("APP_SECRET")',
    "HARDCODED_DB_PASSWORD": 'db_password = os.environ.get("DB_PASSWORD")',
    "PRIVATE_KEY": '# Load key from a secure path / secrets manager — never commit private keys',
    "SHELL_TRUE": 'subprocess.run(["ls", path], shell=False)',
    "WEAK_RANDOM": "import secrets\ntoken = secrets.token_hex(16)",
}


def _rule_key(finding):
    return (finding.get("rule_id") or finding.get("rule") or "").upper()


def local_reasoning(finding):
    rule = _rule_key(finding)
    issue = finding.get("issue") or "This issue"
    severity = finding.get("severity", "Medium")
    code = finding.get("code") or ""
    rec = finding.get("recommendation") or ""

    base = LOCAL_REASONING.get(rule)
    if not base:
        issue_l = issue.lower()
        for key, text in LOCAL_REASONING.items():
            label = key.replace("_", " ").lower()
            if label in issue_l or issue_l in label:
                base = text
                break
    if not base:
        base = (
            f"{issue} was flagged at severity {severity}. "
            "Leaving it unfixed may allow attackers to abuse the application or its data."
        )

    extra = ""
    if code:
        extra += f" Flagged code: `{code[:120]}`."
    if rec:
        extra += f" Recommended fix: {rec}"
    return (base + extra).strip()


def local_secure_rewrite(finding):
    rule = _rule_key(finding)
    rec = finding.get("recommendation") or "Apply secure coding best practices."
    rewrite = LOCAL_REWRITE.get(rule)
    if not rewrite:
        issue_l = (finding.get("issue") or "").lower()
        for key, text in LOCAL_REWRITE.items():
            if key.replace("_", " ").lower() in issue_l:
                rewrite = text
                break
    if not rewrite:
        rewrite = (
            "# Secure alternative\n"
            f"# {rec}\n"
            "# Replace the vulnerable pattern with validated, least-privilege code."
        )
    return f"{rewrite}\n\n# Note: {rec}"


def ask_ai(prompt, max_tokens=800, temperature=0.2):
    """Call OpenRouter trying primary then fallback models."""
    last_err = None
    models = []
    for m in FALLBACK_MODELS:
        if m and m not in models:
            models.append(m)

    for model in models:
        try:
            response = _get_client().chat.completions.create(
                model=model,
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": prompt},
                ],
                temperature=temperature,
                max_tokens=max_tokens,
            )
            content = response.choices[0].message.content
            if content and str(content).strip():
                return str(content).strip()
        except Exception as e:
            print(f"OpenRouter Error ({model}):", repr(e))
            last_err = e
            continue

    if last_err:
        raise last_err
    raise RuntimeError("Empty AI response")


def _extract_json_array(text):
    if not text:
        return None
    cleaned = text.strip()
    cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s*```$", "", cleaned)
    cleaned = cleaned.strip()

    try:
        data = json.loads(cleaned)
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            return [data]
    except Exception:
        pass

    start = cleaned.find("[")
    end = cleaned.rfind("]")
    if start != -1 and end > start:
        try:
            return json.loads(cleaned[start : end + 1])
        except Exception:
            pass

    objs = re.findall(r"\{[^{}]*\}", cleaned, flags=re.DOTALL)
    parsed = []
    for obj in objs:
        try:
            parsed.append(json.loads(obj))
        except Exception:
            continue
    return parsed or None


def _normalize_ai_item(item, finding):
    if not isinstance(item, dict):
        item = {}
    reasoning = (item.get("reasoning") or "").strip()
    rewrite = (item.get("secure_rewrite") or item.get("secure_code") or "").strip()

    bad_reason = (not reasoning) or ("unavailable" in reasoning.lower()) or reasoning.lower() in ("n/a", "none")
    bad_rewrite = (not rewrite) or ("unavailable" in rewrite.lower()) or rewrite.lower() in ("n/a", "none")

    if bad_reason:
        reasoning = local_reasoning(finding)
    if bad_rewrite:
        rewrite = local_secure_rewrite(finding)

    return {
        "reasoning": reasoning,
        "secure_rewrite": rewrite,
        "fix_priority": item.get("fix_priority") or finding.get("severity") or "Medium",
        "owasp": item.get("owasp") or finding.get("owasp") or "",
        "confidence": item.get("confidence", 80),
    }


def _analyze_one(finding):
    prompt = (
        "Return ONLY a valid JSON object (no markdown) with keys "
        "reasoning, secure_rewrite, fix_priority, owasp, confidence.\n\n"
        f"Issue: {finding.get('issue')}\n"
        f"Severity: {finding.get('severity')}\n"
        f"Code: {finding.get('code')}\n"
        f"Recommendation: {finding.get('recommendation')}\n\n"
        "reasoning: 2-4 sentences on danger and impact.\n"
        "secure_rewrite: secure code snippet replacing the vulnerable pattern.\n"
    )
    try:
        answer = ask_ai(prompt, max_tokens=500, temperature=0.2)
        data = _extract_json_array(answer)
        if data:
            return _normalize_ai_item(data[0], finding)
        try:
            cleaned = answer.replace("```json", "").replace("```", "").strip()
            obj = json.loads(cleaned)
            return _normalize_ai_item(obj, finding)
        except Exception:
            return _normalize_ai_item({"reasoning": answer[:500], "secure_rewrite": ""}, finding)
    except Exception as e:
        print("Per-item AI error:", e)
        return _normalize_ai_item({}, finding)


def generate_reasoning(finding):
    try:
        return ask_ai(
            "Explain why this is dangerous, real-world impact, and attacker misuse "
            "(under 150 words).\n"
            f"Issue: {finding.get('issue')}\nSeverity: {finding.get('severity')}\n"
            f"Code: {finding.get('code')}\nRecommendation: {finding.get('recommendation')}"
        )
    except Exception:
        return local_reasoning(finding)


def generate_secure_rewrite(finding):
    try:
        return ask_ai(
            "Rewrite this securely. Return secure code and a short note.\n"
            f"Issue: {finding.get('issue')}\nCode: {finding.get('code')}\n"
            f"Recommendation: {finding.get('recommendation')}"
        )
    except Exception:
        return local_secure_rewrite(finding)


def generate_executive_summary(findings, use_ai=False):
    if not findings:
        return "No vulnerabilities found."

    counts = {}
    for f in findings:
        sev = f.get("severity", "Low")
        counts[sev] = counts.get(sev, 0) + 1
    parts = [f"{k}: {v}" for k, v in counts.items() if v]
    top = [f.get("issue", "Issue") for f in findings[:5]]
    local = (
        f"Overall Security Risk: {len(findings)} issue(s) detected "
        f"({', '.join(parts)}). "
        f"Top issues: {', '.join(top)}. "
        "Prioritize Critical and High findings first — remove hardcoded secrets, "
        "use parameterized queries, and avoid unsafe eval/exec/shell patterns. "
        "Re-scan after remediation."
    )
    if not use_ai:
        return local
    try:
        return ask_ai(
            SUMMARY_PROMPT.format(findings=json.dumps(findings[:20], indent=2)),
            max_tokens=500,
            temperature=0.2,
        )
    except Exception as e:
        print("Summary AI error:", e)
        return local



def generate_full_analysis(findings, use_ai=False):
    """
    Enrich findings with reasoning + secure rewrite.
    Default use_ai=False for instant responses (local templates).
    Set use_ai=True only when you explicitly want OpenRouter calls.
    """
    if not findings:
        return []

    results = [_normalize_ai_item({}, f) for f in findings]

    if not use_ai:
        return results

    # Optional AI enhancement (slow — network bound)
    try:
        slim = []
        for f in findings[:15]:  # hard cap to avoid long waits
            slim.append({
                "issue": f.get("issue"),
                "severity": f.get("severity"),
                "line": f.get("line"),
                "code": (f.get("code") or "")[:200],
                "recommendation": f.get("recommendation"),
                "rule_id": f.get("rule_id", ""),
            })
        # single batch only
        prompt = FULL_ANALYSIS_PROMPT.format(findings=json.dumps(slim, indent=2))
        answer = ask_ai(prompt, max_tokens=2000)
        parsed = _extract_json_array(answer)
        if parsed:
            for j, item in enumerate(parsed):
                if j >= len(results):
                    break
                enhanced = _normalize_ai_item(item, findings[j])
                if enhanced.get("reasoning") and "unavailable" not in enhanced["reasoning"].lower():
                    results[j]["reasoning"] = enhanced["reasoning"]
                if enhanced.get("secure_rewrite") and "unavailable" not in enhanced["secure_rewrite"].lower():
                    results[j]["secure_rewrite"] = enhanced["secure_rewrite"]
    except Exception as e:
        print("AI enhancement skipped:", e)

    for i, f in enumerate(findings):
        results[i] = _normalize_ai_item(results[i], f)
    return results



def _summarize_findings_for_chat(findings, limit=12):
    """Compact list of findings for prompts and local answers."""
    if not findings:
        return []
    slim = []
    for f in findings[:limit]:
        slim.append({
            "issue": f.get("issue"),
            "severity": f.get("severity"),
            "line": f.get("line"),
            "file": f.get("file") or "",
            "code": (f.get("code") or "")[:160],
            "recommendation": f.get("recommendation"),
            "rule_id": f.get("rule_id") or f.get("rule") or "",
            "owasp": f.get("owasp") or "",
        })
    return slim


def _local_chat_answer(question, findings):
    """
    Deterministic cybersecurity answers when OpenRouter is down or rate-limited.
    Uses last scan findings when available; otherwise general AppSec guidance.
    """
    q = (question or "").strip()
    q_lower = q.lower()
    findings = findings or []

    about_scan = any(
        k in q_lower
        for k in (
            "finding", "scan", "vulnerabilit", "issue", "risk", "summary",
            "what did you find", "what was found", "my code", "this project",
            "priorit", "fix first", "most critical", "how many",
        )
    )

    if findings and (about_scan or not q):
        counts = {}
        for f in findings:
            sev = f.get("severity") or "Low"
            counts[sev] = counts.get(sev, 0) + 1
        order = ["Critical", "High", "Medium", "Low"]
        breakdown = ", ".join(f"{s}: {counts[s]}" for s in order if counts.get(s))
        lines = [
            f"From your last scan I see {len(findings)} issue(s) ({breakdown or 'mixed severities'}).",
            "",
            "Priority order (fix Critical/High first):",
        ]
        ranked = sorted(
            findings,
            key=lambda x: {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}.get(
                x.get("severity"), 4
            ),
        )
        for i, f in enumerate(ranked[:8], 1):
            where = f.get("file") or f"line {f.get('line', '?')}"
            lines.append(
                f"{i}. [{f.get('severity', '?')}] {f.get('issue', 'Issue')} "
                f"({where}) — {f.get('recommendation') or 'Follow secure coding guidance.'}"
            )
        if len(ranked) > 8:
            lines.append(f"...and {len(ranked) - 8} more. Ask about a specific issue for detail.")
        lines.append("")
        lines.append(
            "Tip: remove hardcoded secrets, use parameterized queries, avoid eval/exec/"
            "shell=True, and disable debug mode in production."
        )
        return "\n".join(lines)

    topic_answers = [
        (
            ("sql injection", "sqli", "parameterized", "prepared statement"),
            "SQL injection happens when user input is concatenated into SQL. "
            "Attackers can bypass login, read or modify data, or drop tables (OWASP A03:2021).\n\n"
            "Fix: always use parameterized queries / bound parameters, e.g.\n"
            "  cursor.execute(\"SELECT * FROM users WHERE id = ?\", (user_id,))\n"
            "Never build SQL with string + or f-strings from request data. Prefer an ORM "
            "with bound parameters. Validate types (int for IDs) as defense in depth.",
        ),
        (
            ("xss", "cross-site", "innerhtml", "cross site"),
            "Cross-site scripting (XSS) lets attackers run script in a victim's browser, "
            "steal sessions, or perform actions as the user (OWASP A03:2021).\n\n"
            "Fix: treat all user content as untrusted. Prefer textContent over innerHTML; "
            "if HTML is required, sanitize with a vetted library and a strict allow-list. "
            "Set Content-Security-Policy, use HttpOnly/Secure cookies, and encode output "
            "for the correct context (HTML, attribute, JS, URL).",
        ),
        (
            ("hardcoded", "secret", "api key", "password", "credential", "jwt secret"),
            "Hardcoded secrets in source or client bundles are routinely leaked via git "
            "history, CI logs, and public repos (OWASP A02:2021).\n\n"
            "Fix: load secrets from environment variables or a secrets manager "
            "(e.g. password = os.environ.get(\"DB_PASSWORD\")). Rotate any key that was "
            "ever committed, restrict key scope, and add secret scanning to CI.",
        ),
        (
            ("command injection", "os.system", "subprocess", "shell=true"),
            "Command injection occurs when untrusted input reaches a shell "
            "(os.system, subprocess with shell=True).\n\n"
            "Fix: use subprocess with a argument list and shell=False, e.g.\n"
            "  subprocess.run([\"ls\", path], shell=False)\n"
            "Validate/allow-list inputs. Prefer library APIs over shelling out.",
        ),
        (
            ("eval", "exec(", "code injection", "rce"),
            "eval() and exec() execute arbitrary code from strings. If the string "
            "includes user input, attackers get remote code execution.\n\n"
            "Fix: never eval/exec untrusted data. For data, use json.loads or "
            "ast.literal_eval. For dynamic behavior, use explicit maps of allowed "
            "operations instead of executing strings.",
        ),
        (
            ("pickle", "deserialize", "yaml.load"),
            "Unsafe deserialization (pickle.loads, yaml.load without SafeLoader) can "
            "execute code while loading data (OWASP A08:2021).\n\n"
            "Fix: use json for interchange; for YAML use yaml.safe_load(). Never "
            "unpickle data from untrusted sources.",
        ),
        (
            ("md5", "sha1", "weak hash", "bcrypt", "password hash"),
            "MD5 and SHA-1 are weak for security-sensitive hashing. They must not be "
            "used for passwords.\n\n"
            "Fix: use bcrypt, scrypt, or argon2 for passwords; SHA-256/SHA-3 for "
            "integrity hashes. Use the secrets module for tokens, not random.",
        ),
        (
            ("debug", "flask debug", "debug=true"),
            "Debug mode in production can expose stack traces and interactive "
            "debuggers (OWASP A05:2021).\n\n"
            "Fix: set DEBUG = False in production and control it only via environment "
            "config. Do not ship debug toolbars to public sites.",
        ),
        (
            ("owasp", "top 10", "top10"),
            "OWASP Top 10 (2021) highlights the most critical web risks, including: "
            "A01 Broken Access Control, A02 Cryptographic Failures, A03 Injection, "
            "A04 Insecure Design, A05 Security Misconfiguration, A06 Vulnerable "
            "Components, A07 Identification/Auth Failures, A08 Software & Data "
            "Integrity Failures, A09 Logging/Monitoring Failures, A10 SSRF.\n\n"
            "Map each finding in VulnAI to these categories and fix Critical/High first.",
        ),
        (
            ("https", "http://", "tls", "ssl"),
            "Plain HTTP can be intercepted (MITM). Send credentials, tokens, and "
            "personal data only over HTTPS/TLS. Redirect HTTP to HTTPS, enable HSTS, "
            "and keep certificates valid.",
        ),
        (
            ("csrf", "cross-site request"),
            "CSRF tricks a logged-in browser into sending state-changing requests. "
            "Mitigate with anti-CSRF tokens, SameSite cookies, and avoiding "
            "GET for state changes.",
        ),
        (
            ("auth", "authentication", "authorization", "access control"),
            "Broken authentication/authorization is a top cause of breaches (OWASP A01/A07). "
            "Use proven libraries, strong password hashing, MFA where possible, short-lived "
            "tokens, and enforce authorization on every sensitive action server-side — "
            "never only in the UI.",
        ),
    ]

    for keys, answer in topic_answers:
        if any(k in q_lower for k in keys):
            if findings:
                related = [
                    f for f in findings
                    if any(
                        k in (f.get("issue") or "").lower()
                        or k in (f.get("rule_id") or "").lower()
                        for k in keys
                    )
                ]
                if related:
                    answer += (
                        f"\n\nIn your last scan, {len(related)} related finding(s) matched "
                        f"this topic (e.g. {related[0].get('issue')} at severity "
                        f"{related[0].get('severity')}). Apply the fix above to those locations first."
                    )
            return answer

    if findings:
        top = findings[0]
        return (
            f"You asked: \"{q}\"\n\n"
            f"I can help with secure coding, OWASP topics, and your scan results. "
            f"Your last scan reported {len(findings)} issue(s); highest priority example: "
            f"[{top.get('severity')}] {top.get('issue')} — "
            f"{top.get('recommendation') or 'follow the recommendation in the report'}.\n\n"
            "Ask more specifically, for example:\n"
            "- \"Summarize my findings\"\n"
            "- \"How do I fix SQL injection?\"\n"
            "- \"What should I fix first?\"\n"
            "- \"Explain the hardcoded password issue\""
        )

    return (
        f"You asked: \"{q}\"\n\n"
        "I am VulnAI's cybersecurity assistant. I can explain vulnerabilities "
        "(SQL injection, XSS, secrets exposure, command injection, weak crypto, etc.), "
        "map issues to OWASP Top 10, and recommend concrete fixes.\n\n"
        "Upload or paste code to run a scan, then ask about the results — or ask a "
        "general security question such as \"How do I prevent XSS?\" or "
        "\"What is the OWASP Top 10?\""
    )


def chat_with_ai(question, findings):
    """
    Answer user questions about scan results and cybersecurity.
    Tries OpenRouter first; always falls back to a useful local answer
    (never returns 'AI reasoning unavailable' or empty placeholders).
    """
    findings = findings or []
    slim = _summarize_findings_for_chat(findings)
    prompt = CHAT_PROMPT.format(
        findings=json.dumps(slim, indent=2) if slim else "[]",
        question=question or "",
    )

    try:
        answer = ask_ai(prompt, max_tokens=700, temperature=0.3)
        if answer and str(answer).strip():
            text = str(answer).strip()
            bad = (
                "unavailable",
                "i cannot",
                "i can't assist",
                "as an ai language model i cannot",
                "no response",
            )
            low = text.lower()
            if not any(b in low for b in bad) and len(text) > 12:
                return text
    except Exception as e:
        print("Chat AI Error:", e)

    return _local_chat_answer(question, findings)
