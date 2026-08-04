# VulnAI — AI Vulnerability Analyzer

## Run (Windows PowerShell)

```powershell
cd path\to\vulnai-fixed-v5\backend
pip install -r ../requirements.txt
python app.py
```

Open **http://127.0.0.1:5000** → Register / Login.

## How to scan

1. **Paste code** in the box and press Send
2. **Upload File / Folder / ZIP** via the **+** menu → Send
3. **GitHub repository** — any of these work:
   - Paste `https://github.com/owner/repo` in the **main input** and Send
   - Or **+** → GitHub field → paste URL → Enter → Send
   - Short form also works: `owner/repo`

You get the same output as file upload: severity, line, file path, recommendation, AI reasoning, secure rewrite, summary, Download JSON / PDF.

## Important for GitHub

- Repo must be **public** (ZIP download, no login).
- Internet required.
- Clean repos may show **0 findings** — that is expected.
- To test: upload `backend/vulnerable_code.py` or scan a repo that contains insecure patterns.

## What was fixed in v5

- GitHub URL in the **main chat input** is auto-detected and scanned like an attachment
- Same full findings + AI reasoning path as file upload
- More detection rules (secrets, DB passwords, private keys, shell=True)
- GitHub fetch via archive ZIP (Git optional fallback)
