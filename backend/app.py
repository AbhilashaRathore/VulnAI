from flask import (
    Flask,
    render_template,
    request,
    jsonify,
    session,
    redirect,
    url_for,
)
import os
import re
import zipfile
from functools import wraps
from scanner.security_scanner import scan_code_full, scan_multiple_sources
from ai.ai_service import (
    generate_executive_summary,
    generate_full_analysis,
    chat_with_ai,
)
from werkzeug.utils import secure_filename
from config import (
    UPLOAD_FOLDER,
    HOST,
    PORT,
    DEBUG,
    SUPPORTED_EXTENSIONS,
    SECRET_KEY,
)
from services.scan_service import (
    scan_file,
    process_scan,
    process_multiple_files,
)
from github.github_service import (
    clone_repository,
    get_source_files,
)
from reports.report_service import generate_pdf_report
from scanner.rules import RULES
import shutil
from db import (
    list_chats,
    get_chat,
    create_chat,
    update_chat,
    delete_chat,
    make_title_from_text,
    create_user,
    authenticate_user,
    get_user_by_id,
)


BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "..", "templates"),
    static_folder=os.path.join(BASE_DIR, "..", "templates"),
)
app.secret_key = SECRET_KEY
latest_findings = []


# ==========================================
# Configuration
# ==========================================

app.config["UPLOAD_FOLDER"] = str(UPLOAD_FOLDER)
app.config["SECRET_KEY"] = SECRET_KEY
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


# ==========================================
# Auth helpers
# ==========================================

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        user = current_user()
        if not user:
            # Stale cookie / deleted user → clear session to break redirect loops
            session.clear()
            if request.path.startswith("/api/") or request.is_json:
                return jsonify({"success": False, "error": "Authentication required"}), 401
            return redirect(url_for("login_page"))
        return f(*args, **kwargs)
    return decorated


def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    user = get_user_by_id(uid)
    if not user:
        # User id in cookie but not in DB
        session.clear()
        return None
    return user


# ==========================================
# Auth pages & API
# ==========================================

@app.route("/login", methods=["GET"])
def login_page():
    # Only redirect home if the session maps to a real user
    if current_user():
        return redirect(url_for("home"))
    session.clear()
    return render_template("auth.html", mode="login")


@app.route("/register", methods=["GET"])
def register_page():
    if current_user():
        return redirect(url_for("home"))
    session.clear()
    return render_template("auth.html", mode="register")


@app.route("/api/auth/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip()
    password = data.get("password") or ""
    user, err = create_user(name, email, password)
    if err:
        return jsonify({"success": False, "error": err}), 400
    session["user_id"] = user["id"]
    session["user_name"] = user["name"]
    session["user_email"] = user["email"]
    return jsonify({"success": True, "user": user})


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip()
    password = data.get("password") or ""
    user, err = authenticate_user(email, password)
    if err:
        return jsonify({"success": False, "error": err}), 401
    session["user_id"] = user["id"]
    session["user_name"] = user["name"]
    session["user_email"] = user["email"]
    return jsonify({"success": True, "user": user})


@app.route("/api/auth/logout", methods=["POST", "GET"])
def api_logout():
    session.clear()
    if request.method == "GET":
        return redirect(url_for("login_page"))
    return jsonify({"success": True})


@app.route("/api/auth/me", methods=["GET"])
def api_me():
    user = current_user()
    if not user:
        session.clear()
        return jsonify({"success": False, "authenticated": False}), 401
    return jsonify({"success": True, "authenticated": True, "user": user})


# ==========================================
# Home (protected)
# ==========================================

@app.route("/")
@login_required
def home():
    user = current_user()
    return render_template("index.html", user=user)


# ==========================================
# Analyze Code
# ==========================================


def _extract_github_urls(*texts):
    """Find GitHub repo URLs or owner/repo refs inside free text."""
    found = []
    seen = set()
    patterns = [
        r"https?://(?:www\.)?github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?(?:/[\w./?%&=-]*)?",
        r"git@github\.com:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?",
        r"(?:^|[\s,;])([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:$|[\s,;])",
    ]
    for text in texts:
        if not text:
            continue
        raw = str(text)
        for pat in patterns:
            for m in re.finditer(pat, raw, flags=re.I):
                cand = m.group(0).strip().strip(",;")
                # bare owner/repo from group
                if m.lastindex:
                    cand = m.group(1) if not cand.startswith("http") and "git@" not in cand.lower() else cand
                cand = cand.strip()
                # skip if looks like a file path
                if "/" not in cand:
                    continue
                key = cand.lower().rstrip("/")
                if key in seen:
                    continue
                # must look like github or owner/repo with 2 segments
                if "github.com" in key or "git@github" in key or (
                    cand.count("/") == 1 and not cand.startswith(".")
                ):
                    seen.add(key)
                    found.append(cand)
    return found


def _is_supported_source(name: str) -> bool:
    """Return True if filename has a supported extension."""
    if not name or name.endswith("/"):
        return False
    # skip common junk paths inside zips/folders
    lower = name.replace("\\", "/").lower()
    skip_parts = (
        "node_modules/", "__pycache__/", ".git/", "venv/", ".venv/",
        "dist/", "build/", ".next/", "target/",
    )
    for part in skip_parts:
        if part in lower:
            return False
    ext = os.path.splitext(name)[1].lower()
    return ext in SUPPORTED_EXTENSIONS


@app.route("/analyze", methods=["POST"])
@login_required
def analyze():
    """Analyze pasted code and/or uploaded files, ZIP, folder, GitHub repo."""
    global latest_findings

    try:
        import io

        prompt = (request.form.get("prompt") or "").strip()
        pasted_code = (request.form.get("code") or "").strip()
        github = (request.form.get("github") or "").strip()

        files = request.files.getlist("files")
        zips = request.files.getlist("zips")
        folders = request.files.getlist("folders")

        # If user pasted a GitHub URL in the main text box, treat it as a repo scan
        if not github:
            detected = _extract_github_urls(prompt, pasted_code)
            if detected:
                github = detected[0]
                print("GITHUB auto-detected from text:", github)
                # Do not scan the URL string itself as source code
                def _strip_url(s, url):
                    if not s:
                        return s
                    return s.replace(url, "").strip()
                prompt = _strip_url(prompt, github)
                pasted_code = _strip_url(pasted_code, github)
                # also strip bare variants
                for d in detected[1:]:
                    prompt = _strip_url(prompt, d)
                    pasted_code = _strip_url(pasted_code, d)

        print("\n========== UPLOAD DEBUG ==========")
        print("PROMPT len:", len(prompt), "CODE len:", len(pasted_code))
        print("FILES :", [f.filename for f in files])
        print("ZIPS  :", [z.filename for z in zips])
        print("FOLDER:", [f.filename for f in folders])
        print("GITHUB:", github)
        print("==================================\n")

        # Each entry is scanned independently so line numbers match the real file.
        # sources: list of {"name": str, "code": str}
        sources = []

        if pasted_code:
            sources.append({"name": "pasted_code", "code": pasted_code})
        if prompt and prompt != pasted_code:
            # treat free-text prompt as its own unit only if it looks like code
            sources.append({"name": "prompt", "code": prompt})

        # ---- individual files ----
        for f in files:
            if not f or not f.filename:
                continue
            try:
                content = f.read().decode("utf-8", errors="ignore")
                sources.append({"name": f.filename, "code": content})
            except Exception as e:
                print("File read error:", f.filename, e)

        # ---- ZIP archives ----
        for zip_file in zips:
            if not zip_file or not zip_file.filename:
                continue
            try:
                raw = zip_file.read()
                archive = zipfile.ZipFile(io.BytesIO(raw))
                for name in archive.namelist():
                    if not _is_supported_source(name):
                        continue
                    try:
                        content = archive.read(name).decode("utf-8", errors="ignore")
                        sources.append({"name": name, "code": content})
                    except Exception:
                        pass
            except Exception as e:
                print("ZIP error:", e)

        # ---- folder upload (webkitdirectory) ----
        for f in folders:
            if not f or not f.filename:
                continue
            rel = f.filename
            if not _is_supported_source(rel):
                continue
            try:
                content = f.read().decode("utf-8", errors="ignore")
                sources.append({"name": rel, "code": content})
            except Exception as e:
                print("Folder file error:", rel, e)

        # ---- GitHub fetch (ZIP archive preferred, git clone fallback) ----
        github_error = None
        if github:
            try:
                clone_folder = os.path.join(str(app.config["UPLOAD_FOLDER"]), "github_repo")
                if os.path.exists(clone_folder):
                    shutil.rmtree(clone_folder, ignore_errors=True)

                clone_repository(github, clone_folder)
                repo_files = get_source_files(clone_folder, SUPPORTED_EXTENSIONS)

                if not repo_files:
                    github_error = (
                        "Repository downloaded but no supported source files were found. "
                        "Supported extensions: " + ", ".join(sorted(SUPPORTED_EXTENSIONS))
                    )
                    print("GitHub:", github_error)
                else:
                    # Fast path: cap files so large repos finish in seconds
                    max_files = 80
                    loaded = 0
                    for path in repo_files[:max_files]:
                        try:
                            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                                content = fh.read()
                            if not content.strip():
                                continue
                            # Cap per-file content used for scanning
                            if len(content) > 150_000:
                                content = content[:150_000]
                            rel = os.path.relpath(path, clone_folder).replace("\\", "/")
                            sources.append({"name": rel, "code": content})
                            loaded += 1
                        except Exception as read_err:
                            print("GitHub file read error:", path, read_err)
                    print(f"GitHub: loaded {loaded}/{len(repo_files)} source file(s) (cap {max_files})")
            except Exception as e:
                github_error = str(e)
                print("GitHub fetch error:", e)

        # Drop empty sources
        sources = [s for s in sources if (s.get("code") or "").strip()]
        print("===== SOURCES =====", len(sources), [s["name"] for s in sources[:30]])

        if not sources:
            msg = "No code provided."
            if github_error:
                msg = f"No code provided. GitHub error: {github_error}"
            return jsonify({
                "findings": [],
                "summary": msg,
                "risk_score": {"score": 100, "risk_level": "Low Risk"},
                "error": github_error,
            })

        report = scan_multiple_sources(sources)
        findings = report.get("findings", [])

        formatted = []
        for item in findings:
            formatted.append({
                "issue": item.get("issue", "Unknown"),
                "severity": item.get("severity", "Low"),
                "line": item.get("line", "-"),
                "file": item.get("file") or "",
                "code": item.get("code", "") or item.get("matched_text", ""),
                "recommendation": item.get(
                    "recommendation", "No recommendation available."
                ),
                "owasp": item.get("owasp", ""),
                "rule_id": item.get("rule_id", ""),
            })

        latest_findings = formatted
        try:
            session["latest_findings"] = formatted
        except Exception:
            pass

        # Fast local enrichment only (no OpenRouter wait during scan)
        from ai.ai_service import local_reasoning, local_secure_rewrite

        # Enrich quickly (local templates — no network AI during scan)
        for finding in formatted[:120]:
            finding["reasoning"] = local_reasoning(finding)
            finding["secure_rewrite"] = local_secure_rewrite(finding)
        for finding in formatted[120:]:
            finding["reasoning"] = finding.get("recommendation") or "See recommendation."
            finding["secure_rewrite"] = "# Apply the recommendation above."

        summary = generate_executive_summary(formatted, use_ai=False)

        risk_score = report.get("risk_score") or {
            "score": 100,
            "risk_level": "Low Risk",
        }

        return jsonify({
            "findings": formatted,
            "summary": summary,
            "risk_score": risk_score,
            "files_scanned": len(sources),
            "error": github_error,
        })

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({
            "findings": [],
            "summary": "",
            "risk_score": {"score": 0, "risk_level": "Unknown"},
            "error": str(e),
        }), 500


           


# ==========================================
# Upload File
# ==========================================

@app.route("/upload", methods=["POST"])
def upload():

    if "file" not in request.files:
        return jsonify({"error": "No file selected"}), 400

    file = request.files["file"]

    if file.filename == "":
        return jsonify({"error": "No file selected"}), 400

    filename = secure_filename(file.filename)

    filepath = os.path.join(app.config["UPLOAD_FOLDER"], filename)

    file.save(filepath)

    report = process_scan(filepath)

    return jsonify({

        "message": "Uploaded Successfully",

        "filename": filename,

        "findings": report["findings"],

        "summary": report["summary"],

        "risk_score": report["risk_score"],
        "ai_summary": report["summary_text"]

    })

# ==========================================
# Upload ZIP
# ==========================================
# ==========================================
# Upload ZIP
# ==========================================

@app.route("/upload_zip", methods=["POST"])
def upload_zip():

    if "zip" not in request.files:
        return jsonify({"error": "No ZIP selected"}), 400

    file = request.files["zip"]

    filename = secure_filename(file.filename)

    zip_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)

    file.save(zip_path)

    extract_folder = os.path.join(app.config["UPLOAD_FOLDER"], "project")

    if os.path.exists(extract_folder):
        shutil.rmtree(extract_folder)

    os.makedirs(extract_folder)

    with zipfile.ZipFile(zip_path, "r") as zip_ref:
        zip_ref.extractall(extract_folder)

    filepaths = []

    for root, dirs, files in os.walk(extract_folder):

        for file in files:

            filepaths.append(
                os.path.join(root, file)
        )

    report = process_multiple_files(
        filepaths,
        extract_folder
    )

           

    return jsonify({

    "message": "ZIP Extracted Successfully",

    "findings": report["findings"],

    "summary": report["summary"],

    "risk_score": report["risk_score"]

})

             

# ==========================================
# Upload Folder
# ==========================================

@app.route("/upload_folder", methods=["POST"])
def upload_folder():

    files = request.files.getlist("files")

    all_findings = []

    total_summary = {
        "total_findings": 0,
        "severity_counts": {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0
        }
    }

    total_score = 0

    count = 0

    for file in files:

        if file.filename == "":
            continue

        filename = secure_filename(file.filename)

        path = os.path.join(app.config["UPLOAD_FOLDER"], filename)

        os.makedirs(os.path.dirname(path), exist_ok=True)

        file.save(path)

        report = process_scan(path)

        findings = report["findings"]

        for item in findings:
            item["file"] = filename

        saved_files = []

        count = 0

        for file in files:

            if file.filename == "":
                continue

        filename = secure_filename(file.filename)

        path = os.path.join(
        app.config["UPLOAD_FOLDER"],
        filename
        )

        os.makedirs(
        os.path.dirname(path),
        exist_ok=True
        )

        file.save(path)

        saved_files.append(path)

        count += 1

    report = process_multiple_files(saved_files)

    return jsonify({

    "message": f"{count} files uploaded successfully.",

    "findings": report["findings"],

    "summary": report["summary"],

    "risk_score": report["risk_score"]

    })
# ==========================================
# ==========================================
# Scan File
# ==========================================


        

       


# ==========================================
# Future GitHub Analysis
# ==========================================

@app.route("/github", methods=["POST"])
def github():

    data = request.get_json()

    repo = data.get("repo", "").strip()

    if not repo:

        return jsonify({
            "error": "Repository URL required."
        }), 400

    try:

        download_folder = os.path.join(
            app.config["UPLOAD_FOLDER"],
            "github_repo"
        )

        clone_repository(
            repo,
            download_folder
        )

        files = get_source_files(
            download_folder,
            SUPPORTED_EXTENSIONS
        )

        report = process_multiple_files(
            files,
            download_folder
        )

        return jsonify({

            "message": "Repository scanned successfully.",

            "total_files": len(files),

            "findings": report["findings"],

            "summary": report["summary"],

            "risk_score": report["risk_score"]

        })

    except Exception as e:

        return jsonify({

            "error": str(e)

        }), 500

@app.route("/chat", methods=["POST"])
@login_required
def chat():
    data = request.get_json(silent=True) or {}
    question = (data.get("question") or "").strip()

    if not question:
        return jsonify({"answer": "Please ask a question about cybersecurity or your scan results."})

    # Prefer session findings (works across Render workers); fall back to in-memory
    findings = session.get("latest_findings") or latest_findings or []
    # Also accept findings sent from the client (optional, for reliability)
    client_findings = data.get("findings")
    if isinstance(client_findings, list) and client_findings:
        findings = client_findings

    try:
        answer = chat_with_ai(question, findings)
    except Exception as e:
        print("Chat route error:", e)
        answer = (
            "I can still help with cybersecurity guidance. "
            "Ask about SQL injection, XSS, hardcoded secrets, OWASP Top 10, "
            "or run a scan and ask: summarize my findings."
        )

    if not answer or "unavailable" in str(answer).lower():
        from ai.ai_service import _local_chat_answer
        answer = _local_chat_answer(question, findings)

    return jsonify({"answer": answer, "success": True})

@app.route("/download-report", methods=["POST"])
@login_required
def download_report():
    """Generate a PDF report and return it as a file download."""
    from flask import send_file
    from config import REPORT_FOLDER
    import traceback

    report = request.get_json(silent=True) or {}
    print("download-report findings:", len((report.get("findings") or [])))

    try:
        path = generate_pdf_report(report, str(REPORT_FOLDER))
    except Exception as e:
        traceback.print_exc()
        return jsonify({"success": False, "error": str(e)}), 500

    if not path or not os.path.exists(path):
        return jsonify({"success": False, "error": "Report file missing"}), 500

    # Force PDF content type when applicable
    if str(path).lower().endswith(".pdf"):
        mimetype = "application/pdf"
        download_name = "vulnai-report.pdf"
    else:
        mimetype = "text/plain"
        download_name = "vulnai-report.txt"

    return send_file(
        path,
        as_attachment=True,
        download_name=download_name,
        mimetype=mimetype,
        max_age=0,
    )


@app.route("/api/health", methods=["GET"])
def api_health():
    return jsonify({
        "status": "ok"
    }), 200

@app.route("/api/rules", methods=["GET"])
def api_rules():

    return jsonify({
        "success": True,
        "total_rules": len(RULES),
        "rules": list(RULES.keys())
    }), 200

@app.route("/api/scan", methods=["POST"])
def api_scan():

    if not request.is_json:
        return jsonify({
            "success": False,
            "error": "Request must be JSON"
        }), 400

    data = request.get_json()

    code = data.get("code")

    if code is None:
        return jsonify({
            "success": False,
            "error": "Missing code field"
        }), 400

    if code.strip() == "":
        return jsonify({
            "success": False,
            "error": "Code cannot be empty"
        }), 400

    report = scan_code_full(code)

    return jsonify({
        "success": True,
        "findings": report["findings"],
        "summary": report["summary"],
        "risk_score": report["risk_score"]
    }), 200

# ==========================================
# Chat History API (SQLite, per-user)
# ==========================================

@app.route("/api/chats", methods=["GET"])
@login_required
def api_list_chats():
    uid = session["user_id"]
    return jsonify({"success": True, "chats": list_chats(uid)})


@app.route("/api/chats", methods=["POST"])
@login_required
def api_create_chat():
    uid = session["user_id"]
    data = request.get_json(silent=True) or {}
    title = data.get("title") or "New Analysis"
    messages = data.get("messages") or []
    attachments = data.get("attachments") or []
    chat = create_chat(
        user_id=uid,
        title=title,
        messages=messages,
        attachments=attachments,
    )
    return jsonify({"success": True, "chat": chat}), 201


@app.route("/api/chats/<int:chat_id>", methods=["GET"])
@login_required
def api_get_chat(chat_id):
    uid = session["user_id"]
    chat = get_chat(chat_id, uid)
    if not chat:
        return jsonify({"success": False, "error": "Chat not found"}), 404
    return jsonify({"success": True, "chat": chat})


@app.route("/api/chats/<int:chat_id>", methods=["PUT", "PATCH"])
@login_required
def api_update_chat(chat_id):
    uid = session["user_id"]
    data = request.get_json(silent=True) or {}
    chat = update_chat(
        chat_id,
        uid,
        title=data.get("title"),
        messages=data.get("messages"),
        attachments=data.get("attachments"),
    )
    if not chat:
        return jsonify({"success": False, "error": "Chat not found"}), 404
    return jsonify({"success": True, "chat": chat})


@app.route("/api/chats/<int:chat_id>", methods=["DELETE"])
@login_required
def api_delete_chat(chat_id):
    uid = session["user_id"]
    if not delete_chat(chat_id, uid):
        return jsonify({"success": False, "error": "Chat not found"}), 404
    return jsonify({"success": True})


@app.route("/api/title", methods=["POST"])
@login_required
def api_make_title():
    data = request.get_json(silent=True) or {}
    text = data.get("text", "")
    return jsonify({"success": True, "title": make_title_from_text(text)})


# ==========================================
# Run Server
# ==========================================

if __name__ == "__main__":

    app.run(

        host=HOST,

        port=PORT,

        debug=DEBUG

    )