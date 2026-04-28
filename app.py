import base64
import csv
import io
import ipaddress
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, jsonify, request, send_from_directory
from pypdf import PdfReader
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename


load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
DATASET_PATH = BASE_DIR / "dataset.csv"
MAX_FILE_SIZE = 5 * 1024 * 1024
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")

ALLOWED_EXTENSIONS = {".txt", ".pdf", ".eml"}
SUSPICIOUS_DOUBLE_EXTENSIONS = {
    "txt",
    "pdf",
    "eml",
    "exe",
    "js",
    "bat",
    "cmd",
    "com",
    "scr",
    "jar",
    "msi",
    "ps1",
    "php",
    "asp",
    "aspx",
    "html",
    "htm",
    "vbs",
    "sh",
}
ALLOWED_MIME_TYPES = {
    ".txt": {"text/plain"},
    ".pdf": {"application/pdf"},
    ".eml": {"message/rfc822", "text/plain", "application/octet-stream"},
}

app = Flask(__name__, static_folder=".", static_url_path="")
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_SIZE


def normalize_text(value):
    return re.sub(r"\s+", " ", str(value or "").lower().replace("\x00", " ")).strip()


def get_tokens(value):
    cleaned = re.sub(r"[^a-z0-9\s.:/@_-]", " ", normalize_text(value))
    return {token for token in cleaned.split() if len(token) > 2}


def clip_text(value, max_length=180):
    cleaned = re.sub(r"\s+", " ", str(value or "")).strip()
    return cleaned if len(cleaned) <= max_length else f"{cleaned[: max_length - 3]}..."


def calculate_overlap_score(source_tokens, comparison_tokens):
    if not source_tokens or not comparison_tokens:
        return 0.0
    matches = len(source_tokens.intersection(comparison_tokens))
    return matches / max(len(source_tokens), len(comparison_tokens))


def classify_by_score(phishing_score, spam_score, safe_score):
    if phishing_score >= spam_score and phishing_score >= safe_score:
        return "phishing"
    if spam_score >= safe_score:
        return "spam"
    return "safe"


def get_severity(score):
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def build_label_explanation(label):
    if label == "phishing":
        return "The content matches phishing-like language and dataset patterns commonly used to trick users into urgent actions or credential sharing."
    if label == "spam":
        return "The content resembles bulk, promotional, or low-trust messaging and aligns with spam-oriented examples in the dataset."
    return "The content does not strongly match known phishing or spam patterns from the dataset and suspicious indicators remain low."


def escape_base64_url(value):
    encoded = base64.b64encode(value.encode("utf-8")).decode("ascii")
    return encoded.replace("+", "-").replace("/", "_").rstrip("=")


def safe_json_error(message, status=400):
    return jsonify({"error": message}), status


def load_dataset():
    rows = []
    with DATASET_PATH.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.reader(handle)
        for row in reader:
            if len(row) < 3:
                continue
            sample_id, content, label = row[0], row[1], normalize_text(row[2])
            rows.append(
                {
                    "id": str(sample_id),
                    "label": label,
                    "content": content,
                    "normalized_content": normalize_text(content),
                    "tokens": get_tokens(content),
                }
            )
    return rows


DATASET = load_dataset()


def validate_filename(filename):
    cleaned = secure_filename(filename or "")
    suffix = Path(cleaned).suffix.lower()

    if not cleaned or suffix not in ALLOWED_EXTENSIONS:
        return False, "Only .txt, .pdf, and .eml files are allowed.", None

    parts = cleaned.split(".")
    if len(parts) > 2 and parts[-2].lower() in SUSPICIOUS_DOUBLE_EXTENSIONS:
        return False, "Double extensions are not allowed.", None

    return True, "", cleaned


def validate_file_signature(file_storage, extension):
    file_storage.stream.seek(0)
    header = file_storage.stream.read(8)
    file_storage.stream.seek(0)

    mimetype = (file_storage.mimetype or "").lower()
    if mimetype and mimetype not in ALLOWED_MIME_TYPES.get(extension, set()):
        if not (extension == ".eml" and mimetype.startswith("text/")):
            return False, "The uploaded file type does not match the allowed format."

    if extension == ".pdf" and not header.startswith(b"%PDF"):
        return False, "The uploaded file type does not match the allowed format."

    return True, ""


def extract_threat_indicators(text):
    checks = [
        (r"\burgent|immediately|promptly|asap\b", "Urgency language detected", 12, 4),
        (r"\b(click|verify|confirm|login|reset password|reactivate)\b", "Account-action language detected", 14, 2),
        (r"\b(payment|invoice|refund|zelle|paypal|gift card|bank|crypto)\b", "Payment or transfer language detected", 15, 4),
        (r"\btext me|reply by email|limited phone access\b", "Social-engineering contact pattern detected", 12, 2),
        (r"\bweekly stipend|work from home|internship|job availability\b", "Recruitment spam wording detected", 2, 14),
        (r"https?://|hxxps?://", "Link or URL present in content", 8, 4),
        (r"\bssn|password|date of birth|bank account|security code\b", "Sensitive data request detected", 18, 3),
    ]

    reasons = []
    phishing_boost = 0
    spam_boost = 0
    for pattern, reason, phishing, spam in checks:
        if re.search(pattern, text, re.IGNORECASE):
            reasons.append(reason)
            phishing_boost += phishing
            spam_boost += spam
    return reasons, phishing_boost, spam_boost


def analyze_text_content(text, file_meta):
    normalized = normalize_text(text)
    tokens = get_tokens(normalized)
    top_matches = []

    for row in DATASET:
        overlap = calculate_overlap_score(tokens, row["tokens"])
        substring_bonus = 0.35 if normalized and row["normalized_content"] and (
            normalized in row["normalized_content"] or row["normalized_content"] in normalized
        ) else 0.0
        score = min(1.0, overlap + substring_bonus)
        if score > 0.08:
            top_matches.append(
                {
                    "id": row["id"],
                    "label": row["label"],
                    "similarity": score,
                    "excerpt": clip_text(row["content"]),
                }
            )

    top_matches.sort(key=lambda item: item["similarity"], reverse=True)
    strongest_matches = top_matches[:3]

    indicator_reasons, phishing_boost, spam_boost = extract_threat_indicators(text)
    label_totals = {"phishing": 0.0, "spam": 0.0, "safe": 0.0}
    for match in strongest_matches:
        label_totals[match["label"]] += match["similarity"] * 100

    phishing_score = min(100, round(label_totals["phishing"] + phishing_boost))
    spam_score = min(100, round(label_totals["spam"] + spam_boost))
    safe_score = 92 if not strongest_matches and not indicator_reasons else max(5, 100 - max(phishing_score, spam_score))

    label = classify_by_score(phishing_score, spam_score, safe_score)
    score = safe_score if label == "safe" else max(phishing_score, spam_score)

    reasons = [
        f"Analyzed {file_meta['filename']} ({file_meta['extension'][1:].upper()}) securely in memory"
    ]
    if not normalized:
        reasons.append("The file did not contain extractable text")
    reasons.extend(indicator_reasons)
    reasons.extend(
        f"Matched {match['label']} dataset sample #{match['id']} with {match['similarity'] * 100:.1f}% similarity"
        for match in strongest_matches
    )
    if len(reasons) == 1:
        reasons.append("No strong phishing or spam indicators were found in the uploaded content")

    return {
        "type": "file",
        "target": file_meta["filename"],
        "score": score,
        "label": label,
        "severity": get_severity(score),
        "explanation": build_label_explanation(label),
        "reasons": reasons,
        "details": {
            "phishingScore": phishing_score,
            "spamScore": spam_score,
            "safeScore": safe_score,
            "extractedCharacters": len(normalized),
            "strongestMatches": strongest_matches,
        },
    }


def extract_file_text(file_storage, extension):
    file_storage.stream.seek(0)
    data = file_storage.stream.read()
    file_storage.stream.seek(0)

    if extension in {".txt", ".eml"}:
        return data.decode("utf-8", errors="ignore")

    if extension == ".pdf":
        reader = PdfReader(io.BytesIO(data))
        return "\n".join(page.extract_text() or "" for page in reader.pages)

    return ""


def normalize_target(value):
    trimmed = str(value or "").strip()
    if not trimmed:
        raise ValueError("URL or IP address is required.")
    if re.search(r"[<>{}]", trimmed):
        raise ValueError("Invalid characters detected in the input.")
    if re.search(r"\s", trimmed):
        raise ValueError("Spaces are not allowed. Enter a valid URL, domain, or IP address.")

    try:
        ipaddress.ip_address(trimmed)
        return "ip", trimmed
    except ValueError:
        pass

    has_scheme = bool(re.match(r"^https?://", trimmed, re.IGNORECASE))
    candidate = trimmed if has_scheme else f"http://{trimmed}"
    parsed = urllib.parse.urlparse(candidate)
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ValueError("Enter a valid URL, domain, or IP address.")

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        if "." not in hostname:
            raise ValueError("Enter a valid URL, domain, or IP address.")
        if hostname.startswith(".") or hostname.endswith(".") or ".." in hostname:
            raise ValueError("Enter a valid URL, domain, or IP address.")
        if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", hostname):
            raise ValueError("Enter a valid URL, domain, or IP address.")
        if any(part.startswith("-") or part.endswith("-") for part in hostname.split(".")):
            raise ValueError("Enter a valid URL, domain, or IP address.")

    if not has_scheme:
        if parsed.path in {"", "/"} and not parsed.params and not parsed.query and not parsed.fragment:
            return "domain", hostname

    return "url", urllib.parse.urlunparse(parsed)


def build_virustotal_result(target_type, target, attributes):
    stats = attributes.get("last_analysis_stats", {})
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    harmless = int(stats.get("harmless", 0))
    undetected = int(stats.get("undetected", 0))
    total = malicious + suspicious + harmless + undetected or 1
    reputation = int(attributes.get("reputation", 0) or 0)
    detection_ratio = (malicious + suspicious) / total
    raw_score = (detection_ratio * 100) + (malicious * 3) + (suspicious * 2)
    if reputation < 0:
        raw_score += min(20, abs(reputation))
    score = min(100, round(raw_score))

    if malicious >= 10 or detection_ratio >= 0.1 or reputation <= -10:
        label = "phishing"
    elif malicious > 0 or suspicious > 0 or reputation < 0:
        label = "spam"
    else:
        label = "safe"

    reasons = [
        f"VirusTotal malicious detections: {malicious}",
        f"VirusTotal suspicious detections: {suspicious}",
        f"VirusTotal harmless detections: {harmless}",
        f"VirusTotal undetected results: {undetected}",
    ]
    if "reputation" in attributes:
        reasons.append(f"VirusTotal reputation score: {attributes['reputation']}")
    if target_type == "url" and attributes.get("last_final_url"):
        reasons.append(f"Final scanned URL: {attributes['last_final_url']}")

    explanation = (
        "VirusTotal reported malicious or suspicious detections for this target across security vendors."
        if label != "safe"
        else "VirusTotal did not report meaningful malicious or suspicious consensus for this target."
    )

    return {
        "type": target_type,
        "target": target,
        "score": score,
        "label": label,
        "severity": get_severity(score),
        "explanation": explanation,
        "reasons": reasons,
        "details": {
            "engine": "VirusTotal",
            "stats": stats,
            "reputation": attributes.get("reputation"),
            "categories": attributes.get("categories", {}),
        },
    }


def analyze_target_locally(target):
    target_type, normalized = normalize_target(target)
    reasons = []
    phishing_score = 0
    spam_score = 0
    safe_score = 35

    if target_type == "ip":
        ip_value = ipaddress.ip_address(normalized)
        if ip_value.is_private or ip_value.is_loopback or ip_value.is_reserved:
            reasons.append("The IP address is private, loopback, or reserved and is less likely to be an external phishing host.")
            safe_score = 88
        else:
            reasons.append("The IP address is public and could not be verified with a live reputation lookup, so it should be treated as suspicious until confirmed.")
            spam_score += 45
            phishing_score += 20
            safe_score = 15
    else:
        if target_type == "domain":
            hostname = normalized
            path = ""
        else:
            parsed = urllib.parse.urlparse(normalized)
            hostname = parsed.hostname or ""
            path = parsed.path or ""

        if re.search(r"(\d{1,3}\.){3}\d{1,3}", hostname):
            phishing_score += 25
            reasons.append("The target uses a raw IP address instead of a normal domain name.")
        if len(hostname) > 35:
            phishing_score += 10
            reasons.append("The hostname is unusually long.")
        if hostname.count("-") >= 3:
            phishing_score += 8
            reasons.append("The hostname contains many hyphens, which is common in deceptive domains.")
        if re.search(r"(login|verify|secure|update|account|wallet|invoice|payment|reset)", normalized, re.IGNORECASE):
            phishing_score += 18
            reasons.append("The target contains account or payment themed keywords.")
        if re.search(r"(free|offer|bonus|promo|winner|deal)", normalized, re.IGNORECASE):
            spam_score += 18
            reasons.append("The target contains promotional or spam-like keywords.")
        if "@" in normalized:
            phishing_score += 20
            reasons.append("The target contains an @ symbol, which can hide the real destination.")
        if re.search(r"%[0-9a-fA-F]{2}", normalized):
            phishing_score += 8
            reasons.append("The target contains encoded characters that can obscure intent.")
        if len(path) > 40:
            phishing_score += 7
            reasons.append("The URL path is long and may be used to mimic a trusted page.")
        if not reasons:
            reasons.append("No strong local phishing or spam indicators were found in the target structure.")
            safe_score = 85
        else:
            safe_score = max(5, 100 - max(phishing_score, spam_score))

    label = classify_by_score(phishing_score, spam_score, safe_score)
    score = safe_score if label == "safe" else max(phishing_score, spam_score)

    return {
        "type": target_type,
        "target": normalized,
        "score": score,
        "label": label,
        "severity": get_severity(score),
        "explanation": "This result was generated with local heuristic analysis because a live VirusTotal result was unavailable. Public IP addresses are treated as suspicious in fallback mode because their reputation could not be verified.",
        "reasons": reasons,
        "details": {
            "engine": "Local heuristic analysis",
            "phishingScore": phishing_score,
            "spamScore": spam_score,
            "safeScore": safe_score,
        },
    }


def analyze_with_virustotal(target):
    if not VIRUSTOTAL_API_KEY:
        return analyze_target_locally(target)

    target_type, normalized = normalize_target(target)
    if target_type == "ip":
        endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{urllib.parse.quote(normalized)}"
    elif target_type == "domain":
        endpoint = f"https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(normalized)}"
    else:
        endpoint = f"https://www.virustotal.com/api/v3/urls/{escape_base64_url(normalized)}"

    request_obj = urllib.request.Request(
        endpoint,
        headers={"accept": "application/json", "x-apikey": VIRUSTOTAL_API_KEY},
        method="GET",
    )

    try:
        with urllib.request.urlopen(request_obj, timeout=20) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        if error.code == 404 and target_type in {"url", "domain"}:
            return analyze_target_locally(target)
        raise ValueError(f"VirusTotal request failed with status {error.code}.") from error
    except urllib.error.URLError as error:
        return analyze_target_locally(target)

    attributes = ((payload or {}).get("data") or {}).get("attributes")
    if not attributes:
        raise ValueError("VirusTotal returned an unexpected response.")

    return build_virustotal_result(target_type, normalized, attributes)


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    )
    return response


@app.errorhandler(RequestEntityTooLarge)
def handle_large_file(_error):
    return safe_json_error("The uploaded file exceeds the 5 MB size limit.")


@app.errorhandler(400)
def handle_bad_request(_error):
    if request.path.startswith("/api/"):
        return safe_json_error("Invalid request payload.")
    return _error


@app.route("/")
def index():
    return send_from_directory(BASE_DIR, "dashboard.html")


@app.route("/api/health")
def health():
    return jsonify(
        {
            "ok": True,
            "datasetLoaded": len(DATASET),
            "virusTotalConfigured": bool(VIRUSTOTAL_API_KEY),
        }
    )


@app.route("/api/analyze-url", methods=["POST"])
def analyze_url():
    payload = request.get_json(silent=True)
    if payload is None:
        return safe_json_error("Invalid JSON payload.")

    try:
        result = analyze_with_virustotal(payload.get("target", ""))
        return jsonify(result)
    except ValueError as error:
        return safe_json_error(str(error))


@app.route("/api/analyze-file", methods=["POST"])
def analyze_file():
    file_storage = request.files.get("file")
    if not file_storage:
        return safe_json_error("Select a .txt, .pdf, or .eml file to analyze.")

    is_valid, message, filename = validate_filename(file_storage.filename)
    if not is_valid:
        return safe_json_error(message)

    extension = Path(filename).suffix.lower()
    signature_valid, signature_message = validate_file_signature(file_storage, extension)
    if not signature_valid:
        return safe_json_error(signature_message)

    try:
        text = extract_file_text(file_storage, extension)
        result = analyze_text_content(text, {"filename": filename, "extension": extension})
        return jsonify(result)
    except Exception:
        return safe_json_error("Unable to analyze the uploaded file.")


@app.route("/<path:filename>")
def static_files(filename):
    return send_from_directory(BASE_DIR, filename)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "3000")), debug=False)
