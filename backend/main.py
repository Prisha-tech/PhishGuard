
from pathlib import Path
import ipaddress
import re
from urllib.parse import urlparse

import joblib
import pandas as pd
import tldextract

from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

import json
from database import get_connection
from auth import router as auth_router, get_current_user

# ==========================================
# 1. LOAD TRAINED MODEL FILES
# ==========================================

BASE_DIR = Path(__file__).resolve().parent.parent

MODEL_PATH = BASE_DIR / "phishing_model.pkl"
FEATURE_PATH = BASE_DIR / "feature_names.pkl"
MEDIAN_PATH = BASE_DIR / "feature_medians.pkl"

for file_path in [MODEL_PATH, FEATURE_PATH, MEDIAN_PATH]:
    if not file_path.exists():
        raise FileNotFoundError(
            f"Required model file not found: {file_path}"
        )

model = joblib.load(MODEL_PATH)
feature_names = joblib.load(FEATURE_PATH)
feature_medians = joblib.load(MEDIAN_PATH)

if len(feature_names) != 30:
    raise RuntimeError("Expected exactly 30 model features.")

if 1 not in model.classes_:
    raise RuntimeError("Model does not contain phishing class 1.")

print("PhishGuard Random Forest loaded!")
print("Expected features:", len(feature_names))


# ==========================================
# 2. FASTAPI APPLICATION
# ==========================================

app = FastAPI(
    title="PhishGuard API",
    description="Machine Learning Based Phishing URL Detection",
    version="1.1.0"
)
app.include_router(auth_router)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "https://phish-guard-ebon-one.vercel.app",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)



# ==========================================
# 3. REQUEST MODEL
# ==========================================

class URLRequest(BaseModel):
    url: str
class ProtectionEntryRequest(BaseModel):
    url: str
    entry_type: str


def validate_protection_url(url):
    url = url.strip()

    if not url:
        raise ValueError("Please enter a URL.")

    if len(url) > 2048:
        raise ValueError("URL is too long.")

    parsed = urlparse(url)

    if parsed.scheme.lower() not in ["http", "https"]:
        raise ValueError("URL must start with http:// or https://")

    if not parsed.hostname:
        raise ValueError("Please enter a valid website URL.")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not supported.")

    return url

# ==========================================
# 4. URL NORMALIZATION
# ==========================================

def normalize_url(url):

    url = url.strip()

    if not url:
        raise ValueError("Please enter a URL.")

    if len(url) > 2048:
        raise ValueError("URL is too long.")

    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url

    parsed = urlparse(url)

    if parsed.scheme.lower() not in ["http", "https"]:
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not parsed.hostname:
        raise ValueError("URL must contain a hostname.")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not supported.")

    try:
        parsed.port
    except ValueError:
        raise ValueError("Invalid port in URL.")

    hostname = parsed.hostname.rstrip(".").lower()

    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("Invalid international domain name.")

    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False

    if not is_ip:
        if "." not in hostname:
            raise ValueError("Please enter a valid domain name.")

        if any(not part for part in hostname.split(".")):
            raise ValueError("Invalid hostname.")

    return url, parsed, hostname, is_ip

# ==========================================
# DOMAIN MATCHING FOR PROTECTION CENTER
# ==========================================

domain_extractor = tldextract.TLDExtract(suffix_list_urls=())


def get_registered_domain(url):
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower().rstrip(".")

    # Treat www.example.com and example.com as the same domain.
    if hostname.startswith("www."):
        hostname = hostname[4:]

    try:
        ipaddress.ip_address(hostname)
        return hostname
    except ValueError:
        extracted = domain_extractor(hostname)

        return (
            extracted.top_domain_under_public_suffix
            or hostname
        )


# ==========================================
# SUSPICIOUS URL PATTERN DETECTION
# ==========================================

def detect_suspicious_indicators(url):

    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()

    indicators = []

    # 1. Check for multiple hyphens in hostname
    if hostname.count("-") >= 2:
        indicators.append(
            "Hostname contains multiple hyphens."
        )

    # 2. Check for suspicious words
    suspicious_keywords = {
        "login", "signin", "verify", "account",
        "update", "secure", "free", "gift",
        "prize", "register", "password", "bank",
        "wallet", "tablet", "confirm", "billing"
    }

    url_parts = re.findall(
        r"[a-z0-9]+",
        (hostname + " " + parsed.path).lower()
    )

    matched_keywords = sorted(
        set(url_parts) & suspicious_keywords
    )

    if len(matched_keywords) >= 2:
        indicators.append(
            "Suspicious keywords found: "
            + ", ".join(matched_keywords)
        )

    # 3. Check for unusually long URLs
    if len(url) > 100:
        indicators.append(
            "URL is unusually long."
        )

    # 4. Check for IP address instead of domain
    try:
        ipaddress.ip_address(hostname)
        indicators.append(
            "Website uses an IP address instead of a domain name."
        )
    except ValueError:
        pass

    return indicators

# ==========================================
# 5. FEATURE EXTRACTION
# ==========================================

def extract_features(url):

    url, parsed, domain, is_ip = normalize_url(url)

    features = {}

    # --------------------------------------
    # Features calculated from URL string
    # --------------------------------------

    # 1. IP address detection
    features["having_ip_address"] = -1 if is_ip else 1

    # 2. URL length
    length = len(url)

    if length < 54:
        features["url_length"] = -1
    elif length <= 75:
        features["url_length"] = 0
    else:
        features["url_length"] = 1

    # 3. URL shortening service
    shorteners = {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "is.gd",
        "ow.ly",
        "buff.ly",
        "rebrand.ly",
        "cutt.ly",
        "shorturl.at"
    }

    features["shortining_service"] = (
        -1 if domain in shorteners else 1
    )

    # 4. @ symbol
    features["having_at_symbol"] = (
        -1 if "@" in url else 1
    )

    # 5. Double slash redirecting
    scheme_separator = url.find("://")
    remaining_url = url[scheme_separator + 3:]

    features["double_slash_redirecting"] = (
        -1 if "//" in remaining_url else 1
    )

    # 6. Prefix and suffix
    features["prefix_suffix"] = (
        -1 if "-" in domain else 1
    )

    # 7. Subdomain count (approximation)
    if is_ip:
        subdomain_count = 0
    else:
        subdomain_count = max(len(domain.split(".")) - 2, 0)

    if subdomain_count == 0:
        features["having_sub_domain"] = 1
    elif subdomain_count == 1:
        features["having_sub_domain"] = 0
    else:
        features["having_sub_domain"] = -1

    # 8. HTTPS scheme indicator
    # This does NOT verify an SSL certificate.
    features["sslfinal_state"] = (
        1 if parsed.scheme.lower() == "https" else -1
    )

    # 9. HTTPS token in hostname
    features["https_token"] = (
        -1 if "https" in domain else 1
    )

    # 10. Port
    port = parsed.port

    features["port"] = (
        -1 if port is not None else 1
    )

    # 11. Email submission indicator
    features["submitting_to_email"] = (
        -1 if "mailto:" in url.lower() else 1
    )

    # 12. Abnormal URL (basic consistency check)
    hostname_in_url = domain in url.lower()

    features["abnormal_url"] = (
        1 if hostname_in_url else -1
    )

    # --------------------------------------
    # Features not available from URL alone
    # --------------------------------------

    unavailable_features = [
        "domain_registration_length",
        "favicon",
        "request_url",
        "url_of_anchor",
        "links_in_tags",
        "sfh",
        "redirect",
        "on_mouseover",
        "rightclick",
        "popupwindow",
        "iframe",
        "age_of_domain",
        "dnsrecord",
        "web_traffic",
        "page_rank",
        "google_index",
        "links_pointing_to_page",
        "statistical_report"
    ]

    # Start with training-set medians.
    # Replace values for features we actually calculate.

    feature_values = {}

    for name in feature_names:
        if name in features:
            feature_values[name] = features[name]
        else:
            feature_values[name] = feature_medians[name]

    input_data = pd.DataFrame(
        [[feature_values[name] for name in feature_names]],
        columns=feature_names
    )

    return input_data, unavailable_features, list(features.keys())


# ==========================================
# 6. HEALTH CHECK
# ==========================================

@app.get("/")
def home():
    return {
        "message": "Welcome to PhishGuard API",
        "status": "running"
    }



@app.get("/api/health")
def health():
    connection = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute("SELECT DATABASE()")
        database_name = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM users")
        users_count = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM scan_history")
        scans_count = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM protection_entries")
        protection_count = cursor.fetchone()[0]

        cursor.close()

        return {
            "status": "healthy",
            "model": type(model).__name__,
            "features": len(feature_names),
            "database": database_name,
            "users": users_count,
            "scans": scans_count,
            "protection_entries": protection_count
        }

    except Exception as error:
        return {
            "status": "error",
            "message": str(error)
        }

    finally:
        if connection and connection.is_connected():
            connection.close()



# ==========================================
# SAVE SCAN RESULT TO MYSQL
# ==========================================

def save_scan_to_database(
    user_id,
    url,
    prediction,
    result,
    phishing_probability,
    feature_values
):
    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        query = """
            INSERT INTO scan_history
            (
                user_id,
                url,
                prediction,
                result,
                phishing_probability,
                model_name,
                feature_values
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """

        values = (
            user_id,
            url,
            prediction,
            result,
            phishing_probability,
            "RandomForestClassifier",
            json.dumps(feature_values)
        )

        cursor.execute(query, values)
        connection.commit()

        return cursor.lastrowid

    except Exception as error:
        print("Database scan storage error:", error)
        raise

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()

# ==========================================
# 7. PHISHING URL PREDICTION
# ==========================================

@app.post("/api/scan")
def scan_url(
    request: URLRequest,
    current_user: dict = Depends(get_current_user)
):

    connection = None
    cursor = None

    try:
        # Normalize the submitted URL.
        url, parsed, hostname, is_ip = normalize_url(request.url)

        # Identify the domain being scanned.
        scanned_domain = get_registered_domain(url)

        # --------------------------------------
        # 1. CHECK THE USER'S PROTECTION LISTS
        # --------------------------------------

        connection = get_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT entry_id, url, entry_type
            FROM protection_entries
            WHERE user_id = %s
            """,
            (current_user["user_id"],)
        )

        protection_entries = cursor.fetchall()

        flagged_match = None
        trusted_match = None

        for entry in protection_entries:
            saved_domain = get_registered_domain(entry["url"])

            if saved_domain == scanned_domain:

                if entry["entry_type"] == "blocklist":
                    flagged_match = entry
                    break

                elif entry["entry_type"] == "allowlist":
                    trusted_match = entry

        # --------------------------------------
        # 2. FLAGGED WEBSITE TAKES PRIORITY
        # --------------------------------------

        if flagged_match:

            return {
                "classification_source": "user_list",
                "list_match": "blocklist",
                "result": "User-Flagged Website",
                "url": url,
                "matched_url": flagged_match["url"],
                "matched_entry_id": flagged_match["entry_id"],
                "message": (
                    "This website matches a domain in your "
                    "Flagged Websites list."
                )
            }

        # --------------------------------------
        # 3. CHECK TRUSTED WEBSITE
        # --------------------------------------

        if trusted_match:

            return {
                "classification_source": "user_list",
                "list_match": "allowlist",
                "result": "User-Trusted Website",
                "url": url,
                "matched_url": trusted_match["url"],
                "matched_entry_id": trusted_match["entry_id"],
                "message": (
                    "This website matches a domain in your "
                    "Trusted Websites list. This is your saved "
                    "preference, not a verified safety assessment."
                )
            }

        # --------------------------------------
        # 4. NO LIST MATCH: RUN RANDOM FOREST
        # --------------------------------------
        print("DEBUG: Starting feature extraction", flush=True)
        input_data, unavailable, calculated = extract_features(url)
        print("DEBUG: Feature extraction completed", flush=True)

        # Generate the Random Forest prediction
        print("DEBUG: Starting model prediction", flush=True)
        prediction = int(model.predict(input_data)[0])
        print("DEBUG: Model prediction completed", flush=True)

        # Calculate prediction probabilities
        probabilities = model.predict_proba(input_data)[0]

        # Get the model's class labels
        classes = list(model.classes_)

        # Calculate phishing probability
        phishing_probability = float(
            probabilities[classes.index(1)]
        )

        # Debug information
        print("\n========== MODEL DEBUG ==========", flush=True)
        print("Scanned URL:", url, flush=True)
        print("Number of trees:", model.n_estimators, flush=True)
        print(
            "Calculated features:",
            input_data.iloc[0][calculated].to_dict(),
            flush=True
        )
        print(
            "All 30 model inputs:",
            input_data.iloc[0].to_dict(),
            flush=True
        )
        print("Model classes:", classes, flush=True)
        print("Model probabilities:", probabilities, flush=True)
        print("=================================\n", flush=True)

        result = (
            "Phishing" if prediction == 1 else "Legitimate"
        )
        suspicious_indicators = detect_suspicious_indicators(url)

        scan_id = save_scan_to_database(
            current_user["user_id"],
            url,
            prediction,
            result,
            round(phishing_probability * 100, 2),
            input_data.iloc[0].to_dict()
        )

        return {
            "scan_id": scan_id,
            "classification_source": "machine_learning",
            "list_match": None,
            "suspicious_indicators": suspicious_indicators,
            "has_suspicious_indicators": len(suspicious_indicators) > 0,
            "url": url,
            "prediction": prediction,
            "result": result,
            "phishing_probability": round(
                phishing_probability * 100, 2
            ),
            "model": "RandomForestClassifier",
            "features_used": len(feature_names),
            "calculated_features": calculated,
            "calculated_features_count": len(calculated),
            "unavailable_features": unavailable,
            "unavailable_features_count": len(unavailable),
            "warning": (
                "This is a preliminary model prediction. "
                "Some features use training-set medians, "
                "and URL-based calculations are approximations. "
                "The result is not a verified security assessment."
            ),
            "feature_values": input_data.iloc[0].to_dict()
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except Exception as error:
        import traceback

        print("\n========== PHISHGUARD ERROR ==========", flush=True)
        print("Error type:", type(error).__name__, flush=True)
        print("Error message:", str(error), flush=True)
        traceback.print_exc()
        print("=====================================\n", flush=True)

        raise HTTPException(
            status_code=500,
            detail="An internal error occurred during URL analysis."
        )

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()
    
# ==========================================
# 8. DASHBOARD ANALYTICS API
# ==========================================


@app.get("/api/dashboard/analytics")
def get_dashboard_analytics(
    current_user: dict = Depends(get_current_user)
):

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)

        user_id = current_user["user_id"]

        # 1. Overall scan statistics for logged-in user
        cursor.execute("""
            SELECT
                COUNT(*) AS total_scans,
                COALESCE(SUM(
                    CASE WHEN prediction = 1 THEN 1 ELSE 0 END
                ), 0) AS phishing_scans,
                COALESCE(SUM(
                    CASE WHEN prediction = 0 THEN 1 ELSE 0 END
                ), 0) AS legitimate_scans
            FROM scan_history
            WHERE user_id = %s
        """, (user_id,))

        stats = cursor.fetchone()

        # 2. Daily scan activity (last 7 days)
        cursor.execute("""
            SELECT
                DATE(scanned_at) AS scan_date,
                COUNT(*) AS total_scans,
                SUM(CASE WHEN prediction = 1 THEN 1 ELSE 0 END)
                    AS phishing_scans,
                SUM(CASE WHEN prediction = 0 THEN 1 ELSE 0 END)
                    AS legitimate_scans
            FROM scan_history
            WHERE user_id = %s
              AND scanned_at >= DATE_SUB(
                  CURDATE(), INTERVAL 6 DAY
              )
            GROUP BY DATE(scanned_at)
            ORDER BY scan_date ASC
        """, (user_id,))

        daily_activity = cursor.fetchall()

        # 3. Latest 10 scans for logged-in user
        cursor.execute("""
            SELECT
                scan_id,
                url,
                prediction,
                result,
                phishing_probability,
                model_name,
                scanned_at
            FROM scan_history
            WHERE user_id = %s
            ORDER BY scanned_at DESC
            LIMIT 10
        """, (user_id,))

        recent_scans = cursor.fetchall()

        # Add suspicious pattern information
        for scan in recent_scans:

            suspicious_indicators = detect_suspicious_indicators(
                scan["url"]
            )

            scan["suspicious_indicators"] = suspicious_indicators

            scan["has_suspicious_indicators"] = (
                len(suspicious_indicators) > 0
            )

            scan["display_result"] = scan["result"]

            if (
                scan["prediction"] == 0
                and scan["has_suspicious_indicators"]
            ):
                scan["display_result"] = "Legitimate + Warning"

            scan["phishing_probability"] = float(
                scan["phishing_probability"]
            )

            scan["scanned_at"] = scan["scanned_at"].isoformat()

        for day in daily_activity:
            day["scan_date"] = day["scan_date"].isoformat()

        total = int(stats["total_scans"])
        phishing = int(stats["phishing_scans"])
        legitimate = int(stats["legitimate_scans"])

        phishing_percentage = (
            round((phishing / total) * 100, 2)
            if total > 0 else 0
        )

        return {
            "total_scans": total,
            "phishing_scans": phishing,
            "legitimate_scans": legitimate,
            "phishing_percentage": phishing_percentage,
            "daily_activity": daily_activity,
            "recent_scans": recent_scans
        }

    except Exception as error:
        import traceback

        print("\n========== DASHBOARD ERROR ==========")
        traceback.print_exc()
        print("=====================================\n")

        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve dashboard analytics."
        )

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()

# ==========================================
# 9. PROTECTION CENTER APIs
# ==========================================


@app.get("/api/protection/entries")
def get_protection_entries(
    current_user: dict = Depends(get_current_user)
):
    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT entry_id, url, entry_type, created_at
            FROM protection_entries
            WHERE user_id = %s
            ORDER BY created_at DESC
            """,
            (current_user["user_id"],)
        )

        entries = cursor.fetchall()

        for entry in entries:
            if entry["created_at"]:
                entry["created_at"] = entry["created_at"].isoformat()

        allowlist = [
            entry for entry in entries
            if entry["entry_type"] == "allowlist"
        ]

        blocklist = [
            entry for entry in entries
            if entry["entry_type"] == "blocklist"
        ]

        return {
            "allowlist": allowlist,
            "blocklist": blocklist
        }

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


@app.post("/api/protection/entries")
def add_protection_entry(
    request: ProtectionEntryRequest,
    current_user: dict = Depends(get_current_user)
):
    connection = None
    cursor = None

    try:
        url = validate_protection_url(request.url)
        entry_type = request.entry_type.strip().lower()

        if entry_type not in ["allowlist", "blocklist"]:
            raise HTTPException(
                status_code=400,
                detail="Entry type must be allowlist or blocklist."
            )

        connection = get_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT entry_id
            FROM protection_entries
            WHERE user_id = %s
              AND url = %s
              AND entry_type = %s
            """,
            (current_user["user_id"], url, entry_type)
        )

        existing_entry = cursor.fetchone()

        if existing_entry:
            raise HTTPException(
                status_code=409,
                detail="This website is already in your list."
            )

        cursor.execute(
            """
            INSERT INTO protection_entries
            (user_id, url, entry_type)
            VALUES (%s, %s, %s)
            """,
            (current_user["user_id"], url, entry_type)
        )

        connection.commit()

        return {
            "message": "Website added successfully.",
            "entry_id": cursor.lastrowid,
            "url": url,
            "entry_type": entry_type
        }

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


@app.delete("/api/protection/entries/{entry_id}")
def delete_protection_entry(
    entry_id: int,
    current_user: dict = Depends(get_current_user)
):
    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute(
            """
            DELETE FROM protection_entries
            WHERE entry_id = %s
              AND user_id = %s
            """,
            (entry_id, current_user["user_id"])
        )

        connection.commit()

        if cursor.rowcount == 0:
            raise HTTPException(
                status_code=404,
                detail="Protection entry not found."
            )

        return {
            "message": "Website removed successfully.",
            "entry_id": entry_id
        }

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()
