
import streamlit as st
import pandas as pd
import numpy as np
import joblib
import re
import ipaddress

from urllib.parse import urlparse

# Load trained model
model = joblib.load("phishing_model.pkl")
feature_names = joblib.load("feature_names.pkl")

st.set_page_config(
    page_title="PhishGuard | URL Detection",
    page_icon="🛡️",
    layout="wide"
)

# ---------------- CSS DESIGN ----------------

st.markdown("""
<style>

.stApp {
    background: linear-gradient(135deg, #080d1b, #151b35);
    color: white;
}

h1, h2, h3 {
    color: #70d6ff !important;
}

.stTextInput input {
    background-color: #202b45;
    color: white;
    border-radius: 10px;
}

.stButton button {
    background: linear-gradient(90deg, #4776e6, #8e54e9);
    color: white;
    border-radius: 10px;
    border: none;
    width: 100%;
    height: 45px;
    font-weight: bold;
}

.stButton button:hover {
    border: 1px solid #70d6ff;
    color: white;
}

</style>
""", unsafe_allow_html=True)


# ---------------- HEADER ----------------

st.title("🛡️ PhishGuard")
st.subheader("Machine Learning Based Phishing URL Detection")

st.write(
    "Analyze website URLs and identify potentially "
    "phishing websites using Machine Learning."
)

st.divider()


# ---------------- FEATURE EXTRACTION ----------------

def extract_features(url):

    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url

    parsed = urlparse(url)
    domain = parsed.netloc.split("@")[-1].split(":")[0]
    path = parsed.path

    features = {}

    try:
        ipaddress.ip_address(domain)
        has_ip = 1
    except ValueError:
        has_ip = -1

    features["having_ip_address"] = has_ip

    # URL length proxy
    length = len(url)

    if length < 54:
        features["url_length"] = -1
    elif length <= 75:
        features["url_length"] = 0
    else:
        features["url_length"] = 1

    # URL shortening service
    shorteners = [
        "bit.ly", "tinyurl.com", "t.co",
        "goo.gl", "is.gd", "ow.ly"
    ]

    features["shortining_service"] = (
        -1 if any(x in domain.lower() for x in shorteners) else 1
    )

    # @ symbol
    features["having_at_symbol"] = (
        -1 if "@" in url else 1
    )

    # Double slash redirection
    features["double_slash_redirecting"] = (
        -1 if "//" in url[8:] else 1
    )

    # Hyphen in domain
    features["prefix_suffix"] = (
        -1 if "-" in domain else 1
    )

    # Number of subdomains (approximation)
    subdomain_count = len(domain.split(".")) - 2

    if subdomain_count <= 0:
        features["having_sub_domain"] = 1
    elif subdomain_count == 1:
        features["having_sub_domain"] = 0
    else:
        features["having_sub_domain"] = -1

    # HTTPS presence
    features["sslfinal_state"] = (
        1 if parsed.scheme == "https" else -1
    )

    # Suspicious keywords
    suspicious_words = [
        "login", "verify", "update", "secure",
        "account", "banking", "signin", "password"
    ]

    features["https_token"] = (
        -1 if any(word in domain.lower()
                  for word in ["https", "secure"])
        else 1
    )

    # Other URL characteristics
    features["favicon"] = 0
    features["port"] = -1 if parsed.port else 1
    features["request_url"] = 0
    features["url_of_anchor"] = 0
    features["links_in_tags"] = 0
    features["sfh"] = 0
    features["submitting_to_email"] = (
        -1 if "mailto:" in url.lower() else 1
    )
    features["abnormal_url"] = -1 if not domain else 1
    features["redirect"] = 0
    features["on_mouseover"] = 0
    features["rightclick"] = 0
    features["popupwindow"] = 0
    features["iframe"] = 0
    features["age_of_domain"] = 0
    features["dnsrecord"] = 0
    features["web_traffic"] = 0
    features["page_rank"] = 0
    features["google_index"] = 0
    features["links_pointing_to_page"] = 0
    features["statistical_report"] = 0

    # Construct input in the exact training feature order
    row = {}

    for name in feature_names:
        row[name] = features.get(name.lower(), 0)

    return pd.DataFrame([row])


# ---------------- URL INPUT ----------------

st.markdown("### 🔍 Check Your Website URL")

url = st.text_input(
    "Enter URL",
    placeholder="https://www.example.com"
)

if st.button("Analyze URL"):

    if not url.strip():

        st.warning("Please enter a website URL.")

    else:

        try:

            parsed = urlparse(
                url if re.match(r"^https?://", url, re.I)
                else "https://" + url
            )

            if not parsed.hostname or "." not in parsed.hostname:
                raise ValueError("Enter a valid domain name.")

            input_data = extract_features(url)

            prediction = model.predict(input_data)[0]

            st.divider()

            if prediction == 1:

                st.error("⚠️ Potential Phishing URL Detected!")

                st.write(
                    "The machine learning model classified "
                    "this URL as potentially phishing."
                )

            else:

                st.success("✅ Classified as Legitimate")

                st.write(
                    "The model classified this URL as legitimate. "
                    "This does not guarantee that the website is safe."
                )

            st.markdown("### Extracted URL Features")

            display_data = input_data.T.reset_index()
            display_data.columns = ["Feature", "Value"]

            st.dataframe(
                display_data,
                use_container_width=True
            )

        except Exception as e:

            st.error(f"Unable to analyze URL: {e}")


# ---------------- FOOTER ----------------

st.divider()

st.markdown("""
### About PhishGuard

PhishGuard is a machine learning-based academic project
designed to identify potentially suspicious website URLs.

**Algorithms:** Logistic Regression, Decision Tree,
Random Forest and Support Vector Machine.

**Disclaimer:** Predictions are experimental and should
not be treated as a guarantee of website safety.
""")
