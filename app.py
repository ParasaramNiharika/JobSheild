
import streamlit as st
import pandas as pd
import joblib
import math
import ipaddress

from pathlib import Path
from urllib.parse import urlparse
from collections import Counter


# =====================================================
# 1. PAGE CONFIGURATION
# =====================================================

st.set_page_config(
    page_title="JobShield AI | URL Security",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

ROOT = Path(__file__).resolve().parent
MODEL_PATH = ROOT / "models" / "model.joblib"


# =====================================================
# 2. CUSTOM CSS
# =====================================================

st.markdown("""
<style>

.stApp {
    background: linear-gradient(135deg, #080d1c, #11172b, #17132e);
    color: #ffffff;
}

header[data-testid="stHeader"] {
    background: transparent;
}

.block-container {
    padding-top: 2rem;
    max-width: 1200px;
}

.main-title {
    font-size: 48px;
    font-weight: 800;
    color: #ffffff;
    letter-spacing: 1px;
}

.gradient-text {
    background: linear-gradient(90deg, #a78bfa, #38bdf8);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
}

.subtitle {
    color: #aab4ce;
    font-size: 17px;
}

.section-title {
    font-size: 23px;
    font-weight: 700;
    color: #ffffff;
}

.info-card {
    background: #1b2340;
    padding: 23px;
    border-radius: 15px;
    border: 1px solid #303b60;
    margin-bottom: 15px;
}

.result-safe {
    background: linear-gradient(135deg, #103c35, #145a45);
    border: 1px solid #22c58b;
    padding: 25px;
    border-radius: 16px;
    text-align: center;
}

.result-danger {
    background: linear-gradient(135deg, #4b1c35, #651e35);
    border: 1px solid #fb7185;
    padding: 25px;
    border-radius: 16px;
    text-align: center;
}

.result-title {
    font-size: 27px;
    font-weight: 800;
    color: white;
}

.result-description {
    color: #e2e8f0;
    font-size: 15px;
}

div.stButton > button {
    background: linear-gradient(90deg, #7c3aed, #2563eb);
    color: white;
    border: none;
    border-radius: 10px;
    height: 48px;
    font-size: 17px;
    font-weight: bold;
    width: 100%;
}

div.stButton > button:hover {
    border: 1px solid #a78bfa;
    color: white;
    transform: scale(1.01);
}

div[data-testid="stTextInput"] input {
    background: #1b2340;
    color: white;
    border: 1px solid #536184;
    border-radius: 10px;
}

div[data-testid="stMetric"] {
    background: #1b2340;
    padding: 18px;
    border-radius: 12px;
    border: 1px solid #303b60;
}

div[data-testid="stMetricValue"] {
    color: #a78bfa;
}

div[data-testid="stSidebar"] {
    background: #0c1225;
}

hr {
    border-color: #303b60;
}

</style>
""", unsafe_allow_html=True)


# =====================================================
# 3. LOAD MODEL
# =====================================================

@st.cache_resource
def load_model():

    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            f"Model file not found: {MODEL_PATH}"
        )

    return joblib.load(MODEL_PATH)


# =====================================================
# 4. FEATURE EXTRACTION
# =====================================================

def calculate_entropy(text):

    if not text:
        return 0

    counts = Counter(text)
    length = len(text)
    entropy = 0

    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return entropy


def extract_features(url, bundle):

    original_url = url.strip()

    parse_url = original_url

    if "://" not in parse_url:
        parse_url = "https://" + parse_url

    parsed = urlparse(parse_url)
    domain = parsed.hostname or ""

    try:
        ipaddress.ip_address(domain)
        is_ip = 1
        tld = "unknown"

    except ValueError:
        is_ip = 0
        tld = domain.split(".")[-1] if "." in domain else "unknown"

    url_len = len(original_url)
    dom_len = len(domain)

    letters = sum(c.isalpha() for c in original_url)
    numbers = sum(c.isdigit() for c in original_url)
    special = sum(not c.isalnum() for c in original_url)

    if is_ip or not domain:
        subdom_cnt = 0
    else:
        subdom_cnt = max(len(domain.split(".")) - 2, 0)

    letter_ratio = letters / url_len if url_len else 0
    digit_ratio = numbers / url_len if url_len else 0
    spec_ratio = special / url_len if url_len else 0

    features = {
        "url_len": url_len,
        "dom_len": dom_len,
        "is_ip": is_ip,
        "tld_len": len(tld),
        "subdom_cnt": subdom_cnt,
        "letter_cnt": letters,
        "digit_cnt": numbers,
        "special_cnt": special,
        "eq_cnt": original_url.count("="),
        "qm_cnt": original_url.count("?"),
        "amp_cnt": original_url.count("&"),
        "dot_cnt": original_url.count("."),
        "dash_cnt": original_url.count("-"),
        "under_cnt": original_url.count("_"),
        "letter_ratio": letter_ratio,
        "digit_ratio": digit_ratio,
        "spec_ratio": spec_ratio,
        "is_https": int(parsed.scheme.lower() == "https"),
        "slash_cnt": original_url.count("/"),
        "entropy": calculate_entropy(original_url),
        "path_len": len(parsed.path),
        "query_len": len(parsed.query)
    }

    top_tlds = bundle["top_tlds"]
    tld_grp = tld if tld in top_tlds else "other"

    feature_columns = bundle["feature_columns"]

    tld_dummy_columns = [
        col for col in feature_columns
        if col.startswith("tld_grp_")
    ]

    dummy_categories = {
        col.replace("tld_grp_", "", 1)
        for col in tld_dummy_columns
    }

    for category in dummy_categories:
        features[f"tld_grp_{category}"] = int(
            tld_grp == category
        )

    X = pd.DataFrame([features])

    X = X.reindex(
        columns=feature_columns,
        fill_value=0
    )

    return X


# =====================================================
# 5. SIDEBAR
# =====================================================

with st.sidebar:

    st.markdown("## 🛡️ JobShield AI")

    st.caption("INTELLIGENT URL PROTECTION")

    st.divider()

    st.markdown("### 🔍 About JobShield")

    st.write(
        "JobShield AI uses Machine Learning to analyze "
        "website URLs and identify potentially malicious links."
    )

    st.divider()

    st.markdown("### ⚙️ Model Information")

    st.write("**Algorithm:** Random Forest")
    st.write("**Task:** Binary Classification")
    st.write("**Accuracy:** 98.19%")
    st.write("**Classes:** Legitimate / Malicious")

    st.divider()

    st.caption("Developed with Python & Streamlit")


# =====================================================
# 6. MAIN HEADER
# =====================================================

st.markdown(
    '<div class="main-title">🛡️ JOBSHIELD <span class="gradient-text">AI</span></div>',
    unsafe_allow_html=True
)

st.markdown(
    '<div class="subtitle">AI-Powered Malicious URL Detection System</div>',
    unsafe_allow_html=True
)

st.write("")

st.markdown("""
<div class="info-card">
    <h3>🔐 Protect Yourself Before You Click</h3>
    <p style="color:#cbd5e1;">
    Analyze suspicious website URLs using Machine Learning.
    Detect potentially malicious links and make safer browsing decisions.
    </p>
</div>
""", unsafe_allow_html=True)


# =====================================================
# 7. URL SCANNER
# =====================================================

st.markdown(
    '<div class="section-title">🌐 URL Security Scanner</div>',
    unsafe_allow_html=True
)

st.write("Enter the website URL you want to analyze.")

with st.form("url_scanner"):

    url = st.text_input(
        "Website URL",
        placeholder="https://www.example.com"
    )

    submitted = st.form_submit_button(
        "🔍  SCAN URL"
    )


# =====================================================
# 8. SESSION HISTORY
# =====================================================

if "scan_history" not in st.session_state:
    st.session_state.scan_history = []


# =====================================================
# 9. PREDICTION
# =====================================================

if submitted:

    if not url.strip():

        st.warning("Please enter a website URL.")

    else:

        try:

            parsed_input = urlparse(
                url.strip() if "://" in url else "https://" + url.strip()
            )

            if not parsed_input.hostname:
                st.error("Please enter a valid website URL.")

            else:

                bundle = load_model()
                model = bundle["model"]

                X = extract_features(url, bundle)

                prediction = model.predict(X)[0]

                probabilities = model.predict_proba(X)[0]

                classes = list(model.classes_)

                if 1 not in classes or 0 not in classes:
                    raise ValueError(
                        "Expected model classes 0 (legitimate) and 1 (malicious)."
                    )

                malicious_probability = float(
                    probabilities[classes.index(1)]
                )

                legitimate_probability = float(
                    probabilities[classes.index(0)]
                )

                st.divider()

                st.markdown(
                    '<div class="section-title">📊 Scan Results</div>',
                    unsafe_allow_html=True
                )

                col1, col2 = st.columns(2)

                with col1:
                    st.metric(
                        "Malicious Probability",
                        f"{malicious_probability * 100:.2f}%"
                    )

                with col2:
                    st.metric(
                        "Legitimate Probability",
                        f"{legitimate_probability * 100:.2f}%"
                    )

                st.write("### Risk Level")

                st.progress(malicious_probability)

                if prediction == 1:

                    st.markdown(f"""
                    <div class="result-danger">
                        <div class="result-title">
                            ⚠️ MALICIOUS URL
                        </div>
                        <p class="result-description">
                            This URL is predicted as potentially malicious.
                            Avoid entering personal or financial information.
                        </p>
                    </div>
                    """, unsafe_allow_html=True)

                    risk_level = "Malicious"

                else:

                    st.markdown(f"""
                    <div class="result-safe">
                        <div class="result-title">
                            ✅ LEGITIMATE URL
                        </div>
                        <p class="result-description">
                            This URL is predicted as legitimate by the model.
                            Still verify the website before sharing sensitive information.
                        </p>
                    </div>
                    """, unsafe_allow_html=True)

                    risk_level = "Legitimate"

                st.caption(
                    "Prediction is based on the trained model's classification. "
                    "It does not guarantee that a website is safe."
                )

                # Save scan history
                st.session_state.scan_history.insert(
                    0,
                    {
                        "URL": url,
                        "Prediction": risk_level,
                        "Malicious Probability": (
                            f"{malicious_probability * 100:.2f}%"
                        )
                    }
                )

                st.session_state.scan_history = (
                    st.session_state.scan_history[:10]
                )

                # Feature details
                st.write("")

                with st.expander("🧠 View Extracted URL Features"):

                    st.dataframe(
                        X.T.rename(columns={0: "Value"}),
                        use_container_width=True
                    )

        except Exception as e:

            st.error(f"Prediction Error: {e}")


# =====================================================
# 10. SCAN HISTORY
# =====================================================

st.divider()

st.markdown(
    '<div class="section-title">📜 Recent Scan History</div>',
    unsafe_allow_html=True
)

if st.session_state.scan_history:

    history_df = pd.DataFrame(
        st.session_state.scan_history
    )

    st.dataframe(
        history_df,
        use_container_width=True,
        hide_index=True
    )

else:

    st.info("Your recent URL scans will appear here.")


# =====================================================
# 11. FOOTER
# =====================================================

st.write("")

st.divider()

st.markdown(
    """
    <div style="text-align:center;color:#8995b3;">
        🛡️ <b>JobShield AI</b> | Intelligent URL Security<br>
        <small>Machine Learning Based Threat Detection</small>
    </div>
    """,
    unsafe_allow_html=True
)
