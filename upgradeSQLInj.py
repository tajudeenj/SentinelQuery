import re
from datetime import datetime
from urllib.parse import urlparse, parse_qs, unquote, quote

import pandas as pd
import streamlit as st

st.set_page_config(
    page_title="SentinelQuery - HTTP SQL Injection Detector",
    page_icon="🛡️",
    layout="wide"
)

# -------------------------
# Session State
# -------------------------
if "history" not in st.session_state:
    st.session_state.history = []

if "request_input" not in st.session_state:
    st.session_state.request_input = ""

# -------------------------
# Custom CSS
# -------------------------
st.markdown("""
<style>
.block-container {
    padding-top: 1.5rem;
    padding-bottom: 2rem;
}

.title-box {
    background: linear-gradient(135deg, #0f172a, #1d4ed8);
    color: white;
    padding: 22px;
    border-radius: 18px;
    margin-bottom: 18px;
    box-shadow: 0 8px 20px rgba(0,0,0,0.18);
}

.metric-card {
    border-radius: 16px;
    padding: 16px;
    color: white;
    text-align: center;
    font-weight: 600;
    box-shadow: 0 6px 18px rgba(0,0,0,0.12);
}
.card-total { background: linear-gradient(135deg, #334155, #64748b); }
.card-safe { background: linear-gradient(135deg, #15803d, #22c55e); }
.card-suspicious { background: linear-gradient(135deg, #b45309, #f59e0b); }
.card-malicious { background: linear-gradient(135deg, #b91c1c, #ef4444); }

.box-safe {
    background: #14532d;
    color: #dcfce7;
    border-left: 8px solid #22c55e;
    border-radius: 14px;
    padding: 14px;
    font-size: 18px;
    font-weight: 600;
}

.box-suspicious {
    background: #78350f;
    color: #fef3c7;
    border-left: 8px solid #f59e0b;
    border-radius: 14px;
    padding: 14px;
    font-size: 18px;
    font-weight: 600;
}

.box-malicious {
    background: #7f1d1d;
    color: #fee2e2;
    border-left: 8px solid #ef4444;
    border-radius: 14px;
    padding: 14px;
    font-size: 18px;
    font-weight: 600;
}

.small-box {
    background: #1e293b;
    color: #f8fafc;
    border: 1px solid #475569;
    border-radius: 14px;
    padding: 14px;
    min-height: 150px;
}

.flow-box {
    background: #0f172a;
    color: #e2e8f0;
    border: 1px solid #334155;
    border-radius: 14px;
    padding: 16px;
    line-height: 1.9;
    box-shadow: 0 6px 18px rgba(0,0,0,0.12);
}

.stop-box {
    background: #1e293b;
    color: #f8fafc;
    border-left: 8px solid #38bdf8;
    border-radius: 14px;
    padding: 14px;
    font-size: 16px;
    font-weight: 600;
}

.footer-box {
    background: #1e293b;
    color: #f8fafc;
    border: 1px solid #334155;
    border-radius: 12px;
    padding: 14px;
    margin-top: 20px;
}

.highlight-box {
    background: #111827;
    color: #f8fafc;
    border: 1px solid #374151;
    border-radius: 12px;
    padding: 12px;
    line-height: 1.8;
    word-break: break-word;
}

mark.attack {
    background-color: #ef4444;
    color: white;
    padding: 0.12em 0.25em;
    border-radius: 0.3em;
    font-weight: 700;
}

mark.warn {
    background-color: #f59e0b;
    color: black;
    padding: 0.12em 0.25em;
    border-radius: 0.3em;
    font-weight: 700;
}

textarea {
    color: white !important;
}
</style>
""", unsafe_allow_html=True)

# -------------------------
# Helpers
# -------------------------
def html_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )

def repair_request_line(request_line: str):
    """
    Accepts both:
    GET /products?id=10 OR 1=1 HTTP/1.1
    GET /products?id=10%20OR%201=1 HTTP/1.1

    Returns a repaired line where spaces inside the path/query are URL-encoded.
    """
    line = request_line.strip()
    if not line:
        return None, None, None, "Empty request line"

    if " " not in line:
        return None, None, None, "Invalid request line"

    first_space = line.find(" ")
    method = line[:first_space].strip()
    rest = line[first_space + 1:].strip()

    last_space = rest.rfind(" ")
    if last_space == -1:
        path = rest
        version = "HTTP/1.1"
    else:
        path = rest[:last_space].strip()
        version = rest[last_space + 1:].strip()

    # Encode spaces inside path/query only
    repaired_path = path.replace(" ", "%20")

    repaired_line = f"{method} {repaired_path} {version}"
    return repaired_line, method, repaired_path, None

def parse_http_request(raw_request: str):
    lines = raw_request.splitlines()
    if not lines:
        return None

    request_line = lines[0].strip()
    if not request_line:
        return None

    repaired_line, method, path, error = repair_request_line(request_line)
    if error:
        return None

    version = repaired_line.split()[-1]

    headers = {}
    body_lines = []
    body_started = False

    for line in lines[1:]:
        if not body_started:
            if line.strip() == "":
                body_started = True
                continue
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip()] = value.strip()
            else:
                body_started = True
                body_lines.append(line)
        else:
            body_lines.append(line)

    body = "\n".join(body_lines).strip()

    parsed_url = urlparse(path)

    raw_query_string = parsed_url.query
    decoded_query_string = unquote(raw_query_string)

    raw_body = body
    decoded_body = unquote(raw_body)

    query_params = parse_qs(decoded_query_string)

    payload_parts = []
    raw_payload_parts = []

    if raw_query_string:
        raw_payload_parts.append(raw_query_string)
    if decoded_query_string:
        payload_parts.append(decoded_query_string)

    if raw_body:
        raw_payload_parts.append(raw_body)
    if decoded_body:
        payload_parts.append(decoded_body)

    if not payload_parts:
        fallback_decoded = unquote(parsed_url.path if parsed_url.path else path)
        fallback_raw = parsed_url.path if parsed_url.path else path
        payload_parts.append(fallback_decoded)
        raw_payload_parts.append(fallback_raw)

    detection_payload = " | ".join(payload_parts)
    raw_detection_payload = " | ".join(raw_payload_parts)

    return {
        "method": method,
        "path": parsed_url.path if parsed_url.path else path,
        "version": version,
        "headers": headers,
        "query_string_raw": raw_query_string,
        "query_string_decoded": decoded_query_string,
        "query_params": query_params,
        "body_raw": raw_body,
        "body_decoded": decoded_body,
        "payload_raw": raw_detection_payload,
        "payload_for_detection": detection_payload,
        "repaired_request_line": repaired_line
    }

# -------------------------
# Attack pattern metadata
# -------------------------
WAF_PATTERNS = [
    (r"\b(and|or)\s+1\s*=\s*1\b", "Boolean SQL Injection detected by WAF"),
    (r"\bunion\s+select\b", "UNION SQL Injection detected by WAF"),
    (r"'\s*or\s*'1'\s*=\s*'1", "Login bypass pattern detected by WAF"),
    (r"'\s*or\s+1\s*=\s*1", "Login bypass pattern detected by WAF"),
]

AI_MALICIOUS_PATTERNS = [
    (r"\bsleep\s*\(", "Time-based SQL Injection detected"),
    (r"\bwaitfor\s+delay\b", "Time-based SQL Injection detected"),
    (r"\bbenchmark\s*\(", "Time-based SQL Injection detected"),
]

AI_SUSPICIOUS_PATTERNS = [
    (r"\bselect\b", "Suspicious SQL pattern detected"),
    (r"\bdrop\b", "Suspicious SQL pattern detected"),
    (r"\bdelete\b", "Suspicious SQL pattern detected"),
    (r"--", "Suspicious SQL pattern detected"),
    (r"#", "Suspicious SQL pattern detected"),
]

def highlight_payload(payload: str, patterns, css_class: str):
    escaped = html_escape(payload)
    matched_text = None

    for pattern, _ in patterns:
        match = re.search(pattern, payload, flags=re.IGNORECASE)
        if match:
            matched_text = payload[match.start():match.end()]
            escaped_match = html_escape(matched_text)
            escaped = escaped.replace(
                escaped_match,
                f'<mark class="{css_class}">{escaped_match}</mark>',
                1
            )
            break

    return escaped, matched_text

# -------------------------
# Layer 1: WAF
# -------------------------
def waf_layer(payload: str):
    q = payload.lower()

    for pattern, reason in WAF_PATTERNS:
        if re.search(pattern, q, flags=re.IGNORECASE):
            return {
                "status": "BLOCKED",
                "label": "MALICIOUS",
                "reason": reason,
                "matched_patterns": WAF_PATTERNS
            }

    return {
        "status": "PASS",
        "label": "PASS",
        "reason": "No known WAF signature matched",
        "matched_patterns": []
    }

# -------------------------
# Layer 2: AI Detection
# -------------------------
def ai_layer(payload: str):
    q = payload.lower()

    for pattern, reason in AI_MALICIOUS_PATTERNS:
        if re.search(pattern, q, flags=re.IGNORECASE):
            return {
                "label": "MALICIOUS",
                "reason": reason,
                "confidence": "High",
                "matched_patterns": AI_MALICIOUS_PATTERNS
            }

    for pattern, reason in AI_SUSPICIOUS_PATTERNS:
        if re.search(pattern, q, flags=re.IGNORECASE):
            return {
                "label": "SUSPICIOUS",
                "reason": reason,
                "confidence": "Medium",
                "matched_patterns": AI_SUSPICIOUS_PATTERNS
            }

    return {
        "label": "SAFE",
        "reason": "No suspicious SQL Injection pattern detected",
        "confidence": "High",
        "matched_patterns": []
    }

# -------------------------
# Decision Engine
# -------------------------
def detect_request(payload: str):
    waf_result = waf_layer(payload)

    if waf_result["status"] == "BLOCKED":
        return {
            "final_label": "MALICIOUS",
            "final_reason": waf_result["reason"],
            "waf_status": "BLOCKED",
            "waf_reason": waf_result["reason"],
            "ai_status": "SKIPPED",
            "ai_reason": "Flow stopped at Layer 1 - WAF",
            "flow_status": "Stopped at WAF",
            "flow_path": "HTTP Request → WAF ❌ Blocked",
            "highlight_source": "WAF",
            "highlight_patterns": waf_result["matched_patterns"]
        }

    ai_result = ai_layer(payload)

    if ai_result["label"] == "MALICIOUS":
        return {
            "final_label": "MALICIOUS",
            "final_reason": ai_result["reason"],
            "waf_status": "PASSED",
            "waf_reason": waf_result["reason"],
            "ai_status": "MALICIOUS",
            "ai_reason": f'{ai_result["reason"]} (Confidence: {ai_result["confidence"]})',
            "flow_status": "Stopped at AI Detection Layer",
            "flow_path": "HTTP Request → WAF ✅ Passed → AI Detection ❌ Malicious",
            "highlight_source": "AI_MALICIOUS",
            "highlight_patterns": ai_result["matched_patterns"]
        }

    if ai_result["label"] == "SUSPICIOUS":
        return {
            "final_label": "SUSPICIOUS",
            "final_reason": ai_result["reason"],
            "waf_status": "PASSED",
            "waf_reason": waf_result["reason"],
            "ai_status": "SUSPICIOUS",
            "ai_reason": f'{ai_result["reason"]} (Confidence: {ai_result["confidence"]})',
            "flow_status": "Flagged at AI Detection Layer",
            "flow_path": "HTTP Request → WAF ✅ Passed → AI Detection ⚠ Flagged",
            "highlight_source": "AI_SUSPICIOUS",
            "highlight_patterns": ai_result["matched_patterns"]
        }

    return {
        "final_label": "SAFE",
        "final_reason": ai_result["reason"],
        "waf_status": "PASSED",
        "waf_reason": waf_result["reason"],
        "ai_status": "SAFE",
        "ai_reason": f'{ai_result["reason"]} (Confidence: {ai_result["confidence"]})',
        "flow_status": "Passed all layers",
        "flow_path": "HTTP Request → WAF ✅ Passed → AI Detection ✅ Passed → Server/Database",
        "highlight_source": None,
        "highlight_patterns": []
    }

# -------------------------
# History
# -------------------------
def add_to_history(http_info, result):
    st.session_state.history.insert(0, {
        "Time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "Method": http_info["method"],
        "Path": http_info["path"],
        "Raw Payload": http_info["payload_raw"],
        "Decoded Payload": http_info["payload_for_detection"],
        "WAF": result["waf_status"],
        "AI": result["ai_status"],
        "Final": result["final_label"],
        "Flow": result["flow_status"]
    })

# -------------------------
# Header
# -------------------------
st.markdown("""
<div class="title-box">
    <h1>🛡️ SentinelQuery</h1>
    <h3>Dual-Layer HTTP Request SQL Injection Detection Framework</h3>
    <p>
        This prototype simulates how a Web Application Firewall (WAF) and an AI-based detection layer
        inspect HTTP requests before they reach the server or database.
    </p>
</div>
""", unsafe_allow_html=True)

st.info("🛡️ This app now accepts both raw and encoded request URLs. It auto-repairs raw spaces, shows raw and decoded payloads, and highlights the detected attack portion.")

# -------------------------
# Metrics
# -------------------------
history_df = (
    pd.DataFrame(st.session_state.history)
    if st.session_state.history
    else pd.DataFrame(columns=["Time", "Method", "Path", "Raw Payload", "Decoded Payload", "WAF", "AI", "Final", "Flow"])
)

total_count = len(history_df)
safe_count = len(history_df[history_df["Final"] == "SAFE"]) if not history_df.empty else 0
suspicious_count = len(history_df[history_df["Final"] == "SUSPICIOUS"]) if not history_df.empty else 0
malicious_count = len(history_df[history_df["Final"] == "MALICIOUS"]) if not history_df.empty else 0

m1, m2, m3, m4 = st.columns(4)
with m1:
    st.markdown(f'<div class="metric-card card-total"><h3>Total Requests</h3><h2>{total_count}</h2></div>', unsafe_allow_html=True)
with m2:
    st.markdown(f'<div class="metric-card card-safe"><h3>Safe</h3><h2>{safe_count}</h2></div>', unsafe_allow_html=True)
with m3:
    st.markdown(f'<div class="metric-card card-suspicious"><h3>Suspicious</h3><h2>{suspicious_count}</h2></div>', unsafe_allow_html=True)
with m4:
    st.markdown(f'<div class="metric-card card-malicious"><h3>Malicious</h3><h2>{malicious_count}</h2></div>', unsafe_allow_html=True)

st.write("")

# -------------------------
# Main UI
# -------------------------
left, right = st.columns([1.45, 1])

with left:
    st.subheader("Simulated HTTP Request")

    raw_request = st.text_area(
        "Enter full HTTP request",
        value=st.session_state.request_input,
        height=240,
        placeholder="""GET /products?id=10 OR 1=1 HTTP/1.1
Host: example.com
User-Agent: Mozilla/5.0"""
    )

    c1, c2, c3, c4 = st.columns(4)

    with c1:
        analyze = st.button("Analyze Request", use_container_width=True)

    with c2:
        if st.button("Load Safe", use_container_width=True):
            st.session_state.request_input = """GET /product?id=10 HTTP/1.1
Host: example.com
User-Agent: Mozilla/5.0"""
            st.rerun()

    with c3:
        if st.button("Load Suspicious", use_container_width=True):
            st.session_state.request_input = """GET /search?q=SELECT * FROM users HTTP/1.1
Host: example.com
User-Agent: Mozilla/5.0"""
            st.rerun()

    with c4:
        if st.button("Load Malicious", use_container_width=True):
            st.session_state.request_input = """GET /products?id=10 OR 1=1 HTTP/1.1
Host: example.com
User-Agent: Mozilla/5.0"""
            st.rerun()

    if analyze:
        if not raw_request.strip():
            st.warning("Please enter an HTTP request.")
        else:
            http_info = parse_http_request(raw_request)

            if not http_info:
                st.error("Invalid HTTP request format.")
            else:
                result = detect_request(http_info["payload_for_detection"])
                add_to_history(http_info, result)

                st.subheader("Parsed Request")

                p1, p2, p3 = st.columns(3)
                with p1:
                    st.markdown(f"""
                    <div class="small-box">
                    <b>Method:</b> {http_info["method"]}<br><br>
                    <b>Path:</b> {http_info["path"]}
                    </div>
                    """, unsafe_allow_html=True)

                with p2:
                    st.markdown(f"""
                    <div class="small-box">
                    <b>Version:</b> {http_info["version"]}<br><br>
                    <b>Headers:</b> {len(http_info["headers"])}
                    </div>
                    """, unsafe_allow_html=True)

                with p3:
                    st.markdown(f"""
                    <div class="small-box">
                    <b>Repaired Request Line:</b><br><br>{html_escape(http_info["repaired_request_line"])}
                    </div>
                    """, unsafe_allow_html=True)

                st.subheader("Payload View")

                pv1, pv2 = st.columns(2)
                with pv1:
                    st.markdown(f"""
                    <div class="small-box">
                    <b>Raw Payload:</b><br><br>{html_escape(http_info["payload_raw"])}
                    </div>
                    """, unsafe_allow_html=True)

                with pv2:
                    st.markdown(f"""
                    <div class="small-box">
                    <b>Decoded Payload:</b><br><br>{html_escape(http_info["payload_for_detection"])}
                    </div>
                    """, unsafe_allow_html=True)

                st.subheader("Attack Highlight")

                if result["highlight_source"] == "WAF":
                    highlighted_html, matched_text = highlight_payload(
                        http_info["payload_for_detection"],
                        result["highlight_patterns"],
                        "attack"
                    )
                    st.markdown(f'<div class="highlight-box">{highlighted_html}</div>', unsafe_allow_html=True)
                    if matched_text:
                        st.caption(f"Highlighted by WAF: {matched_text}")

                elif result["highlight_source"] in ["AI_MALICIOUS", "AI_SUSPICIOUS"]:
                    highlighted_html, matched_text = highlight_payload(
                        http_info["payload_for_detection"],
                        result["highlight_patterns"],
                        "warn" if result["final_label"] == "SUSPICIOUS" else "attack"
                    )
                    st.markdown(f'<div class="highlight-box">{highlighted_html}</div>', unsafe_allow_html=True)
                    if matched_text:
                        st.caption(f"Highlighted by AI layer: {matched_text}")

                else:
                    st.markdown(
                        f'<div class="highlight-box">{html_escape(http_info["payload_for_detection"])}</div>',
                        unsafe_allow_html=True
                    )
                    st.caption("No attack fragment detected.")

                st.subheader("Final Result")

                if result["final_label"] == "SAFE":
                    st.markdown(
                        f'<div class="box-safe">✅ SAFE<br><span style="font-size:15px;">{result["final_reason"]}</span></div>',
                        unsafe_allow_html=True
                    )
                elif result["final_label"] == "SUSPICIOUS":
                    st.markdown(
                        f'<div class="box-suspicious">⚠️ SUSPICIOUS<br><span style="font-size:15px;">{result["final_reason"]}</span></div>',
                        unsafe_allow_html=True
                    )
                else:
                    st.markdown(
                        f'<div class="box-malicious">🚨 MALICIOUS<br><span style="font-size:15px;">{result["final_reason"]}</span></div>',
                        unsafe_allow_html=True
                    )

                st.subheader("Layer-by-Layer Analysis")
                l1, l2 = st.columns(2)

                with l1:
                    st.markdown(f"""
                    <div class="small-box">
                    <b>Layer 1 - WAF</b><br><br>
                    <b>Status:</b> {result["waf_status"]}<br>
                    <b>Reason:</b> {result["waf_reason"]}
                    </div>
                    """, unsafe_allow_html=True)

                with l2:
                    st.markdown(f"""
                    <div class="small-box">
                    <b>Layer 2 - AI Detection</b><br><br>
                    <b>Status:</b> {result["ai_status"]}<br>
                    <b>Reason:</b> {result["ai_reason"]}
                    </div>
                    """, unsafe_allow_html=True)

                st.subheader("Flow Status")
                st.markdown(f"""
                <div class="stop-box">
                <b>Current Flow Result:</b> {result["flow_status"]}<br><br>
                <b>Flow Path:</b> {result["flow_path"]}
                </div>
                """, unsafe_allow_html=True)

with right:
    st.subheader("System Flow")
    st.markdown("""
    <div class="flow-box">
    HTTP Request<br>
    ↓<br>
    Layer 1: WAF (Rule / Signature Check)<br>
    ↓<br>
    Layer 2: AI Detection (Pattern / Logic Analysis)<br>
    ↓<br>
    Decision Engine<br>
    ↓<br>
    Allow / Flag / Block
    </div>
    """, unsafe_allow_html=True)

    st.subheader("Project Summary")
    st.markdown("""
**Input Type:**  
Simulated HTTP request

**Smart Parsing:**  
Accepts raw or encoded URLs and repairs spaces automatically

**Raw vs Decoded:**  
Shows both original payload and decoded payload

**Attack Highlight:**  
Highlights the matched attack fragment visually

**Layer 1 - WAF:**  
Blocks known SQL injection signatures

**Layer 2 - AI Simulation:**  
Analyzes suspicious payloads more deeply
""")

st.write("")
st.subheader("Sample HTTP Requests")

s1, s2, s3 = st.columns(3)
with s1:
    st.markdown("**SAFE**")
    st.code("""GET /product?id=10 HTTP/1.1
Host: example.com
User-Agent: Mozilla/5.0""", language="http")

with s2:
    st.markdown("**SUSPICIOUS**")
    st.code("""GET /search?q=SELECT * FROM users HTTP/1.1
Host: example.com
User-Agent: Mozilla/5.0""", language="http")

with s3:
    st.markdown("**MALICIOUS**")
    st.code("""GET /products?id=10 OR 1=1 HTTP/1.1
Host: example.com
User-Agent: Mozilla/5.0""", language="http")

st.write("")
st.subheader("Request History")

if history_df.empty:
    st.info("No requests analyzed yet.")
else:
    st.dataframe(history_df, use_container_width=True, hide_index=True)

st.markdown("""
<div class="footer-box">
<b>Report Line:</b> This upgraded prototype accepts raw or encoded HTTP requests, automatically repairs malformed URL spacing, shows raw and decoded payloads, and highlights the detected SQL injection fragment before making a dual-layer WAF and AI-based classification.
</div>
""", unsafe_allow_html=True)