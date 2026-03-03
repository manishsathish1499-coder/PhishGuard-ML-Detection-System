from flask import Flask, render_template, request, send_file, jsonify
import pickle
import sqlite3
from datetime import datetime
import os

app = Flask(__name__)

# ===============================
# CONFIG
# ===============================
API_KEY = "PHISHGUARD_SECURE_2026"
DATABASE = "phishguard.db"

# ===============================
# LOAD ML MODEL
# ===============================
model = pickle.load(open("model.pkl", "rb"))

# ===============================
# DATABASE INIT
# ===============================
def init_db():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            date_time TEXT,
            url TEXT,
            result TEXT,
            phishing_prob REAL,
            legit_prob REAL,
            threat_score REAL,
            risk_level TEXT
        )
    """)
    conn.commit()
    conn.close()

init_db()

# ===============================
# FEATURE EXTRACTION
# ===============================
def extract_features(url):
    return [
        len(url),
        url.count("@"),
        url.count("https"),
        url.count("-"),
        url.count(".")
    ]

# ===============================
# RISK CLASSIFICATION
# ===============================
def risk_level(score):
    if score < 30:
        return "LOW RISK"
    elif score < 60:
        return "MEDIUM RISK"
    elif score < 80:
        return "HIGH RISK"
    else:
        return "CRITICAL RISK"

# ===============================
# HOME PAGE
# ===============================
@app.route("/")
def home():
    return render_template("index.html")

# ===============================
# WEB PREDICTION (UI)
# ===============================
@app.route("/predict", methods=["POST"])
def predict():
    url = request.form.get("url")
    return process_prediction(url, render_ui=True)

# ===============================
# SECURE API ENDPOINT
# ===============================
@app.route("/api/predict", methods=["POST"])
def api_predict():

    # 🔐 CHECK API KEY
    user_key = request.headers.get("x-api-key")

    if user_key != API_KEY:
        return jsonify({"error": "Unauthorized. Invalid API Key."}), 401

    data = request.get_json()

    if not data or "url" not in data:
        return jsonify({"error": "URL not provided"}), 400

    url = data["url"]
    return process_prediction(url, render_ui=False)

# ===============================
# CORE LOGIC
# ===============================
def process_prediction(url, render_ui=False):

    features = [extract_features(url)]
    prediction = model.predict(features)[0]
    probability = model.predict_proba(features)[0]

    phishing_prob = round(float(probability[1]) * 100, 2)
    legit_prob = round(float(probability[0]) * 100, 2)

    threat_score = phishing_prob
    level = risk_level(threat_score)

    result = "Phishing Website" if prediction == 1 else "Legitimate Website"

    # Save to DB
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO scans (date_time, url, result, phishing_prob, legit_prob, threat_score, risk_level)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        url,
        result,
        phishing_prob,
        legit_prob,
        threat_score,
        level
    ))
    conn.commit()
    conn.close()

    if render_ui:
        display_result = result + (" ❌" if result == "Phishing Website" else " ✅")
        return render_template(
            "index.html",
            result=display_result,
            phishing_prob=phishing_prob,
            legit_prob=legit_prob,
            final_score=threat_score,
            risk_level=level
        )
    else:
        return jsonify({
            "url": url,
            "result": result,
            "phishing_probability": phishing_prob,
            "legitimate_probability": legit_prob,
            "threat_score": threat_score,
            "risk_level": level
        })

# ===============================
# HISTORY
# ===============================
@app.route("/history")
def history():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scans ORDER BY id DESC")
    logs = cursor.fetchall()
    conn.close()

    return render_template("history.html", logs=logs)

# ===============================
# DASHBOARD
# ===============================
@app.route("/dashboard")
def dashboard():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM scans")
    total = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM scans WHERE result='Phishing Website'")
    phishing = cursor.fetchone()[0]

    legit = total - phishing

    conn.close()

    return render_template(
        "dashboard.html",
        total=total,
        phishing=phishing,
        legit=legit
    )

# ===============================
# DOWNLOAD DB
# ===============================
@app.route("/download")
def download():
    if os.path.exists(DATABASE):
        return send_file(DATABASE, as_attachment=True)

if __name__ == "__main__":
    app.run(debug=True)