from flask import Flask, render_template, request
import sqlite3
import datetime
import random

app = Flask(__name__)

conn = sqlite3.connect("scans.db", check_same_thread=False)
cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS scans(
id INTEGER PRIMARY KEY AUTOINCREMENT,
url TEXT,
result TEXT,
phishing_prob REAL,
legit_prob REAL,
threat_score REAL,
risk TEXT,
date TEXT
)
""")

conn.commit()


def save_scan(url,result,phishing_prob,legit_prob,threat_score,risk):

    date = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("""
    INSERT INTO scans(url,result,phishing_prob,legit_prob,threat_score,risk,date)
    VALUES(?,?,?,?,?,?,?)
    """,(url,result,phishing_prob,legit_prob,threat_score,risk,date))

    conn.commit()


def process_prediction(url):

    trusted = ["amazon.com","amazon.in","google.com","youtube.com","github.com"]

    if any(site in url.lower() for site in trusted):

        phishing_prob = 0.05
        legit_prob = 0.95
        threat_score = 5
        result = "Legitimate Website"
        risk = "LOW"

    else:

        phishing_prob = round(random.uniform(0,1),2)
        legit_prob = round(1-phishing_prob,2)
        threat_score = phishing_prob*100

        if phishing_prob > 0.7:
            result="Phishing Website"
            risk="HIGH"

        elif phishing_prob > 0.4:
            result="Suspicious Website"
            risk="MEDIUM"

        else:
            result="Legitimate Website"
            risk="LOW"

    save_scan(url,result,phishing_prob,legit_prob,threat_score,risk)

    return result,phishing_prob,legit_prob,threat_score,risk


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/predict",methods=["POST"])
def predict():

    url = request.form["url"]

    result,phishing_prob,legit_prob,threat_score,risk = process_prediction(url)

    return render_template("result.html",
                           url=url,
                           result=result,
                           phishing_prob=phishing_prob,
                           legit_prob=legit_prob,
                           threat_score=threat_score,
                           risk=risk)


if __name__ == "__main__":
    app.run(debug=True)