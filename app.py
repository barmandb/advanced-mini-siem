import csv
import json
import os
from datetime import datetime
from flask import Flask, render_template, request, send_file
from analyzer import analyze_log_file

app = Flask(__name__)

UPLOAD_FOLDER = "uploads"
EXPORT_FOLDER = "exports"
HISTORY_FILE = "history.json"

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(EXPORT_FOLDER, exist_ok=True)


def load_history():
    if not os.path.exists(HISTORY_FILE):
        return []
    try:
        with open(HISTORY_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except json.JSONDecodeError:
        return []


def save_history_entry(filename: str, results: dict):
    history = load_history()
    entry = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "filename": filename,
        "summary": {
            "total_lines": results["total_lines"],
            "failed_logins": results["failed_logins"],
            "not_found_count": results["not_found_count"],
            "sqli_attempts": results["sqli_attempts"],
            "suspicious_agents": results["suspicious_agents"],
            "total_alerts": len(results["alerts"]),
            "high_alerts": results["high_alerts"],
            "medium_alerts": results["medium_alerts"],
            "low_alerts": results["low_alerts"],
        }
    }
    history.insert(0, entry)
    with open(HISTORY_FILE, "w", encoding="utf-8") as f:
        json.dump(history, f, indent=4)


def save_json_report(results: dict):
    path = os.path.join(EXPORT_FOLDER, "report.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=4)
    return path


def save_csv_report(results: dict):
    path = os.path.join(EXPORT_FOLDER, "report.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Severity", "Type", "IP", "Message"])
        for alert in results["alerts"]:
            writer.writerow([
                alert["severity"],
                alert["type"],
                alert["ip"],
                alert["message"]
            ])
    return path


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    if "logfile" not in request.files:
        return render_template("index.html", error="Please upload a log file.")

    file = request.files["logfile"]
    if file.filename == "":
        return render_template("index.html", error="Please choose a log file.")

    file_path = os.path.join(UPLOAD_FOLDER, file.filename)
    file.save(file_path)

    results = analyze_log_file(file_path)
    save_history_entry(file.filename, results)
    save_json_report(results)
    save_csv_report(results)

    filter_type = request.args.get("filter", "").strip().lower()
    if filter_type:
        results["alerts"] = [
            a for a in results["alerts"]
            if filter_type in a["type"].lower()
        ]

    return render_template("results.html", results=results, filename=file.filename)


@app.route("/download/json")
def download_json():
    path = os.path.join(EXPORT_FOLDER, "report.json")
    return send_file(path, as_attachment=True)


@app.route("/download/csv")
def download_csv():
    path = os.path.join(EXPORT_FOLDER, "report.csv")
    return send_file(path, as_attachment=True)


@app.route("/history")
def history():
    return render_template("history.html", history=load_history())


if __name__ == "__main__":
    app.run(debug=True, port=5003)