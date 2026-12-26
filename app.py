from flask import Flask, render_template, redirect
import subprocess
import sys
import os
import csv
app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def get_number(report, label):
    for line in report.splitlines():
        if line.startswith(label):
            try:
                return int(line.split(":", 1)[1].strip())
            except ValueError:
                return 0
    return 0


@app.route("/")
def dashboard():
    try:
        subprocess.run(
            [sys.executable, "main.py"],
            cwd=BASE_DIR,
            check=True,
            capture_output=True,
            text=True
        )

        report_path = os.path.join(
            BASE_DIR, "security_report.txt"
        )

        with open(report_path, "r", encoding="utf-8") as file:
            report = file.read()

        stats = {
            "valid_logs": get_number(report, "Valid Logs:"),
            "invalid_logs": get_number(report, "Invalid Logs:"),
            "successful": get_number(report, "Successful Logins:"),
            "failed": get_number(report, "Failed Logins:")
        }

        return render_template(
            "index.html",
            report=report,
            stats=stats,
            error=None
        )

    except subprocess.CalledProcessError as error:
        return render_template(
            "index.html",
            report=None,
            stats={},
            error=error.stderr or error.stdout
        )

    except FileNotFoundError:
        return render_template(
            "index.html",
            report=None,
            stats={},
            error="Security report not found."
        )
@app.route("/run-analysis", methods=["POST"])
def run_analysis():
    try:
        subprocess.run(
            [sys.executable, "main.py"],
            cwd=BASE_DIR,
            check=True,
            capture_output=True,
            text=True
        )

        return redirect("/")

    except subprocess.CalledProcessError as error:
        return f"Analysis failed: {error.stderr or error.stdout}", 500



@app.route("/alerts")
def alerts():
    report_path = os.path.join(BASE_DIR, "security_report.txt")

    try:
        with open(report_path, "r", encoding="utf-8") as file:
            report = file.read()

        alerts_list = []

        for line in report.splitlines():
            if line.startswith("Brute Force"):
                alerts_list.append({
                    "type": "Brute Force",
                    "details": line
                })

            elif line.startswith("Password Spraying"):
                alerts_list.append({
                    "type": "Password Spraying",
                    "details": line
                })

        return render_template(
            "alerts.html",
            alerts=alerts_list
        )

    except FileNotFoundError:
        return "Security report not found.", 404

@app.route("/logs")
def logs():
    logs_data = []

    csv_path = os.path.join(BASE_DIR, "login_logs.csv")

    try:
        with open(csv_path, "r", encoding="utf-8") as file:
            reader = csv.DictReader(file)

            for row in reader:
                logs_data.append(row)

        return render_template(
            "logs.html",
            logs=logs_data
        )

    except FileNotFoundError:
        return "Login logs file not found.", 404

@app.route("/risk")
def risk():
    report_path = os.path.join(BASE_DIR, "security_report.txt")
    accounts = []
    targeted_attempts = {}
    section = ""

    try:
        with open(report_path, "r", encoding="utf-8") as file:
            for line in file:
                line = line.strip()

                if line == "--- TARGETED ACCOUNTS ---":
                    section = "targeted"
                    continue

                if line == "--- RISK SCORING ---":
                    section = "risk"
                    continue

                if not line:
                    continue

                if section == "targeted":
                    parts = line.split(":", 1)

                    if len(parts) == 2:
                        username = parts[0].strip()

                        try:
                            attempts = int(parts[1].split()[0])
                            targeted_attempts[username] = attempts
                        except (ValueError, IndexError):
                            continue

                elif section == "risk":
                    parts = line.split(":", 1)

                    if len(parts) != 2:
                        continue

                    username = parts[0].strip()
                    values = parts[1].split("-")

                    if len(values) != 2:
                        continue

                    score_text = values[0].strip()
                    level = values[1].strip()

                    try:
                        score = int(score_text.split("/")[0])

                        accounts.append({
                            "username": username,
                            "attempts": targeted_attempts.get(username, 0),
                            "score": score,
                            "level": level
                        })
                    except ValueError:
                        continue

        return render_template(
            "risk.html",
            accounts=accounts
        )

    except FileNotFoundError:
        return "Security report not found.", 404




if __name__ == "__main__":

    app.run(debug=True)






