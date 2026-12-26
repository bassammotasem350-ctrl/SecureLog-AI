import csv
import ipaddress
from datetime import datetime, timedelta

failed_attempts = {}
ip_accounts = {}
valid_logs = []
invalid_logs = []
security_alerts = []

successful_logins = 0
failed_logins = 0

required_columns = [
    "timestamp",
    "username",
    "ip_address",
    "country",
    "status"
]

# 1. LOG PARSING

print("\n--- LOG PARSING ---")

try:
    with open("login_logs.csv", "r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)

        if not reader.fieldnames or not all(
            col in reader.fieldnames for col in required_columns
        ):
            raise ValueError("Missing required CSV columns")

        for line_number, row in enumerate(reader, start=2):
            try:
                timestamp = datetime.strptime(
                    row["timestamp"].strip(),
                    "%Y-%m-%d %H:%M:%S"
                )

                username = row["username"].strip()
                ip = row["ip_address"].strip()
                country = row["country"].strip()
                status = row["status"].strip().capitalize()

                ipaddress.ip_address(ip)

                if not username or not country:
                    raise ValueError("Empty username or country")

                if status not in ["Success", "Failed"]:
                    raise ValueError("Invalid status")

                valid_logs.append(row)

                if status == "Failed":
                    failed_logins += 1

                    key = (username, ip)
                    failed_attempts.setdefault(key, []).append(timestamp)

                    ip_accounts.setdefault(ip, []).append(
                        (username, timestamp)
                    )

                else:
                    successful_logins += 1

            except (ValueError, TypeError, KeyError) as error:
                invalid_logs.append(
                    f"Line {line_number} | Reason: {error}"
                )

except FileNotFoundError:
    print("ERROR: login_logs.csv not found")
    raise SystemExit(1)

except ValueError as error:
    print("ERROR:", error)
    raise SystemExit(1)

print("Valid Logs:", len(valid_logs))
print("Invalid Logs:", len(invalid_logs))

for error in invalid_logs:
    print(error)


# 2. BRUTE FORCE DETECTION

print("\n--- BRUTE FORCE DETECTION ---")

for (username, ip), times in failed_attempts.items():
    times.sort()

    for current_time in times:
        start_time = current_time - timedelta(minutes=10)

        count = sum(
            1 for t in times
            if start_time <= t <= current_time
        )

        if count >= 3:
            alert = (
                f"Brute Force | Username: {username} | "
                f"IP: {ip} | Attempts: {count}"
            )

            print("SECURITY ALERT: Brute Force")
            print("Username:", username)
            print("IP:", ip)
            print("Failed Attempts:", count)

            security_alerts.append(alert)
            break


# 3. PASSWORD SPRAYING DETECTION

print("\n--- PASSWORD SPRAYING DETECTION ---")

for ip, attempts in ip_accounts.items():
    attempts.sort(key=lambda item: item[1])

    for username, current_time in attempts:
        start_time = current_time - timedelta(minutes=10)

        accounts = {
            user
            for user, timestamp in attempts
            if start_time <= timestamp <= current_time
        }

        if len(accounts) >= 3:
            account_list = ", ".join(sorted(accounts))

            alert = (
                f"Password Spraying | IP: {ip} | "
                f"Accounts: {account_list}"
            )

            print("SECURITY ALERT: Password Spraying")
            print("IP Address:", ip)
            print("Different Accounts:", len(accounts))
            print("Accounts:", account_list)

            security_alerts.append(alert)
            break


# 4. LOGIN ANALYSIS

print("\n--- LOGIN ANALYSIS ---")

print("Successful Logins:", successful_logins)
print("Failed Logins:", failed_logins)


# 5. TARGETED ACCOUNTS

print("\n--- TARGETED ACCOUNTS ---")

account_failures = {}

for (username, ip), times in failed_attempts.items():
    account_failures[username] = (
        account_failures.get(username, 0) + len(times)
    )

for username, count in sorted(
    account_failures.items(),
    key=lambda item: item[1],
    reverse=True
):
    print(f"{username}: {count} failed attempts")


# 6. RISK SCORING

print("\n--- RISK SCORING ---")

risk_results = {}

for username, count in account_failures.items():
    risk_score = min(count * 20, 100)

    if risk_score >= 70:
        risk_level = "High"
    elif risk_score >= 40:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    risk_results[username] = (risk_score, risk_level)

    print(f"{username}: {risk_score}/100 - {risk_level}")


# 7. SECURITY REPORT

print("\n--- GENERATING SECURITY REPORT ---")

report = []

report.append("SECURELOG-AI SECURITY REPORT")
report.append("=" * 40)

report.append(
    "Generated At: " +
    datetime.now().strftime("%Y-%m-%d %H:%M:%S")
)

report.append("\n--- PARSER SUMMARY ---")
report.append(f"Valid Logs: {len(valid_logs)}")
report.append(f"Invalid Logs: {len(invalid_logs)}")

for error in invalid_logs:
    report.append(error)

report.append("\n--- LOGIN ANALYSIS ---")
report.append(f"Successful Logins: {successful_logins}")
report.append(f"Failed Logins: {failed_logins}")

report.append("\n--- TARGETED ACCOUNTS ---")

if account_failures:
    for username, count in sorted(
        account_failures.items(),
        key=lambda item: item[1],
        reverse=True
    ):
        report.append(f"{username}: {count} failed attempts")
else:
    report.append("No failed login attempts.")

report.append("\n--- SECURITY ALERTS ---")

if security_alerts:
    for alert in security_alerts:
        report.append(alert)
else:
    report.append("No security alerts detected.")

report.append("\n--- RISK SCORING ---")

if risk_results:
    for username, (score, level) in risk_results.items():
        report.append(f"{username}: {score}/100 - {level}")
else:
    report.append("No risk data available.")

with open("security_report.txt", "w", encoding="utf-8") as file:
    file.write("\n".join(report))

print("Security report generated successfully!")
print("File: security_report.txt")

print("\n--- PROJECT FINISHED ---")

