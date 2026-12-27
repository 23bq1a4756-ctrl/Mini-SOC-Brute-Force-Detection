
from collections import defaultdict

LOG_FILE = "logs/auth.log"
ALERT_FILE = "alerts.txt"
REPORT_FILE = "incident_report.txt"

THRESHOLD = 5

failed_attempts = defaultdict(int)
affected_users = defaultdict(set)
first_seen = {}
last_seen = {}

print("=" * 55)
print("          MINI SOC - INCIDENT INVESTIGATION")
print("=" * 55)

with open(LOG_FILE, "r") as file:
    for line in file:
        parts = line.strip().split()

        if len(parts) < 5:
            continue

        timestamp = parts[0] + " " + parts[1]
        status = parts[2]
        ip_address = parts[3]
        username = parts[4]

        if status == "FAILED":
            failed_attempts[ip_address] += 1
            affected_users[ip_address].add(username)

            if ip_address not in first_seen:
                first_seen[ip_address] = timestamp

            last_seen[ip_address] = timestamp

alerts = []

for ip, count in failed_attempts.items():

    if count >= THRESHOLD:
        severity = "HIGH"
    elif count >= 3:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    if severity != "LOW":
        alert = f"""
========================================
SECURITY INCIDENT
========================================
Severity: {severity}
Source IP: {ip}
Failed Attempts: {count}
Affected Accounts: {', '.join(sorted(affected_users[ip]))}
First Seen: {first_seen[ip]}
Last Seen: {last_seen[ip]}
Detection: Repeated failed login attempts
Status: Requires analyst investigation
========================================
"""
        alerts.append(alert)

print("\nINVESTIGATION RESULTS")

if alerts:
    for alert in alerts:
        print(alert)
else:
    print("No suspicious login patterns found.")

with open(ALERT_FILE, "w") as file:
    for alert in alerts:
        file.write(alert)

with open(REPORT_FILE, "w") as file:
    file.write("MINI SOC - INCIDENT REPORT\n")
    file.write("Investigation based on simulated logs\n\n")

    if alerts:
        for alert in alerts:
            file.write(alert)
    else:
        file.write("No suspicious login patterns detected.\n")

    file.write("\nRecommended Actions:\n")
    file.write("1. Review authentication logs.\n")
    file.write("2. Verify whether the activity is legitimate.\n")
    file.write("3. Review affected accounts.\n")
    file.write("4. Follow organizational incident response policy.\n")

print("\nReports generated:")
print("- alerts.txt")
print("- incident_report.txt")
print("\nInvestigation completed.")
