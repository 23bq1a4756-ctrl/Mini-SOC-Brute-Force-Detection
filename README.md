# Mini-SOC-Brute-Force-Detection
Python-based SOC authentication log analyzer and brute-force detection simulation.

## Project Overview
A Python-based Security Operations Center (SOC) simulation that analyzes authentication logs and detects suspicious repeated login failures.

## Objectives
- Analyze authentication logs.
- Identify repeated failed login attempts.
- Detect suspicious source IP addresses.
- Classify alerts by severity.
- Generate incident investigation reports.

## Technologies Used
- Python 3
- Windows
- Command Prompt
- Authentication Log Analysis

## Detection Logic
The system counts failed login attempts by source IP.

- LOW: 1-2 failed attempts
- MEDIUM: 3-4 failed attempts
- HIGH: 5 or more failed attempts

## Project Files
- logs/auth.log
- detector.py
- alerts.txt
- incident_report.txt

## Sample Detection
Source IP: 192.168.1.15
Failed Attempts: 5
Severity: HIGH
Affected Account: admin

## Learning Outcomes
- Basic SOC operations
- Security log analysis
- Python automation
- Incident investigation
- Alert classification

## Disclaimer
This project uses simulated authentication logs
for educational purposes only.
