# SOAR IP Triage Script

A Python automation script designed for Security Orchestration, Automation, and Response (SOAR) workflows. This script automatically checks a list of IP addresses against threat intelligence data to prioritize and triage security alerts efficiently.

## Features
- Automates repetitive IP reputation lookups
- Parses raw log files for malicious network indicators
- Speeds up incident response times for SOC analysts

## Requirements
- Python 3.x
- requests module (see requirements.txt)

## Setup and Usage

1. Install the required dependencies:
   pip install -r requirements.txt

2. Run the triage script:
   python triage.py
