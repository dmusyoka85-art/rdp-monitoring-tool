# RDP Monitoring Tool (Python)

## Overview
This project is a Python-based tool that monitors Windows Security Event Logs to track Remote Desktop Protocol (RDP) login activity.

It extracts usernames and IP addresses from login events and logs them for auditing purposes.

## Features
- Monitors Windows Security Event Logs
- Detects successful login events (Event ID 4624)
- Extracts username and IP address
- Logs activity to a file
- Basic access control using allowlist
- Built for Windows environments

## Requirements
- Python 3.x
- Windows OS
- pywin32 library
