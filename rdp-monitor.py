import win32evtlog
import datetime

# =========================
# CONFIGURATION
# =========================

LOG_TYPE = "Security"

# Users you expect/allow (edit this)
ALLOWED_USERS = ["Administrator", "YourUsername"]

# Output log file
LOG_FILE = "rdp_access_log.txt"


# =========================
# LOG FUNCTION
# =========================

def write_log(message):
    with open(LOG_FILE, "a") as f:
        f.write(message + "\n")


# =========================
# EVENT PARSING
# =========================

def parse_event(event):
    strings = event.StringInserts

    if strings and len(strings) > 5:
        try:
            username = strings[5]
            ip_address = strings[18] if len(strings) > 18 else "Unknown"
            return username, ip_address
        except:
            return None, None

    return None, None


# =========================
# MAIN MONITOR FUNCTION
# =========================

def monitor_rdp():
    server = "localhost"
    hand = win32evtlog.OpenEventLog(server, LOG_TYPE)

    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

    print("🔍 Monitoring RDP events... (Press CTRL+C to stop)")

    while True:
        events = win32evtlog.ReadEventLog(hand, flags, 0)

        if not events:
            break

        for event in events:

            # 4624 = successful logon
            if event.EventID == 4624:
                username, ip = parse_event(event)

                if username:
                    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                    status = "ALLOWED" if username in ALLOWED_USERS else "UNKNOWN USER"

                    log_entry = f"{timestamp} | USER: {username} | IP: {ip} | STATUS: {status}"

                    print(log_entry)
                    write_log(log_entry)


# =========================
# RUN SCRIPT
# =========================

if __name__ == "__main__":
    monitor_rdp()
