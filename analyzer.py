"""Mini SIEM: detects brute-force login attempts in authentication logs.

Expected log format (one event per line):
    YYYY-MM-DD HH:MM:SS <ip> <Login_Failed|Login_Success>
"""

import argparse
import json
from datetime import datetime

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def parse_logs(log_file_path):
    """Return ({ip: [failed login datetimes]}, skipped_line_count)."""
    failed_attempts = {}
    skipped = 0

    with open(log_file_path, "r", encoding="utf-8", errors="replace") as log_file:
        for line in log_file:
            parts = line.split()
            if not parts:
                continue
            if len(parts) < 4:
                skipped += 1
                continue

            try:
                time_object = datetime.strptime(f"{parts[0]} {parts[1]}", TIME_FORMAT)
            except ValueError:
                skipped += 1
                continue

            ip_address, status = parts[2], parts[3]
            if status == "Login_Failed":
                failed_attempts.setdefault(ip_address, []).append(time_object)

    return failed_attempts, skipped


def max_window(times, window_seconds):
    """Return (count, start, end) of the busiest window of length window_seconds."""
    times = sorted(times)
    best = (0, None, None)
    left = 0
    for right, current in enumerate(times):
        while (current - times[left]).total_seconds() > window_seconds:
            left += 1
        count = right - left + 1
        if count > best[0]:
            best = (count, times[left], current)
    return best


def detect_brute_force(failed_attempts, window_seconds=60, threshold=3, high_threshold=5):
    alerts = []
    for ip, times in failed_attempts.items():
        count, start, end = max_window(times, window_seconds)
        if count < threshold:
            continue
        alerts.append({
            "ip": ip,
            "rule": "Brute Force Detection",
            "severity": "HIGH" if count >= high_threshold else "MEDIUM",
            "failed_attempts": count,
            "window_seconds": window_seconds,
            "start_time": str(start),
            "end_time": str(end),
        })
    return sorted(alerts, key=lambda a: (-a["failed_attempts"], a["ip"]))


def show_alerts(alerts):
    if not alerts:
        print("\nNo suspicious activity detected.")
        return

    print("\n=== SECURITY ALERTS ===")
    for alert in alerts:
        print(f"[{alert['severity']}] {alert['ip']} triggered {alert['failed_attempts']} "
              f"failed logins within {alert['window_seconds']} seconds.")
        print(f"Time: {alert['start_time']} -> {alert['end_time']}")
        print("-" * 50)


def save_alerts(alerts, output_file):
    with open(output_file, "w", encoding="utf-8") as file:
        json.dump(alerts, file, indent=4)
    print(f"\nAlerts saved to {output_file}")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Mini SIEM - Log Analyzer")
    parser.add_argument("-f", "--file", required=True, help="Log file to analyze")
    parser.add_argument("-o", "--output", default="alerts.json", help="JSON output file")
    parser.add_argument("-w", "--window", type=int, default=60, help="Time window in seconds (default 60)")
    parser.add_argument("-t", "--threshold", type=int, default=3,
                        help="Failed logins in the window that raise a MEDIUM alert (default 3)")
    parser.add_argument("--high", type=int, default=5,
                        help="Failed logins in the window that raise a HIGH alert (default 5)")
    args = parser.parse_args(argv)
    if args.window <= 0 or args.threshold <= 0 or args.high < args.threshold:
        parser.error("window and threshold must be positive and --high >= --threshold")
    return args


def main(argv=None):
    args = parse_args(argv)
    failed_attempts, skipped = parse_logs(args.file)
    if skipped:
        print(f"[!] Skipped {skipped} malformed line(s).")

    alerts = detect_brute_force(failed_attempts, args.window, args.threshold, args.high)
    show_alerts(alerts)
    save_alerts(alerts, args.output)
    return alerts


if __name__ == "__main__":
    main()
