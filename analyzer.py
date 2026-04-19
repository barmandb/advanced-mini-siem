import re
from collections import defaultdict, Counter


FAILED_LOGIN_PATTERNS = [
    r"failed password",
    r"authentication failure",
    r"invalid user",
    r"login failed",
    r"failed login",
    r'"POST /login HTTP/1\.1" 401'
]

NOT_FOUND_PATTERNS = [
    r' 404 ',
    r'"GET .*" 404',
    r'"POST .*" 404',
]

SQLI_PATTERNS = [
    r"' or 1=1",
    r'" or 1=1',
    r"union select",
    r"select .* from",
    r"drop table",
    r"insert into",
    r"or 1=1",
]

SUSPICIOUS_USER_AGENT_PATTERNS = [
    r"sqlmap",
    r"nikto",
    r"nmap",
    r"masscan",
]

IP_REGEX = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
TIME_REGEX = r"\[(.*?)\]"


def extract_ip(line: str) -> str:
    match = re.search(IP_REGEX, line)
    return match.group(0) if match else "Unknown"


def extract_timestamp(line: str) -> str:
    match = re.search(TIME_REGEX, line)
    return match.group(1) if match else "Unknown"


def contains_pattern(line: str, patterns: list[str]) -> bool:
    lower_line = line.lower()
    return any(re.search(pattern, lower_line) for pattern in patterns)


def analyze_log_file(file_path: str) -> dict:
    total_lines = 0
    failed_logins = 0
    not_found_count = 0
    sqli_attempts = 0
    suspicious_agents = 0

    failed_by_ip = defaultdict(int)
    not_found_by_ip = defaultdict(int)
    sqli_by_ip = defaultdict(int)
    suspicious_agent_by_ip = defaultdict(int)
    timeline = Counter()
    alerts = []

    with open(file_path, "r", encoding="utf-8", errors="ignore") as file:
        for line in file:
            total_lines += 1
            ip = extract_ip(line)
            timestamp = extract_timestamp(line)

            if timestamp != "Unknown":
                timeline[timestamp] += 1

            if contains_pattern(line, FAILED_LOGIN_PATTERNS):
                failed_logins += 1
                failed_by_ip[ip] += 1

            if contains_pattern(line, NOT_FOUND_PATTERNS):
                not_found_count += 1
                not_found_by_ip[ip] += 1

            if contains_pattern(line, SQLI_PATTERNS):
                sqli_attempts += 1
                sqli_by_ip[ip] += 1

            if contains_pattern(line, SUSPICIOUS_USER_AGENT_PATTERNS):
                suspicious_agents += 1
                suspicious_agent_by_ip[ip] += 1

    suspicious_failed = {
        ip: count for ip, count in failed_by_ip.items()
        if count >= 5 and ip != "Unknown"
    }

    suspicious_404 = {
        ip: count for ip, count in not_found_by_ip.items()
        if count >= 10 and ip != "Unknown"
    }

    suspicious_sqli = {
        ip: count for ip, count in sqli_by_ip.items()
        if count >= 1 and ip != "Unknown"
    }

    suspicious_agents_detected = {
        ip: count for ip, count in suspicious_agent_by_ip.items()
        if count >= 1 and ip != "Unknown"
    }

    for ip, count in suspicious_failed.items():
        alerts.append({
            "severity": "High" if count >= 10 else "Medium",
            "type": "Brute Force Suspicion",
            "ip": ip,
            "message": f"{count} failed login attempts detected from {ip}"
        })

    for ip, count in suspicious_404.items():
        alerts.append({
            "severity": "Medium",
            "type": "404 Spike",
            "ip": ip,
            "message": f"{count} 404 requests detected from {ip}"
        })

    for ip, count in suspicious_sqli.items():
        alerts.append({
            "severity": "High",
            "type": "Possible SQL Injection",
            "ip": ip,
            "message": f"{count} suspicious SQL-related request(s) detected from {ip}"
        })

    for ip, count in suspicious_agents_detected.items():
        alerts.append({
            "severity": "Medium",
            "type": "Suspicious Tool Signature",
            "ip": ip,
            "message": f"{count} suspicious scanner/tool signature(s) detected from {ip}"
        })

    top_failed_ips = Counter(failed_by_ip).most_common(5)
    top_404_ips = Counter(not_found_by_ip).most_common(5)
    top_sqli_ips = Counter(sqli_by_ip).most_common(5)
    top_tool_ips = Counter(suspicious_agent_by_ip).most_common(5)

    results = {
        "total_lines": total_lines,
        "failed_logins": failed_logins,
        "not_found_count": not_found_count,
        "sqli_attempts": sqli_attempts,
        "suspicious_agents": suspicious_agents,
        "alerts": alerts,
        "top_failed_ips": top_failed_ips,
        "top_404_ips": top_404_ips,
        "top_sqli_ips": top_sqli_ips,
        "top_tool_ips": top_tool_ips,
        "timeline_labels": list(timeline.keys())[:20],
        "timeline_values": list(timeline.values())[:20],
        "high_alerts": sum(1 for a in alerts if a["severity"] == "High"),
        "medium_alerts": sum(1 for a in alerts if a["severity"] == "Medium"),
        "low_alerts": sum(1 for a in alerts if a["severity"] == "Low"),
    }

    return results