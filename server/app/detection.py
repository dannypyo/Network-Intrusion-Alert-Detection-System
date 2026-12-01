from collections import Counter
from datetime import datetime, timezone
from typing import List, Dict, Any, Tuple

# Rule Thresholds
FAILED_LOGIN_THRESHOLD = 5  # Brute force: MORE than this many failed logins for one username
SPRAY_USERNAME_THRESHOLD = 5  # Password spraying: this many or more different usernames
FAILED_LOGIN_WINDOW_S = 60
TRAFFIC_BYTES_THRESHOLD = 1000000  
RESPONSE_TIME_THRESHOLD_MS = 1000.0

class DetectionEngine:
    def __init__(self):
        # source IP -> (time, username) of each recent failed login
        self.failed_login_history: Dict[str, List[Tuple[datetime, str]]] = {}
        self.service_downtime_counts: Dict[tuple, int] = {}

    def evaluate_report(self, report: Dict[str, Any]) -> List[Dict[str, Any]]:
        alerts = []
        agent_id = report.get("agent_id")
        timestamp_str = report.get("timestamp")
        report_time = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))

        # 1. Failed logins: brute force (one account guessed many times) and
        #    password spraying (many accounts tried a few times each).
        # Record every login in this report first, then check each IP once,
        # so one report raises at most one alert of each kind per IP.
        reported_ips = set()
        for login in report.get("failed_logins", []):
            ip = login.get("source_ip")
            if ip:
                if ip not in self.failed_login_history:
                    self.failed_login_history[ip] = []
                self.failed_login_history[ip].append((report_time, login.get("user", "")))
                reported_ips.add(ip)

        for ip in sorted(reported_ips):
            # Keep attempts within the window
            self.failed_login_history[ip] = [
                (t, user) for t, user in self.failed_login_history[ip]
                if (report_time - t).total_seconds() <= FAILED_LOGIN_WINDOW_S
            ]
            attempts_per_user = Counter(user for _, user in self.failed_login_history[ip])

            # The server deduplicates repeated alerts by their key.
            # Keys leave out the username, because the attacker chooses it.
            user, attempts = attempts_per_user.most_common(1)[0]
            if attempts > FAILED_LOGIN_THRESHOLD:
                alerts.append({
                    "key": f"BRUTE_FORCE_LOGIN:{agent_id}:{ip}",
                    "agent_id": agent_id,
                    "type": "BRUTE_FORCE_LOGIN",
                    "severity": "HIGH",
                    "message": f"More than {FAILED_LOGIN_THRESHOLD} failed logins for '{user}' from IP {ip} within {FAILED_LOGIN_WINDOW_S}s."
                })

            if len(attempts_per_user) >= SPRAY_USERNAME_THRESHOLD:
                alerts.append({
                    "key": f"PASSWORD_SPRAY:{agent_id}:{ip}",
                    "agent_id": agent_id,
                    "type": "PASSWORD_SPRAY",
                    "severity": "HIGH",
                    "message": f"Failed logins for {len(attempts_per_user)} different usernames from IP {ip} within {FAILED_LOGIN_WINDOW_S}s."
                })

        # 2. Traffic Spike check
        traffic = report.get("traffic", {})
        interval = traffic.get("interval_s", 10)
        total_bps = (traffic.get("bytes_in", 0) + traffic.get("bytes_out", 0)) / interval if interval > 0 else 0
        if total_bps > TRAFFIC_BYTES_THRESHOLD:
            alerts.append({
                "key": f"TRAFFIC_SPIKE:{agent_id}",
                "agent_id": agent_id,
                "type": "TRAFFIC_SPIKE",
                "severity": "MEDIUM",
                "message": f"High traffic rate detected: {total_bps:.2f} bytes/sec."
            })

        # 3. Services check (Latency & Availability)
        for svc in report.get("services", []):
            svc_key = (agent_id, svc.get("name"))
            
            # response_ms is null when the service gave no response at all
            response_ms = svc.get("response_ms")
            if response_ms is not None and response_ms > RESPONSE_TIME_THRESHOLD_MS:
                alerts.append({
                    "key": f"HIGH_LATENCY:{agent_id}:{svc.get('name')}",
                    "agent_id": agent_id,
                    "type": "HIGH_LATENCY",
                    "severity": "LOW",
                    "message": f"Service '{svc.get('name')}' response time is {svc.get('response_ms')}ms."
                })

            if not svc.get("up", True):
                self.service_downtime_counts[svc_key] = self.service_downtime_counts.get(svc_key, 0) + 1
                if self.service_downtime_counts[svc_key] >= 2:
                    alerts.append({
                        "key": f"SERVICE_DOWN:{agent_id}:{svc.get('name')}",
                        "agent_id": agent_id,
                        "type": "SERVICE_DOWN",
                        "severity": "HIGH",
                        "message": f"Service '{svc.get('name')}' has been down for 2 consecutive checks."
                    })
            else:
                self.service_downtime_counts[svc_key] = 0

        return alerts