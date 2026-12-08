import json

from modules.log_parser import AuthLogParser, WebLogParser
from modules.reporter import Reporter
from modules.responder import ResponseEngine
from modules.threat_intel import ThreatIntel


def main():
    print("Security Automation Tool Starting...")

    # Load configuration
    try:
        with open("config/settings.json", "r") as f:
            config = json.load(f)
    except FileNotFoundError:
        print("Config file not found. Ensure config/settings.json exists.")
        return

    print(f"Loaded configuration. Mode: {config['threat_intel']['mode']}")

    # 1. Parse logs
    print("--- Step 1: Parsing Logs ---")
    auth_events = AuthLogParser(config["log_paths"]["auth"]).parse()
    web_events = WebLogParser(config["log_paths"]["web"]).parse()
    all_events = auth_events + web_events
    print(f"Parsed {len(auth_events)} auth events and {len(web_events)} web events.")

    # 2. Anomaly detection (simple aggregation per source IP)
    print("--- Step 2: Anomaly Detection ---")
    ip_counts = {}
    for event in all_events:
        ip = event["source_ip"]
        ip_counts[ip] = ip_counts.get(ip, 0) + 1

    threshold = config["thresholds"]["failed_logins"]
    suspicious_ips = []
    for ip, count in ip_counts.items():
        if count >= threshold:
            print(f"[ALERT] High volume of events from {ip} (Count: {count})")
            suspicious_ips.append(ip)

    # 3. Threat intelligence enrichment
    print("--- Step 3: TI Enrichment ---")
    ti_engine = ThreatIntel(
        mode=config["threat_intel"]["mode"],
        api_key=config["threat_intel"]["api_key"],
    )
    confirmed_threats = []
    for ip in suspicious_ips:
        ti_data = ti_engine.check_ip(ip)
        print(f"Checking {ip}... Risk Score: {ti_data['risk_score']} ({ti_data['category']})")
        if ti_data["risk_score"] > 50:
            confirmed_threats.append((ip, ti_data))

    # 4. Automated response
    print("--- Step 4: Automated Response ---")
    responder = ResponseEngine()
    for ip, ti_data in confirmed_threats:
        responder.block_ip(
            ip,
            reason=f"High Risk TI Score: {ti_data['risk_score']} - {ti_data['category']}",
        )

    # 5. Reporting
    print("--- Step 5: Reporting ---")
    Reporter(config["output_path"]).generate_report(all_events, responder.actions_taken)

    print("\nSecurity Automation Run Complete.")


if __name__ == "__main__":
    main()
