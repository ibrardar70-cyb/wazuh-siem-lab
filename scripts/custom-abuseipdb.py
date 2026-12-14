#!/var/ossec/framework/python/bin/python3
# Wazuh integration: look up the source IP of an alert on AbuseIPDB and
# send the reply back to the manager (picked up by rule 100200).
# Install to /var/ossec/integrations/ (owner root:wazuh, mode 750).
import sys, json, time, socket, requests

LOG = "/var/ossec/logs/integrations.log"
def log(msg):
    with open(LOG, "a") as f:
        f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + "abuseipdb: " + msg + "\n")

try:
    alert_file, api_key, url = sys.argv[1], sys.argv[2], sys.argv[3]
    alert = json.load(open(alert_file))
    data = alert.get("data", {})
    ip = data.get("srcip") or data.get("win", {}).get("eventdata", {}).get("ipAddress")
    if not ip:
        sys.exit(0)
    r = requests.get(url, params={"ipAddress": ip, "maxAgeInDays": 90},
                     headers={"Key": api_key, "Accept": "application/json"}, timeout=10)
    r.raise_for_status()
    d = r.json()["data"]
    result = {"integration": "custom-abuseipdb", "source_rule": alert["rule"]["id"],
              "abuseipdb": {k: d.get(k) for k in ("ipAddress", "isPublic",
                  "abuseConfidenceScore", "totalReports", "countryCode", "isp")}}
    log("ip=%s score=%s reports=%s" % (ip, d.get("abuseConfidenceScore"),
        d.get("totalReports")))
    a = alert.get("agent", {})
    if a.get("id", "000") == "000":
        head = "1:custom-abuseipdb:"
    else:
        head = "1:[%s] (%s) %s->custom-abuseipdb:" % (a["id"], a["name"], a.get("ip", "any"))
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.connect("/var/ossec/queue/sockets/queue")
    s.send((head + json.dumps(result)).encode())
except Exception as e:
    log("ERROR %s" % e)
    sys.exit(1)
