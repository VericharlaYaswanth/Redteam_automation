import nmap

def run_scan(target):
    nm = nmap.PortScanner()
    nm.scan(target, arguments='-sS -sV')

    findings = []
    risk_score = 0

    high_risk_ports = [21, 23, 445, 3389, 3306]

    for host in nm.all_hosts():
        for proto in nm[host].all_protocols():
            for port in nm[host][proto]:
                state = nm[host][proto][port]['state']
                service = nm[host][proto][port]['name']

                if state == "open":
                    if port in high_risk_ports:
                        risk_score += 3
                    else:
                        risk_score += 1

                findings.append({
                    "port": port,
                    "state": state,
                    "service": service
                })

    if risk_score <= 2:
        risk = "Low"
    elif risk_score <= 6:
        risk = "Medium"
    else:
        risk = "High"

    return findings, risk
