import nmap

nm = nmap.PortScanner()
nm.scan('scanme.nmap.org', '1-100')

for host in nm.all_hosts():
    print("Host:", host)
    for proto in nm[host].all_protocols():
        print("Protocol:", proto)
        for port in nm[host][proto]:
            print("Port:", port, "State:", nm[host][proto][port]['state'])
