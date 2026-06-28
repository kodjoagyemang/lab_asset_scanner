import nmap

def run_lab_scan(network_range):
    # Initialize the Nmap PortScanner object
    nm = nmap.PortScanner()
    
    print(f"[*] Starting scan on target network: {network_range}")
    
    # Executing Nmap arguments programmatically:
    # -sV: Service version detection
    # -O: Operating System detection (Requires sudo privileges!)
    # --top-ports 20: Scans the most common ports quickly
    nm.scan(hosts=network_range, arguments='-sV --top-ports 20')
    
    scanned_assets = []
    
    # Loop through all discovered live hosts
    for host in nm.all_hosts():
        # 1. Base Asset Discovery Information
        hostname = nm[host].hostname() if nm[host].hostname() else "Unknown"
        mac_address = nm[host]['addresses'].get('mac', 'Unknown')
        vendor = nm[host]['vendor'].get(mac_address, 'Unknown')
        
        # 2. Operating System Detection Logic
        os_name = "Unknown"
        os_family = "Unknown"
        if 'osmatch' in nm[host] and len(nm[host]['osmatch']) > 0:
            best_match = nm[host]['osmatch'][0] # Take the top guess
            os_name = best_match.get('name', 'Unknown')
            if 'osclass' in best_match and len(best_match['osclass']) > 0:
                os_family = best_match['osclass'][0].get('osfamily', 'Unknown')

        # 3. Port, Service, and Risk Check Processing
        open_ports = []
        services = []
        highest_risk = "Low" # Default baseline risk
        
        # Check if any TCP protocols/ports are open
        if 'tcp' in nm[host]:
            for port in nm[host]['tcp']:
                port_state = nm[host]['tcp'][port]['state']
                if port_state == 'open':
                    port_name = nm[host]['tcp'][port]['name']
                    open_ports.append(str(port))
                    services.append(port_name)
                    
                    # Simple Assignment Risk Logic Application:
                    # High Risk Ports: SMB (445), RDP (3389)
                    if port in [445, 3389]:
                        highest_risk = "High"
                    # Medium Risk Ports: HTTP (80), FTP (21) if High isn't already triggered
                    elif port in [80, 21] and highest_risk != "High":
                        highest_risk = "Medium"

        # Bundle the processed data into a structured dictionary for the UI
        asset_data = {
            "IP Address": host,
            "Hostname": hostname,
            "MAC Address": mac_address,
            "Vendor": vendor,
            "OS Name": os_name,
            "OS Family": os_family,
            "Open Ports": ", ".join(open_ports) if open_ports else "None",
            "Services": ", ".join(services) if services else "None",
            "Risk Level": highest_risk
        }
        scanned_assets.append(asset_data)
        
    return scanned_assets
