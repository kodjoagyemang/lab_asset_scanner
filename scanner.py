import nmap
import sqlite3
import subprocess
from datetime import datetime

def init_db():
    """Initializes the SQLite Database and creates the table if it doesn't exist."""
    conn = sqlite3.connect('scanner_history.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_time TEXT,
            ip TEXT,
            hostname TEXT,
            mac TEXT,
            vendor TEXT,
            ports TEXT,
            services TEXT,
            risk TEXT
        )
    ''')
    conn.commit()
    conn.close()

def run_lab_scan(network_range):
    """Executes a raw shell-level sudo nmap command to bypass library path bugs."""
    # Ensure database infrastructure is provisioned
    init_db()
    
    print(f"[*] Executing shell-level sudo nmap scan on target network: {network_range}")
    
    # 🚀 Run the real sudo nmap command directly via the Linux shell, requesting XML output (-oX -)
    cmd = ["sudo", "nmap", "-O", "-sV", "--top-ports", "20", "-oX", "-", network_range]
    
    try:
        raw_xml = subprocess.check_output(cmd, text=True)
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"Sudo Nmap shell execution failed: {e}")

    # Initialize python-nmap strictly as a parser engine for the raw XML string
    nm = nmap.PortScanner()
    nm.analyse_nmap_xml_scan(nmap_xml_output=raw_xml)
    
    scanned_assets = []
    scan_timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    conn = sqlite3.connect('scanner_history.db')
    cursor = conn.cursor()
    
    for host in nm.all_hosts():
        hostname = nm[host].hostname() if nm[host].hostname() else "Unknown"
        mac_address = nm[host]['addresses'].get('mac', 'Unknown')
        vendor = nm[host]['vendor'].get(mac_address, 'Unknown')
        
        open_ports = []
        services = []  
        highest_risk = "Low"
        
        if 'tcp' in nm[host]:
            for port in nm[host]['tcp']:
                if nm[host]['tcp'][port]['state'] == 'open':
                    port_name = nm[host]['tcp'][port]['name']
                    open_ports.append(str(port))
                    services.append(port_name)  
                    
                    if port in [21, 23, 80]:
                        highest_risk = "High (Cleartext Protocols)"
                    elif port in [445, 3389] and highest_risk != "High":
                        highest_risk = "Medium (Remote Management)"

        ports_str = ", ".join(open_ports) if open_ports else "None"
        services_str = ", ".join(services) if services else "None"

        # Safely extract the root-level OS platform fingerprints caught by Nmap
        os_match = "Unknown"
        if 'osmatch' in nm[host] and nm[host]['osmatch']:
            os_match = nm[host]['osmatch'][0].get('name', 'Unknown')

        # Save directly to the permanent SQLite local ledger
        cursor.execute('''
            INSERT INTO scan_history (scan_time, ip, hostname, mac, vendor, ports, services, risk)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (scan_timestamp, host, hostname, mac_address, vendor, ports_str, services_str, highest_risk))

        # Packaged explicitly with correct uppercase dictionary keys for app.py processing
        scanned_assets.append({
            "IP Address": host,
            "Hostname": hostname,
            "MAC Address": mac_address,
            "Vendor": vendor,
            "OS Family": os_match, 
            "Open Ports": ports_str,
            "Services": services_str,
            "Risk Level": highest_risk
        })
        
    conn.commit()
    conn.close()
    return scanned_assets

def get_historical_scans():
    """Retrieves all past scan information from the SQLite ledger."""
    try:
        conn = sqlite3.connect('scanner_history.db')
        cursor = conn.cursor()
        cursor.execute("SELECT scan_time, ip, hostname, ports, services, risk FROM scan_history ORDER BY id DESC")
        rows = cursor.fetchall()
        conn.close()
        return rows
    except sqlite3.OperationalError:
        return []
