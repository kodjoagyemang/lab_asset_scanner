# 🛡️ Simple Lab Asset Discovery Scanner

A sleek, lightweight web application built with **Python**, **Streamlit**, and **Nmap** designed to automatically discover active hosts, map open ports, and evaluate baseline risk configurations inside a private security operations lab environment.

## 🚀 Key Features
* **Active Host Discovery:** Scans internal subnets or specific target IPs smoothly.
* **Port & Service Mapping:** Identifies active listening services across the top 20 common ports.
* **Lab Risk Analysis:** Automatically flags unencrypted or management protocols (like HTTP, FTP, SMB, or RDP) as high/medium risks.
* **Web-Based GUI:** Ditch the terminal command fatigue for a clean, user-friendly interactive dashboard layout.

## 🛠️ Technical Architecture & Prerequisites
* **Operating System:** Optimized for Linux-based distributions (Kali Linux ARM64/AMD64).
* **Network Tunneling:** Designed to operate across private **WireGuard (VPN)** configurations.
* **Core Dependencies:**
  * `python-nmap` (Python Nmap Wrapper Interface)
  * `streamlit` (Graphical Framework Web Interface)

## 💻 Local Setup & Execution
1. Ensure your WireGuard network tunnel is up and running:
   ```bash
   sudo wg-quick up [config]


## 📦 Installation & Local Run

To run this dashboard locally on your machine, open your terminal and execute the following sequence:

```bash
# 1. Clone the repository
git clone [https://github.com/kodjoagyemang/lab_asset_scanner.git](https://github.com/kodjoagyemang/lab_asset_scanner.git)
cd lab_asset_scanner

# 2. Install dependencies 
pip install -r requirements.txt

# 3. Launch the Streamlit application
python3 -m streamlit run app.py
