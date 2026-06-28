
import streamlit as st
import pandas as pd
from scanner import run_lab_scan

# Set up simple dashboard title
st.title("Simple Lab Asset Discovery Scanner")
st.write("Enter an internal lab subnet range to discover devices and analyze risks.")

# User input field for the target network range
network_range = st.text_input("Target Network Range (e.g., 192.168.1.0/24):", placeholder="192.168.1.0/24")

# Start Scan button trigger
if st.button("Start Scan"):
    if network_range:
        # Visual progress indicator while Nmap runs behind the scenes
        with st.spinner("Scanning network assets... Please wait. (OS tracking requires root runtime)"):
            try:
                # Call our backend scan function
                results = run_lab_scan(network_range)
                
                if results:
                    # Convert list of dicts directly into a clean DataFrame table
                    df = pd.DataFrame(results)
                    
                    st.success("Scan Completed Successfully!")
                    
                    ### Dashboard Summary View
                    st.subheader("Discovered Assets Overview")
                    st.dataframe(df[["IP Address", "Hostname", "OS Family", "Open Ports", "Risk Level"]])
                    
                    ### Technical Deep-Dive Dropdown View
                    st.subheader("Detailed Asset Asset Records")
                    st.json(results)
                    
                    ### Export Feature
                    csv = df.to_csv(index=False).encode('utf-8')
                    st.download_button(
                        label="Export Results to CSV",
                        data=csv,
                        file_name="lab_scan_report.csv",
                        mime="text/csv"
                    )
                else:
                    st.warning("No active hosts found. Verify your WireGuard tunnel link status.")
            except Exception as e:
                st.error(f"Execution Error: {e}. Ensure you are running this app using sudo rights.")
    else:
        st.error("Please supply a valid network target subnet string first.")
