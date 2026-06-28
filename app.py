import streamlit as st
import pandas as pd
from scanner import run_lab_scan, get_historical_scans

# Page Layout configuration
st.set_page_config(page_title="Simple Lab Scanner", page_icon="🛡️", layout="wide")

st.title("Simple Lab Asset Discovery Scanner")
st.write("Enter an internal lab subnet range to discover devices and analyze risks.")

# User inputs
network_range = st.text_input("Target Network Range (e.g., 192.168.1.0/24):", value="172.18.18.0/24")

if st.button("Start Scan"):
    with st.spinner("Scanning network infrastructure using elevated privileges... Please wait..."):
        try:
            results = run_lab_scan(network_range)
            
            if results:
                st.success("Scan Completed Successfully!")
                
                st.subheader("Discovered Assets Overview")
                df_live = pd.DataFrame(results)
                
                # Double-check safety layout mapping to eliminate any potential internal column exceptions
                required_cols = ['IP Address', 'Hostname', 'OS Family', 'Open Ports', 'Risk Level']
                for col in required_cols:
                    if col not in df_live.columns:
                        df_live[col] = "N/A"
                
                # Order columns cleanly for final display layout output
                df_live = df_live[required_cols]
                st.dataframe(df_live, use_container_width=True)
            else:
                st.warning("Scan completed, but no active hosts were discovered on the subnet.")
        except Exception as e:
            st.error(f"Execution Error: {e}")

# --- HISTORICAL LEDGER TRACKING GUI VIEW ---
st.markdown("---")
st.subheader("📜 Historical Database Records")

history_data = get_historical_scans()

if history_data:
    # Format the matrix raw database rows back into a beautiful interactive dataframe panel
    df_hist = pd.DataFrame(history_data, columns=["Scan Timestamp", "Target IP", "Host Target", "Open Ports", "Services Identified", "Risk Level"])
    st.dataframe(df_hist, use_container_width=True)
else:
    st.info("No historical logs found in database ledger yet. Run your first live scan to populate records!")
