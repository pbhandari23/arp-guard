# run with streamlit run app.py
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import streamlit as st

from src.detector import DetectorConfig
from src.pcap_analyzer import analyze_bytes, MAX_BYTES
from src.session import MonitorSession
from src.simulator import GATEWAY_IP, GATEWAY_MAC, VICTIM_MAC, ATTACKER_MAC

ROOT = Path(__file__).resolve().parent
st.set_page_config(page_title="ARP Guard", layout="wide", initial_sidebar_state="collapsed")
# basic page styling
st.markdown("""<style>
.stApp { background: white; color: black; }
.stApp, .stApp p, .stApp label {
    font-family: "Times New Roman", Times, serif;
    font-size: 16px;
}
.block-container { max-width: 1150px; padding: 1rem 1.5rem; }
.stApp h1, .stApp h2, .stApp h3 { font-family: "Times New Roman", Times, serif; font-size: 18px; }
.stApp button {
    font-family: Arial, sans-serif; background: #eeeeee; color: black;
    border: 1px solid #777777; border-radius: 0; min-height: 0; padding: 3px 9px;
    box-shadow: none;
}
.stApp button:hover { background: #dddddd; color: black; border-color: black; }
.stApp button:disabled { color: #777777; }
.stApp button p { font-family: Arial, sans-serif; font-size: 13px; }
.stApp input, .stApp textarea, .stApp [data-baseweb="select"] {
    font-family: Arial, sans-serif; font-size: 13px; border-radius: 0;
}
.stApp [data-baseweb="base-input"], .stApp [data-baseweb="input"],
.stApp [data-baseweb="select"] > div, .stApp [data-testid="stForm"],
.stApp [data-testid="stExpander"] details { border-radius: 0; box-shadow: none; }
.stApp [data-testid="stForm"] { border: 0; padding: 0; }
.stApp [data-testid="stTable"] table { font-size: 13px; border-collapse: collapse; }
.stApp [data-testid="stTable"] th, .stApp [data-testid="stTable"] td {
    border: 1px solid #aaaaaa; padding: 3px 6px; color: black;
}
[data-testid="stSidebar"], [data-testid="stSidebarCollapsedControl"],
[data-testid="stHeader"], footer { display: none; }
</style>""", unsafe_allow_html=True)

# stop capture left over from an older version
previous = st.session_state.get("monitor")
if previous is not None and hasattr(previous, "capture"):
    if previous.capture is not None and not previous.capture.stop():
        st.write("Stopping the old capture. Refresh in a moment.")
        st.stop()
    st.session_state.monitor = MonitorSession()
elif previous is None:
    st.session_state.monitor = MonitorSession()
# clear old demo data if the addresses change
demo_addresses = ("single-reply-v1", GATEWAY_IP, GATEWAY_MAC, VICTIM_MAC, ATTACKER_MAC)
if st.session_state.get("demo_address_version") != demo_addresses:
    st.session_state.monitor = MonitorSession()
    st.session_state.demo_address_version = demo_addresses
monitor = st.session_state.monitor


def utc(timestamp):
    return datetime.fromtimestamp(float(timestamp), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"


def display_frame(rows):
    df = pd.DataFrame(rows)
    for column in ("timestamp", "First seen", "Last seen"):
        if column in df:
            df[column] = df[column].map(utc)
    return df


def load_capture(data, name):
    result = analyze_bytes(data)
    monitor.reset()
    monitor.pcap_result = result
    monitor.pcap_name = name
    if not result.error:
        monitor.detector.process_many(result.observations)


st.write("**ARP Guard — CSE 3461**")
source = st.selectbox("Data source", ["Simulated traffic", "PCAP analysis"])
monitor.switch_source(source)
with st.expander("Detection settings", expanded=False):
    with st.form("detector_settings_" + source):
        st.markdown("**Detection settings**")
        gateway_ip = st.text_input("Trusted gateway IPv4 (optional)", value=monitor.config.gateway_ip or "")
        gateway_mac = st.text_input("Trusted gateway MAC (optional)", value=monitor.config.gateway_mac or "")
        window = st.number_input("Sliding window (seconds)", 1.0, 120.0, float(monitor.config.window_seconds), 1.0)
        threshold = st.number_input("Reply threshold per sender MAC", 1, 10000, monitor.config.reply_threshold)
        gratuitous_threshold = st.number_input("Gratuitous threshold per sender MAC", 1, 10000, monitor.config.gratuitous_threshold)
        cooldown = st.number_input("Alert cooldown (seconds)", 0.0, 300.0, float(monitor.config.cooldown_seconds), 5.0)
        if st.form_submit_button("Apply settings & reset", width="content"):
            try:
                config = DetectorConfig(gateway_ip=gateway_ip.strip() or None,
                                        gateway_mac=gateway_mac.strip() or None,
                                        window_seconds=window, reply_threshold=int(threshold),
                                        gratuitous_threshold=int(gratuitous_threshold), cooldown_seconds=cooldown)
                monitor.config = config
                monitor.reset()
                st.success("Settings applied; session cleared")
            except ValueError as exc:
                st.error(str(exc))

def dashboard():
    if monitor.source == "Simulated traffic":
        controls = st.columns(3)
        if controls[0].button("Generate Normal Traffic", width="content"):
            monitor.detector.process_many(monitor.simulator.manual_normal())
        if controls[1].button("Introduce Spoofing", width="content"):
            # add the normal exchange first if needed
            if GATEWAY_IP not in monitor.detector.mappings:
                monitor.detector.process_many(monitor.simulator.manual_normal())
            monitor.detector.process_many(monitor.simulator.manual_attack())
        if controls[2].button("Reset", width="content"):
            monitor.reset()
    elif monitor.source == "PCAP analysis":
        st.markdown("[Capture source](https://github.com/researcher111/ARP-pcap-files/blob/master/arpspoof.pcap)")
        c1, c2, c3 = st.columns(3)
        if c1.button("Analyze normal sample", width="content"):
            load_capture((ROOT / "data/public_before_spoofing.pcap").read_bytes(), "public_before_spoofing.pcap")
        if c2.button("Analyze spoofing sample", width="content"):
            load_capture((ROOT / "data/public_arpspoof.pcap").read_bytes(), "public_arpspoof.pcap")
        if c3.button("Clear analysis", width="content"):
            monitor.reset()
        with st.expander("Use your own capture (optional)"):
            st.caption("PCAP / PCAPNG, up to 20 MiB. Only ARP packets are analyzed.")
            upload = st.file_uploader("Upload a capture", type=["pcap", "pcapng"])
            if st.button("Analyze uploaded capture", disabled=upload is None):
                if upload.size > MAX_BYTES:
                    st.error("Capture exceeds the 20 MiB limit.")
                else:
                    load_capture(upload.getvalue(), upload.name)
        if monitor.pcap_result:
            result = monitor.pcap_result
            st.caption(f"{monitor.pcap_name}: {result.scanned:,} records scanned · {len(result.observations):,} supported ARP · "
                       f"{result.non_arp:,} non-ARP · {result.malformed:,} rejected ARP")
            if result.error:
                st.error(result.error)
            if result.warning:
                st.warning(result.warning)
            if monitor.pcap_name in ("public_before_spoofing.pcap", "public_arpspoof.pcap"):
                st.caption("Samples use relative timestamps; 1970 is not the recording date. "
                           "Normal sample = traffic before the first ARP conflict.")

    detector = monitor.detector
    st.write(
        f"ARP packets: {detector.stats['total']} | Requests: {detector.stats['requests']} | "
        f"Replies: {detector.stats['replies']} | Sender MACs: {len(detector.macs)} | "
        f"Alerts: {detector.stats['alerts_total']}"
    )
    st.subheader("ARP Mapping Table")
    mappings = display_frame(detector.mapping_rows())
    if mappings.empty:
        st.write("No mappings yet.")
    else:
        visible = mappings.head(100).copy()
        flagged = visible["Conflict observed"] | visible["Trusted mismatch"]
        visible.insert(1, "Status", flagged.map({True: "Conflict / suspicious", False: "No conflict detected"}))
        st.table(visible.style.apply(
            lambda row: ["background-color: #f8d7da; color: #721c24" if
                         row["Conflict observed"] or row["Trusted mismatch"] else
                         "background-color: #d4edda; color: #155724"] * len(row), axis=1))
        if len(mappings) > 100:
            st.write("Showing the first 100 mappings.")
    st.write(f"Gratuitous ARP: {detector.stats['gratuitous']} | Probes: {detector.stats['probes']} | "
             f"Out of order: {detector.stats['late']}")
    st.subheader("Security Alerts")
    if not detector.alerts:
        st.write("No alerts. The observed mappings have not conflicted.")
    else:
        names = {
            "ip_mac_conflict": "Same IP, different MAC",
            "trusted_gateway_mismatch": "Wrong MAC for trusted gateway",
            "reply_burst": "Too many ARP replies",
            "gratuitous_burst": "Burst of ARP announcements",
        }
        rows = [{
            "Time (UTC)": utc(a.timestamp),
            "Severity": a.severity.upper(),
            "Alert": names.get(a.category, a.category.replace("_", " ")),
            "IP address": a.ip_address,
            "Old / expected MAC": a.previous_mac or "Not applicable",
            "New / observed MAC": a.new_mac,
        } for a in list(detector.alerts)[-20:][::-1]]
        alerts = pd.DataFrame(rows)
        st.table(alerts.style.apply(
            lambda row: ["background-color: #f8d7da; color: #721c24" if row["Severity"] == "CRITICAL" else
                         "background-color: #fff0d4; color: #754800"] * len(row), axis=1))
        st.caption("Warning = conflict or burst. Critical = trusted gateway mismatch. Alerts do not prove an attack.")
        if len(detector.alerts) > 20:
            st.caption("Showing the latest 20 alerts, newest first.")
    st.subheader("Packet Log")
    c1, c2 = st.columns(2)
    operation = c1.selectbox("ARP operation", ["All", "Request", "Reply"])
    suspicious_only = c2.checkbox("Suspicious observations only")
    log = display_frame(list(detector.observations))
    if not log.empty:
        if operation != "All":
            log = log[log.operation == operation]
        if suspicious_only:
            log = log[log.suspicious]
        columns = ["timestamp", "operation", "sender_ip", "sender_mac", "target_ip", "target_mac", "gratuitous", "suspicious"]
        visible = log.iloc[::-1].head(30)[columns].copy()
        visible.insert(2, "Status", visible.suspicious.map({True: "Suspicious", False: "Normal"}))
        st.table(visible.style.apply(
            lambda row: ["background-color: #f8d7da; color: #721c24" if row["suspicious"] else
                         "background-color: #d4edda; color: #155724"] * len(row), axis=1))
        if len(log) > 30:
            st.caption(f"Showing the latest 30 of {len(log)} matching packets.")
    else:
        st.write("No packets yet.")
    st.subheader("How ARP works")
    st.markdown("""
**Requests and replies.** A device broadcasts an ARP request to find the MAC address
for an IPv4 address on its LAN. The owner replies, and the requesting device can
remember that mapping in its ARP cache.

**Spoofing.** Ordinary ARP does not authenticate these claims. A forged reply can
claim the gateway's IP using another MAC. If a host accepts it, traffic could be
redirected and a man-in-the-middle position may be possible. This app detects
suspicious claims; it does not establish that interception happened.

**What we check.** A changed IP-to-MAC claim raises a warning. A claim that disagrees
with the configured trusted gateway raises a critical alert. Reply and gratuitous
ARP bursts are counted per sender MAC over the configured time window.
Gratuitous ARP means the sender IP and target IP match.

**False positives.** Failover, NIC replacement, and normal announcements can cause
alerts too. Check the mapping against a trusted source before deciding it is an attack.
Managed switches can use Dynamic ARP Inspection; HTTPS helps protect application data.
""")
    if detector.stats["mapping_capacity_skips"] or detector.stats["device_capacity_skips"]:
        st.warning("An entity tracking limit was reached. Reset the session or analyze a smaller capture; some new identities could not be retained.")


dashboard()
