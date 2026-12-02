**ARP Guard**

CSE 3461 networking project. Detects conflicting IP-to-MAC claims and unusual ARP bursts using Streamlit, Scapy, and pandas. No packets are sent or captured live.

**Clone the project**

Install Git if needed. On the GitHub repository page, click Code and copy the HTTPS URL.
Replace REPOSITORY_URL below with that URL, then run:

git clone REPOSITORY_URL arp-guard
cd arp-guard

**Setup**

Requires Python 3.11 or newer. Open a terminal in the arp-guard folder.

**macOS or Linux:**
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
streamlit run app.py

**Windows PowerShell:**
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py

Open http://localhost:8501. After installation, both demos work offline without administrator privileges.

**Simulation demo**

Select Simulated traffic and click Reset.
Click Generate Normal Traffic to add one request and one reply.
Click Introduce Spoofing to add a reply claiming the gateway IP with a different MAC.
Compare the replies and view the mapping conflict and alerts.

**PCAP demo**

Select PCAP analysis. Click Analyze normal sample or Analyze spoofing sample.
Normal: 3,563 captured packets, 15 ARP packets, no default alerts.
Spoofing: 16,285 captured packets, 50 ARP packets, two mapping-change warnings.
The normal sample is the portion before the first ARP conflict in the full recording.
Only ARP packets appear in the tables. The samples use relative timestamps; displayed 1970 dates are not the recording date.
Source and capture details are in data/README.md.
You can also upload a PCAP or PCAPNG file up to 20 MiB.

**Results**

Green means no issue detected. Red means suspicious activity was observed.
Warning means a changed IP/MAC claim or an ARP burst.
Critical means a claim differs from the trusted gateway configured in Detection settings.
The packet log shows the latest 30 matching packets.
Switching data sources clears the session and trusted gateway setting.
ARP conflicts can result from legitimate device changes. Alerts do not prove an attack or interception.
