# Included capture files

## Public recording used by the dashboard

Source: [researcher111/ARP-pcap-files, arpspoof.pcap](https://github.com/researcher111/ARP-pcap-files/blob/master/arpspoof.pcap).
Downloaded December 2, 2026 from
`https://raw.githubusercontent.com/researcher111/ARP-pcap-files/master/arpspoof.pcap`.
This is a public captured lab example, not a recording of an independently verified
real-world breach. The source repository does not specify a license.

| Local file | Bytes | Captured records | Supported ARP | Default alerts |
|---|---:|---:|---:|---:|
| public_before_spoofing.pcap | 2,481,485 | 3,563 | 15 | 0 |
| public_arpspoof.pcap | 15,127,421 | 16,285 | 50 | 2 |

`public_arpspoof.pcap` is the original file, unchanged. SHA-256:
`0ce605556689edec01ef50703df7cc88c97a0d1731c4938d54cabcb28a71837a`.

`public_before_spoofing.pcap` is the exact byte prefix through record 3,563,
immediately before the first IP/MAC conflict detected by ARP Guard. Its PCAP header,
record headers, packet contents, ordering and timestamps are unchanged. SHA-256:
`9befbc3f7d74a9db860c8f9fb62f27e259a65a3e1cd37472246e9e40ccb7bc4c`.
Reproduce the extraction with `python -m scripts.prepare_public_sample`.
It contains no detected ARP conflicts at default settings; this does not establish
that all its non-ARP traffic is benign. It is a baseline excerpt from the same
recording, not a separate independently labeled normal dataset.

The source preserves these observed identities:

- Gateway: `192.168.1.1`, initially `08:00:27:5e:01:7c`.
- Conflicting claimant: `08:00:27:2d:f8:5a`.
- Target client of the forged gateway replies: `192.168.1.104`.

The first conflict occurs in record 3,564 at timestamp 482.328575 seconds.
A later return to the original gateway MAC produces the second mapping-change alert.
No trusted gateway is configured automatically for PCAP mode. To demonstrate the
stronger trusted-baseline rule, enter the gateway IP/MAC above in Detection settings
and reload the full sample. Never use the fictional simulation gateway for this file.

This capture includes other protocols; the app counts all records but processes
and displays only supported ARP. Thousands of captured records do not mean thousands
of ARP messages. The timestamps are relative, beginning near zero, so the UI's UTC
formatter displays January 1, 1970; this is not the recording date. The original
also contains a short truncated Ethernet frame, retained unchanged and not learned
as an ARP claim. Reading these files never transmits their packets.

## Small synthetic examples

`normal_traffic.pcap` (16 ARP packets) and `spoofing_traffic.pcap` (36 ARP packets)
are generated locally by `python -m scripts.generate_samples`. They remain as small deterministic examples. They are not the dashboard's built-in samples.
The generator does not overwrite either public capture.
