IDS_lab

Project skeleton for an "automated hardening" loop designed to run directly inside a VM (Ubuntu 22.04) without Docker.

Structure highlights:
- scripts/install_deps.sh: steps to install dependencies and build DAQ/Snort3 (manual build steps included).
- main.py: driver that loads a seed, generates a rule, produces a variant pcap, runs snort, and parses trace logs.
- defender.py / attacker.py / snort_wrapper.py: modular components with stubs where LLM/Scapy integration should be placed.

Follow scripts/install_deps.sh to prepare the VM, then run: python3 main.py
