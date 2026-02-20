"""
Simple controller-side helper to trigger Detector's HTTP API.
Usage (from inside controller container or any host that can reach detector:5000):
  python3 trigger_detector.py --pcap pcaps/attack.pcap --rule rules/snort.rules
Paths are relative to the shared_data root (mounted to /app/shared_data in controller, /var/log/snort in detector).
"""
import argparse
import requests
import os

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--host', default='http://detector:5000')
    p.add_argument('--pcap', help='relative path under shared_data, e.g. pcaps/attack.pcap')
    p.add_argument('--rule', help='relative path under shared_data, e.g. rules/snort.rules')
    p.add_argument('--extra', help='extra snort args string', default='')
    args = p.parse_args()

    payload = {}
    if args.pcap:
        payload['pcap_file'] = args.pcap
    if args.rule:
        payload['rule_file'] = args.rule
    if args.extra:
        payload['extra_args'] = args.extra

    url = args.host.rstrip('/') + '/run'
    r = requests.post(url, json=payload, timeout=600)
    print('status:', r.status_code)
    print(r.json())

if __name__ == '__main__':
    main()
