#!/usr/bin/env python3
"""
Main driver for the automated hardening loop.

Flow:
 - load a seed from data/poc_seeds/
 - call defender.generate_rule() -> rules/initial.rules
 - call attacker.generate_variant() -> data/variants/variant_1.pcap
 - call snort_wrapper.run_snort(...) to produce data/trace_logs/run_1.log
 - parse log and (in a real setup) feed back failures to defender
"""
import os
from defender import generate_rule
from attacker import generate_variant
from snort_wrapper import run_snort, parse_trace_log


def find_seed(seed_dir):
    for name in sorted(os.listdir(seed_dir)):
        path = os.path.join(seed_dir, name)
        if os.path.isfile(path):
            return path
    return None


def ensure_dirs(base):
    for d in [os.path.join(base,'data','variants'), os.path.join(base,'data','trace_logs')]:
        os.makedirs(d, exist_ok=True)


def main():
    base = os.path.dirname(__file__)
    seed_dir = os.path.join(base, 'data', 'poc_seeds')
    ensure_dirs(base)

    seed_file = find_seed(seed_dir)
    if not seed_file:
        print('No seed found in', seed_dir)
        return

    with open(seed_file, 'r') as f:
        payload = f.read().strip()

    rules_path = os.path.join(base, 'rules', 'initial.rules')
    print('Generating initial rule ->', rules_path)
    generate_rule(payload, rules_path)

    pcap_path = os.path.join(base, 'data', 'variants', 'variant_1.pcap')
    print('Generating variant pcap ->', pcap_path)
    generate_variant(payload, pcap_path)

    log_path = os.path.join(base, 'data', 'trace_logs', 'run_1.log')
    print('Running snort (may require Snort 3 installed)')
    run_snort(config=os.path.join(base,'config','snort.lua'), rules=rules_path, pcap=pcap_path, logpath=log_path)

    print('Parsing trace log ->', log_path)
    result = parse_trace_log(log_path)
    print('Trace parse result:', result)


if __name__ == '__main__':
    main()
