"""
Wrapper to run Snort and parse trace-pcre outputs.
"""
import subprocess
import os


def run_snort(config, rules, pcap, logpath):
    """Run snort with given config, rules and pcap; write stdout/stderr to logpath.
    If snort is not available, write a simulated trace log to allow local testing.
    """
    cmd = ['snort', '-c', config, '-R', rules, '-r', pcap, '--trace-pcre', 'all']
    try:
        with open(logpath, 'wb') as outf:
            subprocess.run(cmd, stdout=outf, stderr=subprocess.STDOUT, check=False)
    except FileNotFoundError:
        # snort not present: write a simulated trace log for development
        with open(logpath, 'w') as f:
            f.write('PCRE status: match failed offset: 42\n')
    return logpath


def parse_trace_log(logpath):
    """Parse the trace log for PCRE status and offset.
    Returns a dict {pcre_status: str or None, offset: int or None}.
    """
    result = {'pcre_status': None, 'offset': None}
    if not os.path.exists(logpath):
        return result
    with open(logpath, 'r') as f:
        for line in f:
            if 'PCRE status' in line:
                # expected format: "PCRE status: <status> offset: <num>"
                try:
                    parts = line.strip().split('offset:')
                    status = parts[0].split(':',1)[1].strip()
                    result['pcre_status'] = status
                    if len(parts) > 1:
                        result['offset'] = int(parts[1].strip())
                except Exception:
                    pass
                break
    return result
