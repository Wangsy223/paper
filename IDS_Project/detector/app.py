from flask import Flask, request, jsonify
import subprocess
import os
import time

app = Flask(__name__)

SNORT_CONF = "/etc/snort/snort.lua"
SNORT_WORKDIR = "/var/log/snort"
LOGDIR = os.path.join(SNORT_WORKDIR, "logs")

def run_snort(pcap_path=None, rule_file=None, extra_args=None):
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    logfile = os.path.join(LOGDIR, f"run_{timestamp}.log")
    os.makedirs(LOGDIR, exist_ok=True)

    cmd = ["snort", "-c", SNORT_CONF]
    if pcap_path:
        cmd += ["-r", pcap_path]
    # Log to given log dir
    cmd += ["-l", LOGDIR, "-A", "console"]
    if extra_args:
        cmd += extra_args.split()

    with open(logfile, "wb") as out:
        proc = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT)
        ret = proc.wait()

    with open(logfile, "r", errors="ignore") as f:
        content = f.read()
    return ret, logfile, content


@app.route('/run', methods=['POST'])
def run():
    data = request.get_json() or {}
    pcap = data.get('pcap_file')
    rule = data.get('rule_file')
    extra = data.get('extra_args')

    # Resolve paths under shared volume
    if pcap:
        pcap_path = os.path.join(SNORT_WORKDIR, pcap)
        if not os.path.isfile(pcap_path):
            return jsonify({"error": "pcap not found", "path": pcap_path}), 400
    else:
        pcap_path = None

    if rule:
        rule_path = os.path.join(SNORT_WORKDIR, rule)
        if not os.path.isfile(rule_path):
            return jsonify({"error": "rule file not found", "path": rule_path}), 400
        # If user provided a specific rule file, ensure it's readable by snort (copied into rules dir)
        # Note: snort.lua should be configured to load rules from /var/log/snort/rules

    ret, logfile, output = run_snort(pcap_path=pcap_path, rule_file=rule, extra_args=extra)
    return jsonify({"returncode": ret, "logfile": logfile, "output_preview": output[:8000]})


@app.route('/status', methods=['GET'])
def status():
    return jsonify({"status": "ready", "snort_conf": SNORT_CONF, "workdir": SNORT_WORKDIR})


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
