import subprocess
import json
import os

class SuricataRunner:
    def __init__(self, config_path, log_dir):
        self.config_path = config_path
        self.log_dir = log_dir
        self.eve_path = os.path.join(log_dir, "eve.json")

    def run_detection(self, pcap_path, rule_path):
        # 清理旧日志
        if os.path.exists(self.eve_path):
            os.remove(self.eve_path)

        # 运行 Suricata
        # -S 参数指定规则文件, -r 指定数据包, -l 指定日志输出目录
        cmd = [
            "suricata", "-c", self.config_path,
            "-S", rule_path,
            "-r", pcap_path,
            "-l", self.log_dir,
            "--runmode", "single" # 适合自动化脚本的单次运行模式
        ]
        
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return self.parse_results()

    def parse_results(self):
        results = {"alert": False, "hits": 0, "metadata": []}
        if not os.path.exists(self.eve_path):
            return results

        with open(self.eve_path, "r") as f:
            for line in f:
                event = json.loads(line)
                if event.get("event_type") == "alert":
                    results["alert"] = True
                    results["hits"] += 1
                    # 关键：提取位级载荷反馈
                    results["metadata"].append({
                        "sid": event["alert"]["signature_id"],
                        "payload": event.get("payload_printable", ""),
                        "offset": event.get("payload_printable_offset", 0)
                    })
        return results