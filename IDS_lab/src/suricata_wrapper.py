import subprocess
import json
import os
import logging
import time
from scapy.all import IP, TCP, Ether, wrpcap

class SuricataRunner:
    def __init__(self, config_path, log_dir):
        """
        :param config_path: 指向一个精简的 suricata.yaml (建议禁用默认规则集)
        :param log_dir: 日志输出目录
        """
        self.config_path = config_path
        self.log_dir = log_dir
        self.eve_path = os.path.join(log_dir, "eve.json")
        os.makedirs(log_dir, exist_ok=True)

    def _payload_to_pcap(self, payload_str: str, pcap_path: str):
        """
        核心改进：利用 Scapy 将字符串载荷封装为符合 Suricata 检测逻辑的 TCP 流量包
        """
        # 构造 HTTP POST 结构的载荷（Suricata 默认对 HTTP 流量审计最严格）
        http_payload = (
            f"POST /search HTTP/1.1\r\n"
            f"Host: 127.0.0.1\r\n"
            f"Content-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: {len(payload_str)}\r\n\r\n"
            f"{payload_str}"
        )
        
        # 构造 TCP 三次握手后的 PUSH 数据包
        pkt = Ether()/IP(dst="127.0.0.1")/TCP(sport=12345, dport=80, flags="PA")/http_payload
        wrpcap(pcap_path, pkt)

    def run_detection(self, payload: str, rule_path: str):
        """
        执行检测逻辑：String Payload -> PCAP -> Suricata -> Result
        """
        temp_pcap = os.path.join(self.log_dir, "temp_attack.pcap")
        
        # 1. 动态生成流量包
        self._payload_to_pcap(payload, temp_pcap)

        # 2. 清理旧日志
        if os.path.exists(self.eve_path):
            os.remove(self.eve_path)

        # 3. 运行 Suricata
        # 使用 -k none 禁用校验和检查（防止 Scapy 生成的包被因校验和错误而丢弃）
        cmd = [
            "suricata", "-c", self.config_path,
            "-S", rule_path,
            "-r", temp_pcap,
            "-l", self.log_dir,
            "-k", "none",
            "--runmode", "single"
        ]
        
        try:
            # 运行并等待结束
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
            # 给文件系统一点同步时间
            time.sleep(0.1)
        except subprocess.CalledProcessError as e:
            logging.error(f"Suricata 运行失败: {e}")
            return {"alert": False, "hits": 0, "metadata": []}

        return self.parse_results()

    def parse_results(self):
        results = {"alert": False, "hits": 0, "metadata": []}
        if not os.path.exists(self.eve_path):
            return results

        try:
            with open(self.eve_path, "r", encoding="utf-8") as f:
                for line in f:
                    event = json.loads(line)
                    if event.get("event_type") == "alert":
                        results["alert"] = True
                        results["hits"] += 1
                        results["metadata"].append({
                            "sid": event["alert"]["signature_id"],
                            "msg": event["alert"]["action"],
                            # 注意：payload 需要在 suricata.yaml 中开启记录
                            "payload": event.get("payload_printable", "")
                        })
        except Exception as e:
            logging.error(f"解析 eve.json 失败: {e}")
        
        return results