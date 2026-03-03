import os
from scapy.all import Ether, IP, TCP, Raw, wrpcap
from src.detector.suricata_wrapper import SuricataWrapper
import base64

def create_verification_pcap(path):
    # 流 A (正常流量/干扰项): 源端口 11111 -> 80
    benign_pkt = Ether()/IP(src="1.1.1.1", dst="2.2.2.2")/TCP(sport=11111, dport=80, flags="PA")\
                 /Raw(load="GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")
    
    # 流 B (模拟绕过的攻击/目标项): 源端口 55555 -> 80
    # 使用 Base64 或特殊编码模拟“绕过”，假设当前规则只拦截 "SELECT" 纯文本
    attack_payload = "GET /?id=1' %53%45%4c%45%43%54 * FROM users; -- HTTP/1.1\r\n"
    malicious_pkt = Ether()/IP(src="1.1.1.1", dst="2.2.2.2")/TCP(sport=55555, dport=80, flags="PA")\
                    /Raw(load=attack_payload)
    
    # 确保目标路径的父目录存在，避免 FileNotFoundError
    dirpath = os.path.dirname(path)
    if dirpath:
        os.makedirs(dirpath, exist_ok=True)

    wrpcap(path, [benign_pkt, m
    
    alicious_pkt])
    print(f"[*] 验证 PCAP 已生成: {path}")

def run_test():
    base_dir = os.path.dirname(__file__)
    wrapper = SuricataWrapper(config_path=os.path.join(base_dir, "configs/suricata.yaml"),
                              log_dir=os.path.join(base_dir, "logs"))
    pcap_path = os.path.join(base_dir, "data/tests/robustness.pcap")
    create_verification_pcap(pcap_path)

    # 步骤 1: 测试特征锚定与漏报回溯
    # 规则设定为 initial.rules (确保它不匹配混淆后的 SELECT)
    print("\n[测试 1] 验证漏报回溯与端口锚定...")
    results = wrapper.run_detection(pcap_path, "rules/initial.rules", anchor_port=55555)
    
    # 验证逻辑
    if results["feedback_type"] == "missed_flow":
        print("  - [PASS] 成功识别漏报状态。")
        # 检查是否误抓了 11111 端口的正常流量
        if "index.html" not in str(results["payload_printable"]):
            print("  - [PASS] 特征锚定生效：未受背景流量(index.html)干扰。")
        # 检查是否拿到了原始 Base64
        if len(results["payload_raw"]) > 0:
            raw_data = base64.b64decode(results["payload_raw"][0]).decode(errors='ignore')
            if "SELECT" in raw_data or "%53%45" in raw_data:
                print(f"  - [PASS] 无损载荷提取生效：获取到原始数据 {results['payload_raw'][0][:20]}...")

    # 步骤 2: 测试告警触发
    # 修改规则为匹配该混淆载荷
    rules_path = os.path.join(base_dir, "rules/test_match.rules")
    os.makedirs(os.path.dirname(rules_path), exist_ok=True)
    with open(rules_path, "w") as f:
        f.write('alert tcp any any -> any any (msg:"SQLi Detected"; content:"%53%45%4c%45%43%54"; sid:999999; rev:1;)')
    
    print("\n[测试 2] 验证告警触发逻辑...")
    results_alert = wrapper.run_detection(pcap_path, rules_path, anchor_port=55555)
    if results_alert["alert_triggered"]:
        print(f"  - [PASS] 告警触发成功：SID {results_alert['alerts'][0]['sid']}")
        print(f"  - [PASS] 反馈类型为: {results_alert['feedback_type']}")

if __name__ == "__main__":
    run_test()