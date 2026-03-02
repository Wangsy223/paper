import os
from scapy.all import IP, TCP, Raw, wrpcap
from src.detector.suricata_wrapper import SuricataWrapper
from src.llm_client import LLMClient

def generate_mock_pcap(path):
    """构造包含攻击载荷的流量包"""
    payload = "GET /search?id=1' SELECT * FROM users HTTP/1.1\r\nHost: localhost\r\n\r\n"
    pkt = IP(dst="127.0.0.1")/TCP(dport=80)/Raw(load=payload)
    wrpcap(path, pkt)
    print(f"[*] 已生成测试流量包: {path}")

def run_verification():
    # 1. 初始化路径
    pcap_path = "data/tests/verify.pcap"
    rules_path = "rules/test.rules"
    os.makedirs("data/tests", exist_ok=True)
    
    # 2. 生成测试数据
    generate_mock_pcap(pcap_path)
    
    # 3. 实例化驱动器
    # 确保 config_path 指向你刚才生成的精简版 yaml
    wrapper = SuricataWrapper(config_path="configs/suricata.yaml", log_dir="logs/")
    
    print("[*] 启动 Suricata 引擎进行离线扫描...")
    results = wrapper.run_detection(pcap_path, rules_path)
    
    # 4. 核心验证环节
    print("\n" + "="*40)
    print("【实验反馈数据验证】")
    
    if results["status"] == "success":
        print(f"1. 告警触发状态: {results['alert_triggered']}")
        
        if results["alert_triggered"]:
            print(f"2. 命中的规则消息: {results['alerts'][0]['signature']}")
            print(f"3. 提取的位级载荷: {results['payload_printable']}")
            
            # 批判性检查：载荷是否完整？
            if "SELECT" in results['payload_printable']:
                print("\n[结果] 验证通过：Wrapper 成功解析了位级特征。")
            else:
                print("\n[警告] 验证异常：告警触发但载荷字段解析不完整。")
        else:
            print("\n[失败] Suricata 未能触发告警，请检查规则 sid 或 yaml 配置。")
    else:
        print(f"[错误] 引擎运行失败，原因: {results['reason']}")
    print("="*40)

if __name__ == "__main__":
    run_verification()