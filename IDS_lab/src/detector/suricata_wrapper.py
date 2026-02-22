import os
import json
import subprocess
import logging
from typing import Dict, Any, List

class SuricataWrapper:
    def __init__(self, config_path: str = "configs/suricata.yaml", log_dir: str = "logs/"):
        """
        初始化 Suricata 包装器
        :param config_path: suricata.yaml 的路径
        :param log_dir: 实验产生的 eve.json 等日志的存放目录
        """
        self.config_path = config_path
        self.log_dir = log_dir
        self.eve_path = os.path.join(log_dir, "eve.json")
        
        # 确保日志目录存在
        os.makedirs(self.log_dir, exist_ok=True)

    def run_detection(self, pcap_path: str, rules_path: str) -> Dict[str, Any]:
        """
        执行一次自动化检测流程
        """
        # 1. 实验前置：清理旧日志，防止数据污染
        if os.path.exists(self.eve_path):
            os.remove(self.eve_path)

        # 2. 构造指令
        # -c: 指定配置文件, -S: 指定动态生成的规则文件, -r: 读取变体流量包, -l: 日志输出位置
        cmd = [
            "suricata",
            "-c", self.config_path,
            "-S", rules_path,
            "-r", pcap_path,
            "-l", self.log_dir,
            "--runmode", "single" # 单线程模式，便于顺序实验
        ]

        try:
            # 执行 Suricata，捕获输出以备调试
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            if process.returncode != 0:
                logging.error(f"Suricata 运行异常: {process.stderr}")
                return {"status": "error", "reason": "engine_execution_failed"}

            # 3. 解析生成的反馈
            return self._parse_eve_log()

        except subprocess.TimeoutExpired:
            logging.error("Suricata 检测超时")
            return {"status": "error", "reason": "timeout"}
        except Exception as e:
            logging.error(f"Wrapper 发生未知错误: {str(e)}")
            return {"status": "error", "reason": str(e)}

    def _parse_eve_log(self) -> Dict[str, Any]:
        """
        解析引擎生成的 eve.json 原始日志，提炼位级反馈
        """
        results = {
            "status": "success",
            "alert_triggered": False,
            "alerts": [],
            "payload_printable": None,
            "flow_id": None
        }

        if not os.path.exists(self.eve_path):
            return results

        with open(self.eve_path, 'r') as f:
            for line in f:
                try:
                    event = json.loads(line)
                    # 关键：捕获告警事件
                    if event.get("event_type") == "alert":
                        results["alert_triggered"] = True
                        results["alerts"].append({
                            "signature": event["alert"].get("signature"),
                            "category": event["alert"].get("category"),
                            "sid": event["alert"].get("signature_id")
                        })
                        # 核心反馈：提取原始载荷，用于 LLM 分析绕过原因
                        if "payload_printable" in event:
                            results["payload_printable"] = event["payload_printable"]
                    
                    # 辅助：获取流标识
                    if not results["flow_id"]:
                        results["flow_id"] = event.get("flow_id")
                except json.JSONDecodeError:
                    continue

        return results