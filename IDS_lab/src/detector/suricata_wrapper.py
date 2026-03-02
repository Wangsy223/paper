import os
import json
import subprocess
import logging
from typing import Dict, Any, List, Optional

class SuricataWrapper:
    def __init__(self, config_path: str = "configs/suricata.yaml", log_dir: str = "logs/"):
        """
        初始化 Suricata 包装器
        :param config_path: suricata.yaml 的路径
        :param log_dir: 实验产生的 eve.json 等日志的存放目录
        """
        # 使用绝对路径确保在不同目录下运行时的稳定性
        self.config_path = os.path.abspath(config_path)
        self.log_dir = os.path.abspath(log_dir)
        self.eve_path = os.path.join(self.log_dir, "eve.json")
        
        # 确保日志目录存在
        os.makedirs(self.log_dir, exist_ok=True)

    def run_detection(self, pcap_path: str, rules_path: str) -> Dict[str, Any]:
        """
        执行一次自动化检测流程，支持漏报载荷自动回溯
        """
        # 1. 实验前置：清理旧日志，确保本次实验数据的原子性
        if os.path.exists(self.eve_path):
            os.remove(self.eve_path)

        # 2. 构造指令
        # 使用绝对路径以防 Suricata 找不到文件
        abs_pcap = os.path.abspath(pcap_path)
        abs_rules = os.path.abspath(rules_path)

        cmd = [
            "suricata",
            "-c", self.config_path,
            "-S", abs_rules,
            "-r", abs_pcap,
            "-l", self.log_dir,
            "--runmode", "single"
        ]

        try:
            # 执行检测引擎
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            if process.returncode != 0:
                logging.error(f"Suricata 运行异常: {process.stderr}")
                return {"status": "error", "reason": "engine_execution_failed"}

            # 3. 解析反馈逻辑：包含告警解析与漏报回溯
            return self._parse_eve_log()

        except subprocess.TimeoutExpired:
            logging.error("Suricata 检测超时")
            return {"status": "error", "reason": "timeout"}
        except Exception as e:
            logging.error(f"Wrapper 发生未知错误: {str(e)}")
            return {"status": "error", "reason": str(e)}

    def _parse_eve_log(self) -> Dict[str, Any]:
        results = {
            "status": "success",
            "alert_triggered": False,
            "alerts": [],
            "payload_printable": [],
            "payload_raw": [],        # 新增：存储原始 Base64 数据
            "flow_id": None,
            "feedback_type": None
        }

        if not os.path.exists(self.eve_path):
            return results

        all_events = []
        with open(self.eve_path, 'r') as f:
            for line in f:
                try:
                    event = json.loads(line)
                    all_events.append(event)
                    
                    if event.get("event_type") == "alert":
                        results["alert_triggered"] = True
                        results["feedback_type"] = "alert"
                        results["alerts"].append({
                            "signature": event["alert"].get("signature"),
                            "sid": event["alert"].get("signature_id")
                        })
                        
                        # 同时提取两种形态的载荷
                        self._append_payloads(results, event)
                    
                    if not results["flow_id"]:
                        results["flow_id"] = event.get("flow_id")
                except json.JSONDecodeError:
                    continue

        # 如果未触发告警，回溯提取原始流数据
        if not results["alert_triggered"] and all_events:
            results["feedback_type"] = "missed_flow"
            # 这里的回溯现在会返回一个包含 raw 和 printable 的字典
            missed_data = self._backtrack_missed_payload(all_events)
            if missed_data:
                results["payload_printable"].append(missed_data["printable"])
                results["payload_raw"].append(missed_data["raw"])

        return results

    def _append_payloads(self, results: Dict, event: Dict):
        """辅助方法：提取并去重存储载荷"""
        p_print = event.get("payload_printable")
        p_raw = event.get("payload") # Suricata 默认输出的 Base64 字段
        
        if p_print and p_print not in results["payload_printable"]:
            results["payload_printable"].append(p_print)
        if p_raw and p_raw not in results["payload_raw"]:
            results["payload_raw"].append(p_raw)

    def _backtrack_missed_payload(self, events: List[Dict]) -> Optional[Dict[str, str]]:
        """回溯提取：确保提取原始 Base64 载荷以应对编码绕过"""
        for event in reversed(events):
            e_type = event.get("event_type")
            
            # 无论 http 还是 flow，都尝试获取原始 payload (Base64)
            p_raw = event.get("payload")
            p_print = event.get("payload_printable")
            
            # 如果是 HTTP 事件，可以补充 URI 等信息到 printable 中
            if e_type == "http" and not p_print:
                uri = event.get("http", {}).get("http_uri")
                p_print = f"HTTP_URI: {uri}"
            
            if p_raw:
                return {
                    "raw": p_raw,
                    "printable": p_print or "No printable content"
                }
        return None