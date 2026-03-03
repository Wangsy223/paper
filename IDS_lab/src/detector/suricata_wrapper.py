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

    def run_detection(self, pcap_path: str, rules_path: str, anchor_port: Optional[int] = None) -> Dict[str, Any]:
        """
        执行一次自动化检测流程，支持特征锚定过滤与漏报无损回溯
        :param pcap_path: 待检测流量包路径
        :param rules_path: 动态生成的规则文件路径
        :param anchor_port: [核心改进] 攻击流量的锚定端口（源端口），用于排除背景噪声
        """
        # 1. 实验前置：清理旧日志
        if os.path.exists(self.eve_path):
            os.remove(self.eve_path)

        # 2. 构造指令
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

            # 3. 解析反馈：传入锚定端口进行精准过滤
            return self._parse_eve_log(anchor_port)

        except subprocess.TimeoutExpired:
            logging.error("Suricata 检测超时")
            return {"status": "error", "reason": "timeout"}
        except Exception as e:
            logging.error(f"Wrapper 发生未知错误: {str(e)}")
            return {"status": "error", "reason": str(e)}

    def _parse_eve_log(self, anchor_port: Optional[int]) -> Dict[str, Any]:
        """
        解析 eve.json，实现特征锚定过滤逻辑
        """
        results = {
            "status": "success",
            "alert_triggered": False,
            "alerts": [],
            "payload_printable": [],
            "payload_raw": [],        # 存储原始 Base64 数据
            "flow_id": None,
            "feedback_type": None
        }

        if not os.path.exists(self.eve_path):
            return results

        # 预存所有属于“目标流”的事件，过滤良性流量干扰
        target_events = []
        
        with open(self.eve_path, 'r') as f:
            for line in f:
                try:
                    event = json.loads(line)
                    
                    # 如果指定了端口，则仅保留与该端口相关的事件（源端口或目的端口匹配）
                    if anchor_port:
                        event_src_port = event.get("src_port")
                        event_dst_port = event.get("dest_port")
                        if anchor_port not in (event_src_port, event_dst_port):
                            continue # 跳过非锚定流量
                    
                    target_events.append(event)
                    
                    # 捕获锚定流中的告警事件
                    if event.get("event_type") == "alert":
                        results["alert_triggered"] = True
                        results["feedback_type"] = "alert"
                        results["alerts"].append({
                            "signature": event["alert"].get("signature"),
                            "sid": event["alert"].get("signature_id")
                        })
                        self._append_payloads(results, event)
                    
                    if not results["flow_id"]:
                        results["flow_id"] = event.get("flow_id")
                        
                except json.JSONDecodeError:
                    continue

        # [漏报回溯] 如果在锚定流中未触发告警，执行“打捞”逻辑
        if not results["alert_triggered"] and target_events:
            results["feedback_type"] = "missed_flow"
            missed_data = self._backtrack_missed_payload(target_events)
            if missed_data:
                results["payload_printable"].append(missed_data["printable"])
                results["payload_raw"].append(missed_data["raw"])

        return results

    def _append_payloads(self, results: Dict, event: Dict):
        """提取并去重存储载荷（包含 Raw 与 Printable 两种形态）"""
        p_print = event.get("payload_printable")
        p_raw = event.get("payload") 
        
        if p_print and p_print not in results["payload_printable"]:
            results["payload_printable"].append(p_print)
        if p_raw and p_raw not in results["payload_raw"]:
            results["payload_raw"].append(p_raw)

    def _backtrack_missed_payload(self, events: List[Dict]) -> Optional[Dict[str, str]]:
        """从过滤后的目标流中提取原始载荷，应对信息损耗与编码绕过"""
        # 逆序回溯，优先获取最新的流状态
        for event in reversed(events):
            e_type = event.get("event_type")
            p_raw = event.get("payload")
            p_print = event.get("payload_printable")
            
            # HTTP 协议特征补充
            if e_type == "http" and not p_print:
                uri = event.get("http", {}).get("http_uri")
                p_print = f"HTTP_URI: {uri}"
            
            # 只要有原始载荷（Base64），就视为有效回溯
            if p_raw:
                return {
                    "raw": p_raw,
                    "printable": p_print or "No printable content"
                }
        return None