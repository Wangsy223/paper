import logging
import base64
from typing import Dict, Any, Optional

class RuleHardener:
    def __init__(self, llm_client: Any):
        """
        初始化规则加固器
        :param llm_client: 您的 LLM 客户端实例
        """
        self.llm = llm_client

    # --- 阶段 1: 初始规则生成 (基于原始 POC) ---
    def generate_initial_rule(self, poc_payload: str, sid: int = 1000001) -> Optional[str]:
        # 定义系统角色
        system_p = "你是一名入侵检测系统 (IDS) 专家，负责将攻击样本转化为 Suricata 检测规则。"
        # 定义具体任务
        user_p = (
            f"【原始攻击 POC】: `{poc_payload}`\n\n"
            f"任务：请为此生成一条最基础的 Suricata 初始检测规则。\n"
            f"要求：仅提取最明显的特征字符串，使用 `content` 匹配，必须包含 SID: {sid}。\n"
            f"仅输出规则文本。"
        )
        
        logging.info(f"正在基于 POC 提取特征并生成规则 (SID: {sid})...")

        # 传入两个参数
        raw_output = self.llm.ask(system_p, user_p)
        return self._sanitize_rule(raw_output) if raw_output else None

    # --- 阶段 2: 规则持续加固 (基于检测反馈) ---
    def generate_optimized_rule(self, current_rule: str, feedback: Dict[str, Any]) -> Optional[str]:
        # 定义系统角色
        system_p = "你是一名资深安全研判专家，擅长通过正则表达式加固 IDS 规则以防御对抗性绕过。"
        # 定义具体任务
        p_print = feedback.get("payload_printable", ["None"])[0]
        p_raw = feedback.get("payload_raw", ["None"])[0]
        
        user_p = (
            f"【当前规则】: `{current_rule}`\n"
            f"【漏报载荷 (可读)】: `{p_print}`\n"
            f"【原始载荷 (Base64)】: `{p_raw}`\n\n"
            "任务：分析 Base64 中的编码混淆（如 URL 编码、大小写混淆），将规则进化为 `pcre` 正则表达式。保持 SID 不变，仅输出规则。"
        )
        
        logging.info("正在执行规则进化推理...")

        # 传入两个参数
        new_rule = self.llm.ask(system_p, user_p)
        return self._sanitize_rule(new_rule) if new_rule else None

    def _build_hardening_prompt(self, current_rule: str, mode: str, p_print: str, p_raw: str) -> str:
        """
        构造用于加固的深度推理 Prompt
        """
        # 判定场景：是改进现有规则，还是修补漏报漏洞
        scenario = "【场景：漏报修复】当前规则完全未能触发告警。" if mode == "missed_flow" else "【场景：防御加固】当前规则虽命中，但需要防御变体。"
        
        prompt = (
            f"你是一名资深安全研判专家。你需要优化现有的 Suricata 规则以应对对抗性绕过。\n\n"
            f"{scenario}\n"
            f"【当前规则】: `{current_rule}`\n"
            f"【反馈载荷 (规范化)】: `{p_print}`\n"
            f"【反馈载荷 (Base64)】: `{p_raw}`\n\n"
            f"任务要求：\n"
            f"1. 分析 Base64 数据，识别是否存在编码混淆（如 URL 编码、Hex、大小写异构）。\n"
            f"2. 将原规则的 `content` 匹配进化为更高维度的 `pcre` 正则表达式。\n"
            f"3. 考虑利用协议字段约束（如 `http_uri`, `http_method`）提升精确度。\n"
            f"4. 保持 `sid` 不变，仅输出优化后的规则字符串。"
        )
        return prompt

    def _sanitize_rule(self, raw_output: str) -> str:
        """
        格式化清洗，确保输出为纯净的规则行
        """
        # 去除 markdown 代码块标识及多余换行
        clean_rule = raw_output.strip().replace("```", "").replace("suricata", "").split('\n')[0]
        if "alert" in clean_rule and "sid:" in clean_rule:
            return clean_rule
        logging.warning("LLM 生成的规则格式校验失败，可能需要人工干预或重新生成。")
        return None