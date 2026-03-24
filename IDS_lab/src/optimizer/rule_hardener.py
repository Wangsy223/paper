import logging
import base64
from typing import Dict, Any, Optional

class RuleHardener:
    def __init__(self, llm_client: Any, kb_path: str = "data/knowledge/suricata_handbook.json"):
        """
        初始化规则加固器 (RAG增强版)
        :param llm_client: 您的 LLM 客户端实例
        :param kb_path: Suricata 规则知识库路径
        """
        self.llm = llm_client
        self.kb_path = kb_path
        self.knowledge_base = self._load_kb()

    def _load_kb(self) -> dict:
        """加载 Suricata 规则知识库"""
        import json
        import os
        if not os.path.exists(self.kb_path):
            logging.warning(f"Suricata 规则知识库未找到: {self.kb_path}。RAG 增强功能将不可用。")
            return {}
        try:
            with open(self.kb_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            logging.error(f"读取 Suricata 规则知识库失败: {str(e)}")
            return {}

    def _get_rag_context(self, attack_type: str = "general") -> str:
        """
        [RAG 核心] 检索 Suricata 知识库
        模拟论文逻辑：仅检索最核心的规则结构与必要的元数据关键字
        """
        context = "【Suricata 官方文档摘要】:\n"
        
        # 1. 基础结构 (Intro Doc)
        basics = self.knowledge_base.get("basics", {})
        if basics:
            context += f"## 规则基础结构\n{basics.get('content', '')}\n\n"
            
        # 2. 核心关键字 (Metadata Doc)
        context += "## 关键检测组件\n"
        # 总是包含通用元数据 (sid, rev, msg)
        for meta in self.knowledge_base.get("meta_keywords", []):
            context += f"- `{meta['keyword']}`: {meta['usage']} ({meta['desc']})\n"
            
        # 3. 按需检索 Payload 关键字 (Payload Keywords)
        context += "\n## Payload 匹配语法\n"
        for pl in self.knowledge_base.get("payload_keywords", []):
            context += f"- `{pl['keyword']}`: {pl['usage']} ({pl['desc']})\n"
            
        # 4. HTTP 特定关键字 (针对 Web 攻击)
        context += "\n## HTTP 协议解析\n"
        for http in self.knowledge_base.get("http_keywords", []):
            context += f"- `{http['keyword']}`: {http['usage']} ({http['desc']})\n"
            
        return context

    def _classify_attack_simple(self, payload: str) -> str:
        """简单基于关键词的攻击分类 (辅助 RAG 检索)"""
        payload_lower = payload.lower()
        if "union" in payload_lower and "select" in payload_lower:
            return "sql_injection"
        if "<script>" in payload_lower or "javascript:" in payload_lower:
            return "xss"
        if "cat " in payload_lower or "ls " in payload_lower or "whoami" in payload_lower:
            return "command_injection"
        return "general"

    # --- 阶段 1: 初始规则生成 (基于原始 POC) ---
    def generate_initial_rule(self, poc_payload: str, sid: int = 1000001) -> Optional[str]:
        # 1. 简单研判攻击类型
        attack_type = self._classify_attack_simple(poc_payload)
        
        # 2. 获取 RAG 上下文 (注入官方文档知识)
        rag_context = self._get_rag_context(attack_type)

        # 定义系统角色
        system_p = "你是一名 Suricata 规则编写专家。请根据提供的攻击载荷和语法参考，生成一条标准的检测规则。"
        # 定义具体任务
        user_p = (
            f"【原始攻击 POC】: `{poc_payload}`\n\n"
            f"{rag_context}\n\n"
            f"任务：生成一条 Suricata 规则以检测上述攻击。\n"
            f"要求：\n"
            f"1. 必须包含 `alert tcp $EXTERNAL_NET any -> $HTTP_SERVERS $HTTP_PORTS` 头。\n"
            f"2. 使用 `msg` 描述攻击类型。\n"
            f"3. 必须包含 `sid:{sid};` 和 `rev:1;`。\n"
            f"4. 优先使用参考中的关键字 (如 `http.uri`, `http.method`)。\n"
            f"5. 仅输出一条规则文本，不要包含 Markdown 格式或解释。"
        )
        
        logging.info(f"正在基于 POC 提取特征并生成规则 (SID: {sid})...")

        # 传入两个参数
        raw_output = self.llm.ask(system_p, user_p)
        return self._sanitize_rule(raw_output) if raw_output else None

    # --- 阶段 2: 规则持续加固 (基于检测反馈) ---
    def generate_optimized_rule(self, current_rule: str, feedback: Dict[str, Any]) -> Optional[str]:
        # 定义系统角色
        system_p = "你是一名资深安全专家，擅长优化 Suricata 规则以防御对抗性绕过。"
        # 定义具体任务
        p_print = feedback.get("payload_printable", ["None"])
        if isinstance(p_print, list):
            p_print = p_print[0]
        
        # 再次利用 RAG 上下文
        rag_context = self._get_rag_context("general")

        user_p = (
            f"【当前规则】: `{current_rule}`\n"
            f"【漏报载荷】: `{p_print}`\n\n"
            f"{rag_context}\n\n"
            "任务：分析漏报原因（如编码绕过），并优化规则。\n"
            "要求：\n"
            "1. 保持 SID 不变，升级 `rev` 版本号。\n"
            "2. 使用更强的正则 (`pcre`) 覆盖变体，参考文档中的语法。\n"
            "3. 仅输出优化后的规则字符串，不要解释。"
        )
        
        logging.info("正在执行规则进化推理...")

        # 传入两个参数
        new_rule = self.llm.ask(system_p, user_p)
        return self._sanitize_rule(new_rule) if new_rule else None

    def _sanitize_rule(self, raw_output: str) -> str:
        """
        格式化清洗，确保输出为纯净的规则行
        """
        # 去除 markdown 代码块标识及多余换行
        clean_rule = raw_output.strip().replace("```", "").replace("suricata", "").split('\n')[0]
        # 宽松检查，只要有 alert 和 sid 即可
        if "alert" in clean_rule and "sid:" in clean_rule:
            return clean_rule
          # 尝试提取第一行有效规则
        lines = raw_output.split('\n')
        for line in lines:
            line = line.strip()
            if line.startswith("alert") and "sid:" in line:
                return line
                
        logging.warning(f"LLM 生成的规则格式校验失败: {raw_output[:50]}...")
        return None