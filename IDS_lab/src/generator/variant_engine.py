import json
import logging
import re
import os
from typing import List, Optional

class VariantGenerator:
    def __init__(self, llm_client, kb_path: str = "data/knowledge/variant.json"):
        """
        初始化变体生成器
        :param llm_client: 已经实现的 LLMClient 实例
        :param kb_path: 外部知识库 JSON 文件路径
        """
        self.llm = llm_client
        self.kb_path = kb_path
        self.knowledge_base = self._load_kb()

    def _load_kb(self) -> dict:
        """加载外部知识库文件"""
        if not os.path.exists(self.kb_path):
            logging.warning(f"知识库文件未找到: {self.kb_path}。系统将进入零样本(Zero-shot)生成模式。")
            return {}
        try:
            with open(self.kb_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            logging.error(f"读取知识库失败: {str(e)}")
            return {}

    def _classify_attack(self, poc: str) -> str:
        """
        [自主研判层] 利用 LLM 对原始 POC 进行攻击类型分类
        """
        system_p = "你是一名安全分析专家，负责准确识别恶意载荷的类别。"
        user_p = (
            f"请分析以下攻击载荷（POC）：\n`{poc}`\n\n"
            "仅从以下类别中选择一个最匹配的返回：\n"
            "- sql_injection\n- xss\n- command_injection\n- other\n"
            "注意：只需输出类别名称，不要任何解释。"
        )
        
        logging.info("正在研判 POC 攻击类型...")
        label = self.llm.ask(system_p, user_p)
        
        # 清洗并匹配分类
        label = label.strip().lower()
        for category in ["sql_injection", "xss", "command_injection"]:
            if category in label:
                return category
        return "other"

    def _get_relevant_techniques(self, attack_type: str) -> str:
        """
        [RAG 检索层] 从知识库提取特定绕过技巧
        """
        techniques = self.knowledge_base.get(attack_type, [])
        
        if not techniques:
            # 如果分类不存在或知识库为空，返回通用混淆建议
            return (
                "【注意】外部知识库中暂无该类型的特定记录。\n"
                "请利用你的通用安全知识，尝试使用多重编码（URL/Hex）、"
                "非法字符截断、协议规范差异或畸形语法结构来生成对抗样本。"
            )
        
        context = "【外部知识库参考技巧】:\n"
        for i, tech in enumerate(techniques):
            context += f"{i+1}. {tech['name']}: {tech['logic']}。示例: `{tech['example']}`\n"
        return context

     def _verify_variant(self, original_poc: str, variant: str) -> bool:
        """
        [校验层] 利用 LLM 验证生成的变体是否保留了攻击语义
        """
        system_p = "你是一名安全验证专家，负责判断攻击载荷的有效性。"
        user_p = (
            f"原始攻击 Payload: `{original_poc}`\n"
            f"生成的变体 Payload: `{variant}`\n\n"
            "请判断：生成的变体在经过解码或去混淆后，是否在逻辑上与原始 Payload 等价，且保留了恶意攻击意图？\n"
            "如果有效，请回答 'VALID'。\n"
            "如果无效（如语法错误、关键逻辑丢失），请回答 'INVALID'。\n"
            "只输出结论，不要解释。"
        )
        try:
            result = self.llm.ask(system_p, user_p)
            return "VALID" in result.strip().upper()
        except Exception:
            return False

    def generate_variants(self, poc: str, count: int = 3) -> List[str]:
        """
        [核心生成层] 整合分类、检索与生成逻辑
        """
        # 1. 自动识别攻击类型
        attack_type = self._classify_attack(poc)
        
        # 2. 检索相关知识库内容 (RAG)
        kb_context = self._get_relevant_techniques(attack_type)
        
        # 3. 构造增强 Prompt
        system_p = "你是一名顶级红队渗透测试专家，负责生成高强度的对抗性绕过样本。"
        user_p = (
            f"【原始攻击 POC】: `{poc}`\n"
            f"【判定类型】: {attack_type}\n\n"
            f"{kb_context}\n\n"
            f"【任务要求】:\n"
            f"1. 基于原始 POC，生成 {count} 个能保持原始攻击语义但形态完全不同的变体。\n"
            f"2. 必须包含至少一种复杂的编码或语法混淆（如内联注释、十六进制替换等）。\n"
            f"3. 严禁任何解释性文字，请严格按以下格式输出：\n"
            "VARIANT_START\n[生成的 Payload 1]\nVARIANT_END\n"
            "VARIANT_START\n[生成的 Payload 2]\nVARIANT_END"
        )

        logging.info(f"正在生成针对 {attack_type} 的对抗样本变体...")
        raw_response = self.llm.ask(system_p, user_p)
        
        # 4. 解析并提取结果
        variants = self._parse_output(raw_response)
        
        if not variants:
            logging.error("未能从 LLM 输出中解析到有效变体。")
            return []

        # 5. [新增] 语义有效性校验
        valid_variants = []
        logging.info(f"正在验证 {len(variants)} 个候选变体的有效性...")
        for v in variants:
            if self._verify_variant(poc, v):
                valid_variants.append(v)
            else:
                logging.warning(f"丢弃无效变体: {v[:50]}...")
        
        logging.info(f"最终保留 {len(valid_variants)}/{len(variants)} 个有效变体")
        return valid_variants

    def _parse_output(self, text: str) -> List[str]:
        """解析并提取 VARIANT 标签内容"""
        pattern = r"VARIANT_START\s*(.*?)\s*VARIANT_END"
        matches = re.findall(pattern, text, re.DOTALL)
        # 去除反引号和首尾空格
        return [m.strip().replace("`", "") for m in matches if m.strip()]