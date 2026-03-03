import logging
import os
from src.llm_client import LLMClient
from src.optimizer.rule_hardener import RuleHardener

def run_real_api_test():
    # 初始化日志（与 LLMClient 共用配置）
    logging.info("开始 RuleHardener 真实 API 验证测试...")

    # 1. 初始化你的高强度 LLMClient
    # 确保你的 .env 文件中有 DEEPSEEK_API_KEY
    try:
        client = LLMClient() 
    except ValueError as e:
        print(f"错误: {e}")
        return

    hardener = RuleHardener(llm_client=client)
    
    # 测试 POC：一个经典的 UNION 注入
    poc = "UNION SELECT username, password FROM users--"

    print("\n[测试 1] 初始规则生成测试...")
    initial_rule = hardener.generate_initial_rule(poc)
    print(f"-> 初始规则: {initial_rule}")
    
    if initial_rule and "sid:1000001" in initial_rule:
        print("   [PASS] 初始规则生成成功。")

    print("\n[测试 2] 规则进化加固测试...")
    # 模拟攻击者对 UNION 进行混淆: U%4eION (U+N的编码)
    mock_feedback = {
        "feedback_type": "missed_flow",
        "payload_printable": "U%4eION SELECT...",
        "payload_raw": "VSU0ZUlPTiBTRUxFQ1QgcGFzc3dvcmQgRlJPTSB1c2VyczstLQ=="
    }
    
    hardened_rule = hardener.generate_optimized_rule(initial_rule, mock_feedback)
    print(f"-> 进化规则: {hardened_rule}")

    if hardened_rule and "pcre" in hardened_rule:
        print("   [PASS] AI 已成功识别混淆并生成正则表达式。")
    
    print(f"\n[*] 实验数据已记录至: {client.history_file}")

if __name__ == "__main__":
    run_real_api_test()