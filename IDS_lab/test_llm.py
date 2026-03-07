import os
from src.llm_client import LLMClient

# 建议在终端执行 export DEEPSEEK_API_KEY='你的KEY'

api_key = os.getenv("DEEPSEEK_API_KEY")

if not api_key:
    print("错误: 请先设置环境变量 DEEPSEEK_API_KEY")
else:
    client = LLMClient(api_key=api_key)
    print("正在测试 API 连通性...")
    
    response = client.ask(
        system_prompt="你是一个简短的回复助手。",
        user_prompt="你好，请回复'连接成功'。"
    )
    
    print(f"模型回复: {response}")
    print("请检查 logs/experiment_trace.jsonl 是否记录了此次交互。")