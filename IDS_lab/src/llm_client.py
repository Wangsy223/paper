import os
import json
import time
import logging
from datetime import datetime
from dotenv import load_dotenv
from typing import Optional, Dict, Any
from tenacity import (
    retry,
    stop_after_attempt,
    wait_exponential,
    retry_if_exception_type
)
import openai

# 1. 配置日志记录 (解决第 5 点)
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler("/home/wsy/share/lab/paper/IDS_lab/logs/llm_interaction.log"), # 详细运行日志
        logging.StreamHandler()
    ]
)

# 自动搜索并加载 .env 文件中的环境变量
load_dotenv()

class LLMClient:
    def __init__(self, api_key: str=None, base_url: str = "https://api.deepseek.com"):
        # 如果初始化时没传 key，就从环境变量里拿
        self.api_key = api_key or os.getenv("DEEPSEEK_API_KEY")
        if not self.api_key:
            logging.error("未找到 API Key，检查 .env 文件或环境变量设置。")
            raise ValueError("API Key is missing.")
        self.client = openai.OpenAI(api_key=self.api_key, base_url=base_url)
        self.model = "deepseek-chat"
        self.history_file = "/home/wsy/share/lab/paper/IDS_lab/logs/experiment_trace.jsonl" # 实验证据链
        self.total_cost_estimate = 0.0

    # 2. 引入自动重试与速率处理 (解决第 3, 4 点)
    @retry(
        retry=retry_if_exception_type((openai.RateLimitError, openai.APIConnectionError, openai.APITimeoutError)),
        wait=wait_exponential(multiplier=1, min=4, max=60), # 指数退避：4s, 8s, 16s...
        stop=stop_after_attempt(5) # 最多重试 5 次
    )
    def ask(self, system_prompt: str, user_prompt: str, max_tokens: int = 1024) -> Optional[str]:
        """带保护机制的推理接口"""
        start_time = time.time()
        
        try:
            # 3. 增加 Token 控制 (解决第 2 点)
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                max_tokens=max_tokens, # 强制截断，控制成本
                temperature=0.7
            )
            
            duration = time.time() - start_time
            content = response.choices[0].message.content
            usage = response.usage # 提取 Token 使用量
            
            # 4. 记录实验轨迹 (解决第 5 点)
            self._record_trace(system_prompt, user_prompt, content, usage, duration)
            
            return content

        except Exception as e:
            logging.error(f"LLM API Call Failed: {str(e)}")
            raise e # 抛出异常触发 @retry

    def _record_trace(self, system, user, result, usage, duration):
        """保存每一次交互，用于后期数据分析和论文绘图"""
        trace_entry = {
            "timestamp": datetime.now().isoformat(),
            "model": self.model,
            "duration_sec": round(duration, 2),
            "usage": {
                "prompt_tokens": usage.prompt_tokens,
                "completion_tokens": usage.completion_tokens,
                "total_tokens": usage.total_tokens
            },
            "prompts": {"system": system, "user": user},
            "response": result
        }
        with open(self.history_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(trace_entry, ensure_ascii=False) + "\n")