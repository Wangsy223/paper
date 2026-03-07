from src.llm_client import LLMClient
from src.generator.variant_engine import VariantGenerator

# 初始化
client = LLMClient() 
gen = VariantGenerator(client)

# 测试 1: 知识库有的 SQLi
poc_sql = "UNION SELECT username, password FROM users--"
variants_sql = gen.generate_variants(poc_sql)
print(f"SQL 变体: {variants_sql}")

# 测试 2: 知识库没有的（模拟未知攻击，如路径遍历）
poc_path = "../../etc/passwd"
variants_path = gen.generate_variants(poc_path)
print(f"未知类型(路径遍历)变体: {variants_path}")