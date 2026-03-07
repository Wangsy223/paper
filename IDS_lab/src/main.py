import os
import logging
import time
import json
from datetime import datetime

# 导入自定义模块
from src.llm_client import LLMClient
from src.optimizer.rule_hardener import RuleHardener
from src.generator.variant_engine import VariantGenerator
from src.suricata_wrapper import SuricataRunner

class IDSExperimentOrchestrator:
    def __init__(self, root_dir, max_iters=3):
        self.root_dir = root_dir
        self.max_iters = max_iters
        
        # 初始化组件
        self.llm = LLMClient()
        self.hardener = RuleHardener(self.llm)
        self.generator = VariantGenerator(self.llm, kb_path=os.path.join(root_dir, "data/knowledge/variant.json"))
        
        # 路径配置
        self.config_path = os.path.join(root_dir, "configs/suricata.yaml")
        self.log_dir = os.path.join(root_dir, "logs")
        self.rule_output_path = os.path.join(root_dir, "rules/test.rules")
        self.trace_log_path = os.path.join(root_dir, "logs/experiment_trace.jsonl")
        self.results_dir = os.path.join(root_dir, "results")
        
        self.detector = SuricataRunner(self.config_path, self.log_dir)

    def _log_step(self, data):
        """记录实验全流程追踪日志"""
        data["timestamp"] = datetime.now().isoformat()
        with open(self.trace_log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(data, ensure_ascii=False) + "\n")

    def run_evolution(self, poc_file_name):
        """
        从 poc_seeds 文件中读取所有有效 payload（过滤注释行和空行），
        对每条 payload 独立运行一次完整的攻防演进流程。
        :param poc_file_name: data/poc_seeds/ 目录下的文件名
        """
        poc_path = os.path.join(self.root_dir, "data/poc_seeds", poc_file_name)
        with open(poc_path, "r", encoding="utf-8") as f:
            payloads = [
                line.strip()
                for line in f
                if line.strip() and not line.strip().startswith("#")
            ]

        print(f"\n[+] 共加载 {len(payloads)} 条有效 POC，来自文件: {poc_file_name}")

        for poc_idx, initial_poc in enumerate(payloads, start=1):
            print(f"\n{'='*60}")
            print(f"[POC {poc_idx}/{len(payloads)}] {initial_poc[:80]}")
            print(f"{'='*60}")
            # 用序号作为标签，避免文件名冲突
            label = f"{poc_file_name}_poc{poc_idx}"
            self._run_single_evolution(initial_poc, label)

    def _run_single_evolution(self, initial_poc: str, label: str):
        """
        对单条 POC 字符串运行完整的攻防演进流程。
        :param initial_poc: 单条攻击载荷原始字符串
        :param label:       用于结果归档的唯一标识
        """
        print(f"\n[+] 启动演进实验 | 初始 POC: {initial_poc[:50]}...")

        # 1. 生成初始规则
        current_rule = self.hardener.generate_initial_rule(initial_poc)
        if not current_rule:
            logging.error(f"[!] 初始规则生成失败，跳过此 POC: {initial_poc[:50]}")
            return
        with open(self.rule_output_path, "w") as f:
            f.write(current_rule + "\n")

        history = []

        for i in range(1, self.max_iters + 1):
            print(f"\n>>> 迭代轮次 {i} / {self.max_iters}")

            # 2. 攻击方：生成变体
            # 内部会自动识别 attack_type 并检索知识库
            variants = self.generator.generate_variants(initial_poc, count=2)
            print(f"[*] 攻击方生成了 {len(variants)} 个变体")

            missed_payloads = []

            # 3. 环境方：检测
            for idx, payload in enumerate(variants):
                # 内部会将 payload 转为 data/variants/test.pcap 并运行检测
                result = self.detector.run_detection(payload, self.rule_output_path)

                if not result["alert"]:
                    print(f"[-] 变体 {idx+1} 绕过成功！")
                    missed_payloads.append(payload)
                else:
                    print(f"[+] 变体 {idx+1} 被拦截 (SID: {result['metadata'][0]['sid']})")

            # 4. 记录数据
            step_data = {
                "iteration": i,
                "rule": current_rule,
                "missed_count": len(missed_payloads),
                "missed_payloads": missed_payloads
            }
            history.append(step_data)
            self._log_step(step_data)

            # 5. 判断收敛
            if not missed_payloads:
                print("[√] 规则已达到鲁棒状态，停止进化。")
                break

            # 6. 防御方：加固
            print(f"[*] 正在根据 {len(missed_payloads)} 个漏报样本加固规则...")
            feedback = {"feedback_type": "missed_flow", "payload_printable": missed_payloads}
            optimized_rule = self.hardener.generate_optimized_rule(current_rule, feedback)
            if not optimized_rule:
                logging.warning("[!] 规则加固失败（LLM 输出格式不合规），保留上一轮规则继续迭代。")
            else:
                current_rule = optimized_rule
            with open(self.rule_output_path, "w") as f:
                f.write(current_rule + "\n")

        # 归档实验结果
        self._archive_results(label, history)

    def _archive_results(self, label: str, history: list):
        result_path = os.path.join(self.results_dir, f"result_{label}_{int(time.time())}.json")
        with open(result_path, "w") as f:
            json.dump(history, f, indent=4, ensure_ascii=False)
        print(f"\n[!] 实验完成。结果已保存至: {result_path}")

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')
    
    # 假设当前在项目根目录运行
    ROOT = os.getcwd()
    orchestrator = IDSExperimentOrchestrator(ROOT)
    
    # 示例运行
    orchestrator.run_evolution("poc_example.txt")