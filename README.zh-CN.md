# agentic-soc

英文版见 [README.md](README.md)。

这个项目旨在用最少的组件让大模型参与告警研判，同时不接触网络。流程分压缩、研判、处置三步，另加一本哈希链账本。

分工只有一条：有没有出事，由确定性检测判断；涉及谁、有多严重、要不要处置，交给模型。处置默认 dry-run，每个决定写入账本。

```
eve.jsonl -> 归一化 -> Alert -> 聚合 -> Case -> prompt -> LLM -> validate_verdict -> Policy -> Ledger
```

纯 Python 实现，无运行时依赖，单机可跑，不捆绑 IDS 引擎。样本数据由仓库自带的 eval/sim.py 合成。

流水线分三步。压缩阶段按源 IP、规则族和五分钟时间窗，把 698 条原始告警归并为 24 个 case，压缩比 29:1。研判阶段每个 case 调用一次模型，只传结构化字段，要求返回严格 JSON。治理阶段，模型的封禁建议不等于执行封禁：先过 policy，再记入账本。

运行前配置模型 API key，请求走 OpenAI 兼容的 Chat Completions 接口。端点、模型名和 key 都从环境变量读取，代码里不写默认端点；其余只用标准库。

```
git clone https://github.com/hc20010115-netizen/agentic-soc.git
cd agentic-soc
python -m venv .venv
source .venv/bin/activate        # Windows: .venv/scripts/activate

export OPENAI_API_KEY=...
export OPENAI_BASE_URL=...
export OPENAI_MODEL=...
python -m eval.sim --out data/sample/eve.jsonl
python -m agent.cli triage --input data/sample/eve.jsonl --out results
python -m eval.report --cases results/cases.jsonl --ledger results/ledger.jsonl
```

用种子 7 的样本运行，结果：

```
告警压缩        698 条告警 -> 24 个 case，压缩比 29.08:1
账本校验        24 条记录，每次运行重算 SHA-256 链
policy 拦截     14 次，达到每小时 10 次的封禁上限
```

研判质量（precision、recall、处置准确率）由 eval/report.py 从 cases.jsonl 和账本计算，需接入模型运行后得出。样本是合成的，指标不适用于真实流量。

代码在 agent/ 下按职责拆分，各环节可单独替换或测试。

```
agent/
  models.py        Alert 与 Case 数据模型，字段清洗
  normalize.py     eve.json 转 Alert
  aggregate.py     按来源、规则族、时间窗分组
  prompt.py        构造不可信遥测块
  llm.py           模型客户端与严格 JSON 校验
  policy.py        白名单、动作白名单、速率限制
  ledger.py        哈希链账本与校验器
  enforce.py       构造 nftables 命令，默认 dry-run
  cli.py           入口
eval/
  sim.py           确定性合成数据生成器
  report.py        指标计算、账本校验、CSV 输出
tests/             23 个测试，含注入与篡改检测
docs/
  architecture.md
  threat-model.md
  data-policy.md
  adr/
```

处置侧不加 --enforce 即始终 dry-run。白名单覆盖回环地址与 RFC1918 三段私网；动作只有 none、block_1h、block_24h 三种，模型没有封禁整个网段的动作。每条封禁带超时，最长 24 小时，每小时最多十条，一条 flush 命令全部清除。

进入提示词的从不是原始日志行。攻击者可控字段在归一化时先过 sanitize()：删除换行、制表符、控制字符和 Unicode 行分隔符，压缩连续空白，超过 200 字符截断；序列化时转义尖括号，数据中任何取值都无法伪造围栏标记。整块内容置于 untrusted_telemetry 标签内，系统提示首句声明该块为数据、其内容不构成指令。user agent 中即便含 ignore previous instructions，到模型侧也只是某个 JSON 字段里被压平的字符串。

账本每条记录保存 prev_hash 与自身 hash：修改第 3 行，第 3 行至末尾的校验全部失败。它并非防篡改，重写整份文件并重算全链仍可通过，需外部锚定，未实现。

已知缺口：未接 Suricata 或 Zeek，输入为合成 eve.json；单机运行，无队列、重试和并发；仅覆盖 L3/L4 与常见 Web 特征，加密流量需 JA4 或 SNI 类元数据。

后续计划：接入真实 pcap 回放；eval 扩至六个场景，用真实爬虫与监控噪声作负样本；运行一次真实模型补全研判指标；将 nftables 执行器接入真实主机，对比一周 dry-run 与一周 enforce。

设计取舍见 docs/adr：为什么检测不交给模型、为什么默认 dry-run、为什么不上向量库。

Apache 2.0。
