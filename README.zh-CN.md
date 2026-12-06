# agentic-soc

English version: [README.md](README.md)

这个流水线围绕一个问题搭建：要让 LLM 在告警研判中真正发挥作用，同时又不让它接触网络，最少需要多少组件。

它遵循的规则是，确定性检测负责判断有没有发生事件，模型只负责判断是谁、有多严重、是否需要动作，处置默认 dry-run，每个决策写入哈希链账本。

```
eve.jsonl -> 归一化 -> Alert -> 聚合 -> Case -> prompt -> LLM -> validate_verdict -> Policy -> Ledger
```

项目是纯 Python 实现，无运行时依赖，单机运行，未集成 IDS 引擎。样例数据由 eval/sim.py 合成生成，生成器随仓库提供。

流水线分三步完成。第一步压缩，698 条原始告警按源 IP、规则族和五分钟窗口分组，压成 24 个 case，压缩比 29 比 1。第二步研判，每个 case 一次模型调用，只提供结构化字段，要求返回严格 JSON。第三步治理，模型给出的封禁建议不等于执行封禁，建议先经过 policy，再写入账本。

运行前需要设置模型 API key，模型调用走 DeepSeek 兼容接口，其余部分只依赖 Python 标准库。

```
git clone https://github.com/hc20010115-netizen/agentic-soc.git
cd agentic-soc
python -m venv .venv
source .venv/bin/activate        # Windows: .venv/scripts/activate

export DEEPSEEK_API_KEY=...
python -m eval.sim --out data/sample/eve.jsonl
python -m agent.cli triage --input data/sample/eve.jsonl --out results
python -m eval.report --cases results/cases.jsonl --ledger results/ledger.jsonl
```

用 seed 7 生成的样本运行，得到：

```
告警到 case 的压缩比   29.08 : 1    698 条告警压缩为 24 个 case
账本校验               24 条记录    每次运行重算 SHA-256 链
policy 拒绝            14 次        达到每小时 10 次的封禁上限
```

研判质量指标（precision、recall、处置准确率）由 eval/report.py 依据 cases.jsonl 与账本统计，需接入模型运行后得出。样本为合成数据，相关指标不能外推到真实流量。

代码按职责拆分在 agent/ 下，每个模块可以单独替换或测试。

```
agent/
  models.py        Alert 与 Case 数据模型，字段清洗
  normalize.py     eve.json 转换为 Alert
  aggregate.py     按来源、规则族、时间窗分组
  prompt.py        不可信遥测块构造
  llm.py           模型客户端与严格 JSON 校验
  policy.py        白名单、动作白名单、速率限制
  ledger.py        哈希链账本与校验器
  enforce.py       nftables 命令构造，默认 dry-run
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

进入提示词的内容不是原始日志行。攻击者能控制的字段在归一化阶段统一经过 sanitize()，删除换行、制表符、控制字符与 Unicode 行分隔符，压缩空白，截断至 200 字符；序列化时转义尖括号，使数据中的任何取值都无法仿冒围栏标记。整块内容放入 untrusted_telemetry 标签内，系统提示的第一句声明该块是数据，其中的内容不构成指令。一个包含 ignore previous instructions 的 user agent 进入提示词时，只是某个 JSON 字段中被压平的字符串。

处置侧未指定 --enforce 时始终为 dry-run。回环地址与 RFC1918 三段位于白名单内，动作只有 none、block_1h、block_24h 三个取值，模型因此没有表达封禁网段的词汇。每条封禁带 timeout，最长 24 小时，每小时最多十次，一条 flush 命令可全部清除。

账本中每条记录包含 prev_hash 与自身的 hash，修改第 3 行会导致第 3 行至末尾全部校验失败。它并非不可篡改，能够重写整个文件并重算全链的人仍然可以通过，要防住这一点需要外部锚定，该部分未实现。

已知缺口包括，未接入 Suricata 或 Zeek，输入是合成的 eve.json，单机运行没有队列、重试与并发，只覆盖 L3/L4 与常见 Web 特征，加密流量需要 JA4 或 SNI 一类元数据。

后续计划是接入真实 pcap 回放，将 eval 扩展到六个场景并加入真实爬虫与监控噪声作为负样本，运行一次真实模型补全研判指标，再把 nftables 执行器接入真实主机，对比一周 dry-run 与一周 enforce 的结果。

设计取舍记录在 docs/adr：为什么检测不交给模型、为什么默认 dry-run、为什么不上向量库。

Apache 2.0。
