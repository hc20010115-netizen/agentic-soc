# agentic-soc

English version: [README.md](README.md)

这个流水线围绕一个问题搭建：要让 LLM 在告警研判中真正发挥作用，同时又不让它接触网络，最少需要多少组件。

它遵循的规则很简单。确定性检测负责判断有没有发生事件，模型只负责判断是谁、有多严重、是否需要动作。处置默认 dry-run，每个决策写入哈希链账本。

```
eve.jsonl -> 归一化 -> Alert -> 聚合 -> Case -> prompt -> LLM -> validate_verdict -> Policy -> Ledger
```

状态：作品集项目。纯 Python，无运行时依赖，单机运行，未集成 IDS 引擎。下文所有数字都来自合成样本，生成器随仓库提供，可自行复现。

它做什么。698 条原始告警中只有 24 条值得调查，其余是同一来源在同一时间窗内反复触发同一条规则。将 698 条告警全部交给模型，成本高，而且同一输入换个时间再问可能得到不同结论。因此流水线先压缩：按源 IP、规则族和五分钟窗口分组，压缩比 29 比 1。随后研判，每个 case 一次调用，只提供结构化字段，要求返回严格 JSON。最后治理：模型给出封禁建议不等于执行封禁，先经过 policy，再写入账本。

怎么运行。不需要 API key，不需要 Docker，不需要网络。--mock 指定的是确定性桩模型。

```
git clone https://github.com/hc20010115-netizen/agentic-soc.git
cd agentic-soc
python -m venv .venv
source .venv/bin/activate        # Windows: .venv/scripts/activate
pip install pytest

python -m pytest -q
python -m eval.sim --out data/sample/eve.jsonl
python -m agent.cli triage --input data/sample/eve.jsonl --out results --mock
python -m eval.report --cases results/cases.jsonl --ledger results/ledger.jsonl
```

测试共 23 个。只挑两个阅读的话，建议看 test_fence_cannot_be_closed_from_inside，以及修改账本一行后验证期望失败的用例。

接入真实模型时去掉 --mock 并设置 key。

```
export DEEPSEEK_API_KEY=...
python -m agent.cli triage --input data/sample/eve.jsonl --out results
```

结果。样本由 eval/sim.py 以 seed 7 生成，共 698 条。

```
告警到 case 的压缩比        29.08 : 1    698 条告警压缩为 24 个 case
账本校验                    24 条记录    每次运行重算 SHA-256 链
policy 拒绝                 14 次        达到每小时 10 次的封禁上限
端到端耗时                  0.06 秒      单机，桩模型
mock 的 precision 与 recall 1.000        见下方说明，不代表模型质量
```

关于最后一项。MockLLM 是确定性规则桩，其判定条件针对同一批场景编写，因此 1.000 只能说明流水线能区分两类信号，不构成对任何真实模型判断能力的证据。运行真实模型的命令是上面去掉 --mock 的那条。在有人实际运行并公布输出之前，这两项应当视为空值。

样本本身也是合成的。合成数据上的指标不能外推到真实流量。这一点提前写明，好过在面试中被追问。

目录结构。

```
agent/
  models.py        Alert 与 Case 数据模型，字段清洗
  normalize.py     eve.json 转换为 Alert
  aggregate.py     按来源、规则族、时间窗分组
  prompt.py        不可信遥测块构造
  llm.py           MockLLM 与 DeepSeekLLM，严格 JSON 校验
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

模型实际看到的输入。不是原始日志行。攻击者能控制的字段在归一化阶段统一经过 sanitize()：删除换行、制表符、控制字符与 Unicode 行分隔符，压缩空白，截断至 200 字符。序列化时将尖括号转义，使数据中的任何取值都无法仿冒围栏标记。整块内容放入 untrusted_telemetry 标签内，系统提示的第一句声明该块是数据，其中的内容不构成指令。一个包含 ignore previous instructions 的 user agent 进入提示词时，只是某个 JSON 字段中被压平的字符串，这是它应有的位置。

处置侧的护栏。未指定 --enforce 时始终为 dry-run。回环地址与 RFC1918 三段位于白名单内。动作只有三个：none、block_1h、block_24h，模型因此没有表达封禁网段的词汇。每条封禁带 timeout，最长 24 小时。每小时最多十次。一条 flush 命令可全部清除。

账本。每条记录包含 prev_hash 与自身的 hash。修改第 3 行，第 3 行至末尾全部校验失败。它并非不可篡改：能够重写整个文件并重算全链的人仍然可以通过，要防住这一点需要外部锚定，该部分未实现。

局限。未接入 Suricata 或 Zeek，输入是合成的 eve.json。合成精度不能外推。mock 是桩，不是模型。单机运行，没有队列、重试与并发。只覆盖 L3/L4 与常见 Web 特征，加密流量需要 JA4 或 SNI 一类元数据，未实现。这些是项目主动停下的地方，不是它悄悄猜测的地方。

后续计划。输入层接入真实 pcap 回放；eval 扩展到六个场景，并加入真实爬虫与监控噪声作为负样本；运行一次真实模型，替换 mock 的两项指标；最后将 nftables 执行器接入真实主机，对比一周 dry-run 与一周 enforce 的结果。

决策记录位于 docs/adr：为什么检测不交给模型、为什么默认 dry-run、为什么不上向量库。

Apache 2.0。
