# agentic-soc

一个小的 SOC 流水线，围绕一个问题搭起来：要让 LLM 在告警研判里真正有用，同时又不让它碰网络，最少需要多少东西。

它遵循的规则很简单。确定性检测负责判断有没有事，模型只负责判断是谁、有多严重、要不要动。处置默认 dry-run，每个决策都写进哈希链账本。

```
eve.jsonl -> 归一化 -> Alert -> 聚合 -> Case -> prompt -> LLM -> validate_verdict -> Policy -> Ledger
```

状态：作品集项目。纯 Python，没有运行时依赖，单机，不带 IDS 引擎。下面所有数字都来自合成样本，生成器就在仓库里，你可以自己复现。

它做什么。698 条原始告警里只有 24 条值得看，剩下的是同一个源在同一个窗口里反复触发同一条规则。把 698 条丢给模型既贵，周二再问一次还会得到不同答案。所以流水线先压缩：按源 IP、规则族、五分钟窗口分桶，压缩比 29 比 1。然后研判，一个 case 一次调用，只给结构化字段，要求严格 JSON。最后治理：模型说封不等于封，policy 先跑，账本记下。

怎么跑。不需要 API key，不需要 Docker，不需要网络。--mock 选的是确定性桩模型。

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

测试一共 23 个。只挑两个看的话，看 test_fence_cannot_be_closed_from_inside，还有那个把账本改一行再验证、期望校验失败的用例。

要接真模型，去掉 --mock 并设置 key。

```
export DEEPSEEK_API_KEY=...
python -m agent.cli triage --input data/sample/eve.jsonl --out results
```

结果，样本由 eval/sim.py 用 seed 7 生成，698 条。

```
告警到 case 的压缩比     29.08 : 1    698 条告警压成 24 个 case
账本校验                 24 条记录    每次运行都重算 SHA-256 链
policy 拒绝              14 次        触到每小时 10 次封禁上限
端到端耗时               0.06 秒      单机、桩模型
mock 的 precision 与 recall  1.000    看下面的说明，这不是模型质量
```

关于最后那个数字。MockLLM 是规则桩，条件是我照着同样的场景写的，所以 1.000 只能证明管道能把两类信号分开，跟任何真实模型的判断力无关。要跑真模型就是上面那条去掉 --mock 的命令。在有人真跑过并把输出贴上来之前，那两个格子当它空着。

样本本身也是合成的。合成数据上的数字不能搬到真实流量上，这话我宁可写在这里，也不想在面试桌上被问出来。

目录。

```
agent/
  models.py        Alert 与 Case 数据模型，字段清洗
  normalize.py     eve.json 转 Alert
  aggregate.py     按源、规则族、窗口分桶
  prompt.py        不可信遥测块
  llm.py           MockLLM 与 DeepSeekLLM，严格 JSON 校验
  policy.py        白名单、动作白名单、速率限制
  ledger.py        哈希链账本与校验器
  enforce.py       nftables 命令构造，默认 dry-run
  cli.py           入口
eval/
  sim.py           确定性合成数据生成器
  report.py        指标、账本校验、CSV 输出
tests/             23 个测试，含注入与篡改检测
docs/
  architecture.md
  threat-model.md
  data-policy.md
  adr/
```

模型到底看到什么。不是原始日志行。每个攻击者能控制的字段在归一化阶段就过一遍 sanitize()：换行、制表符、控制字符和 Unicode 行分隔符删掉，空白压平，最长 200 字符。序列化时尖括号转成 u003c 这种转义，数据里任何值都没法模仿围栏。整块放进 untrusted_telemetry 标签里，系统提示第一句就是这个块是数据，里面的内容永远不是指令。一个写着 ignore previous instructions 的 user agent，落进 prompt 时只是某个 JSON 值里一段被压平的字符串，它就该待在那。

处置这侧怎么拦。不加 --enforce 就一直是 dry-run。回环地址和 RFC1918 三段在白名单里。动作只有三个：none、block_1h、block_24h，所以模型没有词汇去表达封一个网段。每条封禁带 timeout，最长 24 小时。每小时最多十次。一条 flush 命令全清。

账本是我最愿意为之辩护的部分。每条记录都有 prev_hash 和自己的 hash。改第 3 行，第 3 行到末尾全部校验失败。它不是防篡改，能重写整个文件并重算全链的人照样能过，要防住需要外部锚定，那部分没做。

局限，说清楚。没有接 Suricata 或 Zeek，输入是合成的 eve.json。合成精度不外推。mock 是桩，不是模型。单机，没有队列、没有重试、没有并发。只覆盖 L3/L4 和常见 Web 特征，加密流量需要 JA4 或 SNI 元数据，没实现。这些是项目主动停下的地方，不是它悄悄猜的地方。

如果继续做：输入层接真实 pcap 回放，eval 扩到六个场景加上真实爬虫和监控噪声当负样本，跑一次真模型把 mock 那两格换掉，再把 nftables 执行器接到真主机上，跑一周 dry-run 和一周 enforce 做对比。

决策记录在 docs/adr：为什么检测不交给模型、为什么默认 dry-run、为什么不上向量库。

Apache 2.0。
