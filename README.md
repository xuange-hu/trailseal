# trailseal


[![ci](https://github.com/xuange-hu/trailseal/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/trailseal/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/trailseal/releases/tag/v1)

**一段 agent 工具调用轨迹被偷偷删了一步、改了顺序、倒退了时间戳吗？trailseal 用哈希链 + 步序 + 时间单调性把篡改钉在具体的那一步。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd trailseal
python -m pip install "trailseal @ git+https://github.com/xuange-hu/trailseal@v1"
python -m trailseal --trace config/trace.jsonl
python -m trailseal --trace config/trace.jsonl --format json
python -m trailseal --trace config/trace.jsonl --fail-on critical
```

第一条命令输出：

```text
trailseal report
  scanned   : 3
  findings  : 3
  [critical] TS001 trace.jsonl:3 broken hash chain
             evidence: prev=deadbe expected=b3d90e
  [high    ] TS002 trace.jsonl:3 sequence gap or reorder
             evidence: step=4 expected=3
  [medium  ] TS003 trace.jsonl:3 timestamp regression
             evidence: ts=2026-12-01T09:59:59Z after 2026-12-01T10:00:01Z
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| TS001 | critical | trace entry prev hash does not match the running digest |
| TS002 | high | step number is not strictly increasing by one |
| TS003 | medium | event timestamp moved backwards |
| TS004 | high | first entry does not declare a zero prev hash |

## 设计要点

- Hash chain is recomputed from declared prev/hash fields; a single broken link taints all successors.
- Sequence must be strictly +1; a jump exposes a deleted step even if the attacker fixed the hashes.
- Timestamp regression is a separate medium finding, not merged with sequence errors.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026 热点：guardana / chainloop 都在做「可复现的 agent 执行证据」。运行时防火墙记录调用，trailseal 验证记录本身没被改过——证据链的最底层。

## 许可

MIT — xuange-hu
