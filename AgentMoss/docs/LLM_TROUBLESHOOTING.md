# LLM 接入排障

> 适用版本：0.17.23 起（2026-11 客户「LLM 返回内容为空」问题后新增）。

## 1. 症状：L3 一直放行，日志刷「LLM 返回内容为空」

典型日志（0.17.23 起会打出**所有非空字段的实际长度**）：

```
LLM 返回内容为空: model=deepseek-v4-flash finish_reason=stop
content_len=0 reasoning_len=0 reasoning=185 tokens=3169/185
```

怎么读这行：

| 字段 | 含义 |
|---|---|
| `tokens=.../185` | **模型确实生成了 185 个 token** —— 不是没输出 |
| `content_len=0` | 标准答案字段是空的 |
| `reasoning_len=...` / `reasoning=...` | 思考内容字段（不同网关叫法不同） |

**结论：输出落在了 `content` 以外的字段**。AgentMoss 只读 `content`，于是判空 →
重试 → 仍空 → `fail_open` 放行。后果是 **L3 实际上没生效**。

### 为什么不能直接读 `reasoning` 当结果

`reasoning` 是**思考过程**，不是最终判定。直接拿它当 `content` 用会出现：

- 不是合法 JSON → 解析失败
- 思考到一半就停了 → 半截推理

所以正确做法是**让模型不要输出思考**，而不是读思考字段兜底。

## 2. 关闭思考模式

不同部署方式参数不同，没有统一标准：

| 部署 / 模型 | 参数 |
|---|---|
| vLLM + DeepSeek-V3.2 / V4 | `chat_template_kwargs: {"enable_thinking": false}` |
| vLLM + DeepSeek-V3.1 | `chat_template_kwargs: {"thinking": false}` |
| vLLM + Qwen3 | `chat_template_kwargs: {"enable_thinking": false}` |
| DeepSeek-V4（另一条路） | `reasoning_effort: "none"` |
| 阿里云百炼 | `enable_thinking: false` |
| OpenRouter | `reasoning: {"enabled": false}` |
| OpenAI o 系列 | `reasoning_effort: "minimal"` |
| DeepSeek-R1（纯推理模型） | **无法关闭**，只能换模型或 `deepseek-chat` 系列 |

> 参数名以**模型部署方的 chat template 实现**为准 —— 拿不准就问负责部署大模型的
> 同事要一个可用的 curl 示例。
>
> vLLM 还支持服务端默认值：启动加 `--default-chat-template-kwargs '{"enable_thinking": false}'`，
> 这样所有调用方都不用改。

## 3. 在 AgentMoss 里配置透传

0.17.23 起 `llm.extra_body` 会**原样**塞进模型请求：

```json
{
  "llm": {
    "api_key": "sk-xxx",
    "model": "deepseek-v4-flash-284b-a13b-w8a8",
    "base_url": "http://xxx.cn/llm/deepseek-v4-flash-284b-a13b-w8a8/v1",
    "temperature": 0.1,
    "extra_body": {
      "chat_template_kwargs": {"enable_thinking": false}
    }
  }
}
```

TS 版对应 `extraBody`（配置文件里同样写 `extra_body`，加载时会转成 `extraBody`）。

注意事项：

- 值必须是**布尔 `false`**，不要写成字符串 `"false"` —— 部分推理框架的解析路径
  里 `bool("false")` 等于 `true`。
- `extra_body` 是**部署级**配置：per-request 的 `metadata.llm_config` 不会覆盖它
  （调用方不能替服务端决定是否关思考）。

## 4. 字段命名差异（为什么代码只认 `content`）

各家「OpenAI 兼容」并不完全兼容：

| 来源 | 思考内容字段 |
|---|---|
| 标准 OpenAI | （无，答案直接在 `content`） |
| DeepSeek 官方 reasoner | `reasoning_content` |
| OpenRouter / vLLM / 部分网关 | `reasoning` |
| 部分国产模型 | `thinking` |

AgentMoss 的判定**只使用 `content`**。其余字段仅用于**诊断输出**（告诉运维内容
落在了哪里），不参与判定 —— 这是刻意的：思考过程不是答案。

## 5. 空返回时日志里能看到什么

**不需要开任何开关**：空返回是异常路径，主日志（`agent_moss.log`）会直接打出
**完整原始响应**（每个字段的原文，超过 8KB 才截断）：

```
LLM 返回内容为空: model=deepseek-v4-flash finish_reason=stop
reasoning_len=185 tokens=3169/185 | 完整响应: {"content": "", "role": "assistant",
"reasoning": "……模型实际输出的 185 个 token 原文……", "tool_calls": null}
```

流式回退路径同理，会打最后一个 chunk 的完整结构。

需要**结构化、按事件过滤**的版本时再开追踪日志：

```bash
export AGENT_MOSS_TRACE_LEVEL=full
```

此时额外在 `<数据目录>/agent_moss_trace.log` 落一条 `l3.empty_response`
（JSON Lines，带 token 用量），方便 `jq` 过滤。排障完改回 `off`。

## 6. 其他常见问题

| 症状 | 原因 | 处理 |
|---|---|---|
| `finish_reason=length` | `max_tokens` 被思考过程吃光 | 调大 `max_tokens`，或关闭思考 |
| 解析失败、原始返回是 Markdown | 模型输出带了 ```` ```json ```` 包裹 | Python 版已剥离代码块；仍失败就加强 prompt 约束 |
| 超时 | 模型服务排队 / 思考链太长 | 见 `docs/deploy/PERFORMANCE_TUNING.md`，不要盲目调大本机并发 |
| 连接被拒 | `base_url` 错 / 网关没起 | 先用 curl 验证同一个 URL |
