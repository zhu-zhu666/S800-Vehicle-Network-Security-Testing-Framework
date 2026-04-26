# DoIP Routing Activation 报文 Scapy 对照

## 1. 目的

对比当前手写 Socket 组包与 Scapy `automotive.doip` 的 Routing Activation Request 字节差异。

## 2. 环境信息

- OS: Windows
- Python: 3.13.x
- Scapy: `2.6.1`
- 对照日期: 2026-03-16

## 3. 固定测试参数

| 参数 | 值 |
|---|---|
| DoIP Version | `0x02` |
| DoIP Inverse Version | `0xFD` |
| Payload Type | `0x0005` |
| Source Address (SA) | `0x0E80` |
| Activation Type | `0x00` |
| Reserved Byte | `0x00` |
| Reserved (4 bytes) | `0x00000000` |

## 4. 手写 Socket 结果（修复后）

`doip/client.py` 的 `routing_activation()` 现在默认使用 Scapy 兼容布局 `>HB4s`：

`02fd0005000000070e800000000000`

如需保留旧布局，可显式传入 `include_reserved_byte=True`（`>HBB4s`，payload 长度 8）。

## 5. Scapy 结果与差异

### 5.1 使用 `DoIP(...)` 字段方式（基准）

示例：

```python
DoIP(payload_type=0x0005, source_address=0x0E80, activation_type=0x00, reserved_iso=0x00)
```

得到：

`02fd0005000000070e800000000000`

### 5.2 自动比较结果

默认模式（`include_reserved_byte=False`）：

- 手写：`02fd0005000000070e800000000000`
- Scapy：`02fd0005000000070e800000000000`
- 结果：**PASS**

兼容旧模式（`include_reserved_byte=True`）：

- 手写：`02fd0005000000080e80000000000000`
- Scapy：`02fd0005000000070e800000000000`
- 结果：**FAIL**（多 1 字节）

## 6. 结论

- 默认 DoIP RA 已与 Scapy 对齐（7 字节 payload）。
- 仍保留旧布局开关，便于和历史实现对照测试。

