# SOME/IP 手写 Socket 与 Scapy 对照

## 1. 目的

对比 `someip/protocol.py` 的手写封包结果与 `scapy.contrib.automotive.someip` 的字节级一致性。

## 2. 环境

- Python: 3.13.x
- Scapy: `2.6.1`
- 日期: 2026-03-16

## 3. 对照参数

| 字段 | 值 |
|---|---|
| Service ID | `0x1234` |
| Method ID | `0x0001` |
| Client ID | `0x0001` |
| Session ID | `0x0001` |
| Protocol Version | `0x01` |
| Interface Version | `0x01` |
| Message Type | `0x00` (Request) |
| Return Code | `0x00` (E_OK) |
| Payload | `b"ping"` |

## 4. 结果

- 手写 (`pack_someip`)：
  - `123400010000000c000100010101000070696e67`
- Scapy (`SOMEIP`)：
  - `123400010000000c000100010101000070696e67`

比较：`manual_hex == scapy_hex` → **PASS**

## 5. 结论

当前 SOME/IP 16 字节头打包逻辑与 Scapy 结果一致，可作为后续 Wireshark/联调基准。
