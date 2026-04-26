# SOME/IP-SD vs vsomeip 行为对比

## 概述

本文档对比本项目 Python 实现的 SOME/IP-SD 服务端与 vsomeip（C++ 实现）的行为差异。测试基于相同的 SOME/IP 协议规范（AUTOSAR），旨在验证实现的正确性并为后续 fuzzing 提供参考。

## 测试环境

| 项目 | 配置 |
|------|------|
| Python 实现 | SomeIPSDServer (本项目) |
| vsomeip 版本 | 3.7.0 |
| vsomeip 测试用例 | notify-sample (服务端), subscribe-sample (客户端) |
| 测试地址 | 127.0.0.1 |
| 测试服务 | SERVICE_ID=0x1234, INSTANCE_ID=0x5678 |

## vsomeip 验证结果

通过 vsomeip 官方 example 验证以下 SD 功能：

| example | 验证功能 | 日志关键信息 |
|---------|---------|-------------|
| notify-sample | OfferService | `OFFER(1277): [1234.5678:0.0] (true)` |
| subscribe-sample | FindService / Subscribe | `ON_AVAILABLE(1344): [1234.5678:0.0]` |
| notify-sample | SubscribeAck | `SUBSCRIBE(1344): [1234.5678.4465:ffff:0] accepted` |
| subscribe-sample | 事件接收 | `Received a notification for Event [1234.5678.8778]` |

**日志摘要：**

服务端 (notify-sample) 关键日志：
```
OFFER(1277): [1234.5678:0.0] (true)
SUBSCRIBE(1344): [1234.5678.4465:ffff:0]  accepted
```

客户端 (subscribe-sample) 关键日志：
```
ON_AVAILABLE(1344): [1234.5678:0.0]
Service [1234.5678] is available.
SUBSCRIBE ACK(1277): [1234.5678.4465.ffff]
Received a notification for Event [1234.5678.8778]
```

## 功能对比

| 功能 | Python 实现 | vsomeip |
|------|------------|---------|
| OfferService | 支持 | 支持 |
| FindService | 支持 | 支持 |
| Subscribe | 支持 | 支持 |
| SubscribeAck | 支持 | 支持 |
| StopSubscribe (TTL=0) | 支持 | 支持 |
| 周期性 OfferService 广播 | 支持 | 支持 |
| Endpoint Option (IPv4) | 支持 | 支持 |
| 订阅数量限制 | 1000 (硬编码) | 可配置 |

## Entry 类型支持

| Entry Type | Python 实现 | vsomeip |
|------------|------------|---------|
| FindService (0x00) | 支持 | 支持 |
| OfferService (0x01) | 支持 | 支持 |
| Subscribe (0x06) | 支持 | 支持 |
| SubscribeAck (0x07) | 支持 | 支持 |

## Option 类型支持

| Option Type | Python 实现 | vsomeip |
|-------------|------------|---------|
| IPv4 Endpoint (0x04) | 支持 | 支持 |
| IPv6 Endpoint | 暂未实现 | 支持 |
| 其他 Option | 暂未实现 | 支持 |

## 专项异常测试对比

以下测试用例基于 `sd_special_cases.py` 执行：

| 测试用例 | Python 实现结果 | vsomeip 预期行为 |
|---------|----------------|-----------------|
| TTL Extremes (0 和 0xFFFFFF) | PASS | 应支持 |
| Missing Service ID (0xDEAD) | 无响应 | 无响应或 NACK |
| Missing Eventgroup ID (0xBEEF) | NACK (TTL=0) | NACK (TTL=0) |
| Unreachable IP Subscribe | ACK 接受 | 接受 |
| Duplicate FindService | 5/5 返回 OfferService | 每次返回 OfferService |
| Same Service Two IPs | 两个都接受 | 都接受 |
| StopSubscribe (TTL=0) | 正确取消订阅 | 取消订阅 |

## Payload 边界对比

| Payload 大小 | Python 实现 | vsomeip |
|-------------|------------|---------|
| 0 - 65535 | OK | OK |
| 65536 | Connection Reset | 取决于配置 |
| > 65536 | Connection Reset | 取决于配置 |

说明：Python 实现设置了 `MAX_PAYLOAD_LEN = 0xFFFF`，超出限制主动断开连接。vsomeip 的 payload 限制取决于编译配置。

## 漏洞模式对比

本项目实现了 `VulnerabilityMode` 用于安全测试：

| 漏洞模式 | Python 实现 | vsomeip |
|---------|------------|---------|
| ALLOW_OVERSIZED_PAYLOAD | 支持 | 不支持 |
| IGNORE_PROTOCOL_VERSION | 支持 | 不支持 |
| IGNORE_SERVICE_EXISTENCE | 支持 | 不支持 |
| NO_SUBSCRIBE_LIMIT | 支持 | 不支持 |
| ALLOW_HUGE_TTL | 支持 | 不支持 |

说明：这些漏洞模式专为第三阶段 CVE 复现和第四阶段 fuzzing 设计，vsomeip 生产版本不包含此类测试功能。

## 日志格式对比

Python 实现日志：
```
[INFO] SOME/IP-SD server listening on 127.0.0.1:30490
[INFO] SD RECV addr=('127.0.0.1', 55744), flags=0xC0, entries_length=16
[INFO] SD FindService from ('127.0.0.1', 55744): service=0x1234, instance=0xFFFF
[INFO] SD response sent to ('127.0.0.1', 55744), 1 entry(ies)
```

vsomeip 日志：
```
OFFER(1277): [1234.5678:0.0] (true)
SUBSCRIBE(1344): [1234.5678.4465:ffff:0]  accepted
ON_AVAILABLE(1344): [1234.5678:0.0]
Received a notification for Event [1234.5678.8778]
```

## 性能对比（参考）

| 指标 | Python 实现 | vsomeip (C++) |
|------|------------|---------------|
| 消息处理延迟 | 较高 | 低 |
| 吞吐量 | 较低 | 高 |
| 内存占用 | 较高 | 低 |
| 并发连接数 | 约 100 | 数千 |
| 适用场景 | 测试/学习 | 生产环境 |

## 总结

1. 协议兼容性：Python 实现与 vsomeip 在核心 SD 功能上行为一致
2. vsomeip 验证：通过 notify-sample 和 subscribe-sample 验证了 OfferService、FindService、Subscribe、SubscribeAck 功能正常
3. 异常处理：Python 实现了完整的异常测试覆盖（7/7 通过）
4. 安全边界：Python 实现了 payload 大小限制防止 DoS
5. 测试专用功能：VulnerabilityMode 为 fuzzing 和 CVE 复现提供便利
6. 性能差异：Python 实现适合测试场景，生产环境建议使用 vsomeip

## 参考资料

- [vsomeip GitHub](https://github.com/COVESA/vsomeip)
- [vsomeip examples](https://github.com/COVESA/vsomeip/tree/master/examples)
- [AUTOSAR SOME/IP Specification](https://www.autosar.org/standards/classic-platform/)
```