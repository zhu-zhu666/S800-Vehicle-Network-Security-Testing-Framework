# SOME/IP 协议实现

本目录包含 SOME/IP (Scalable service-Oriented Middleware over IP) 协议的 Python 实现，用于车载以太网安全测试实验。

## 目录结构

```
someip/
├── protocol.py          # SOME/IP 基础协议编解码
├── message_types.py     # 消息类型、返回码、常量定义
├── server.py            # TCP/UDP 服务端实现
├── event_push.py        # 事件推送工作线程
├── sd.py                # SOME/IP-SD 消息构造/解析辅助函数
├── sd_server.py         # SD 服务端实现
├── entries.py           # SD Entry 编解码
├── options.py           # SD Option 编解码
├── sd_special_cases.py  # SD 专项异常测试用例
└── README.md            # 本文档
```

## 快速开始

### 启动 SOME/IP 服务端

```bash
# 启动完整服务端（TCP + UDP + SD）
python run_someip_server.py --server-only

# 仅启动 UDP 服务端
python run_someip_server.py --udp-only

# 仅启动 SD 服务端
python run_someip_server.py --sd-only

# 运行完整测试套件
python run_someip_server.py
```

### 基础使用示例

```python
from someip.protocol import pack_someip, unpack_someip, recv_someip_tcp
from someip.message_types import MessageType, ReturnCode
import socket

# 构造 SOME/IP 请求
request = pack_someip(
    payload=b"hello",
    message_type=MessageType.REQUEST,
    service_id=0x1234,
    method_id=0x0001,
)

# 解析 SOME/IP 消息
msg = unpack_someip(request)
print(f"Service: 0x{msg.header.service_id:04X}")
print(f"Method: 0x{msg.header.method_id:04X}")
print(f"Payload: {msg.payload}")
```

## 模块说明

### 1. protocol.py - 基础协议

#### 核心类

- `SomeIPHeader`: 16 字节 SOME/IP 报文头
  - `message_id` (int): 32 位消息 ID
  - `length` (int): 载荷长度 + 8
  - `request_id` (int): 32 位请求 ID
  - `protocol_version` (int): 协议版本 (0x01)
  - `interface_version` (int): 接口版本 (0x01)
  - `message_type` (int): 消息类型
  - `return_code` (int): 返回码

- `SomeIPMessage`: 完整消息（头 + 载荷）

- `SessionIdGenerator`: 线程安全的 Session ID 生成器

#### 核心函数

| 函数 | 说明 |
|------|------|
| `pack_someip()` | 构造 SOME/IP 消息（使用语义字段） |
| `pack_someip_with_ids()` | 构造消息（使用原始 ID） |
| `unpack_someip()` | 解析 SOME/IP 消息 |
| `recv_someip_tcp()` | 从 TCP 流接收完整消息 |

### 2. message_types.py - 常量定义

#### 消息类型 (MessageType)

```python
REQUEST           = 0x00  # 请求，需要响应
REQUEST_NO_RETURN = 0x01  # 请求，无响应
NOTIFICATION      = 0x02  # 通知/事件
RESPONSE          = 0x80  # 响应
ERROR             = 0x81  # 错误响应
```

#### 返回码 (ReturnCode)

```python
E_OK                      = 0x00  # 成功
E_NOT_OK                  = 0x01  # 通用错误
E_UNKNOWN_SERVICE         = 0x02  # 未知服务
E_UNKNOWN_METHOD          = 0x03  # 未知方法
E_NOT_READY               = 0x04  # 服务未就绪
E_NOT_REACHABLE           = 0x05  # 不可达
E_TIMEOUT                 = 0x06  # 超时
E_WRONG_PROTOCOL_VERSION  = 0x07  # 协议版本错误
E_WRONG_INTERFACE_VERSION = 0x08  # 接口版本错误
E_MALFORMED_MESSAGE       = 0x09  # 消息格式错误
E_WRONG_MESSAGE_TYPE      = 0x0A  # 消息类型错误
```

#### 网络常量

```python
SERVICE_ID     = 0x1234  # 默认服务 ID
METHOD_ID      = 0x0001  # 默认方法 ID
EVENT_ID       = 0x8001  # 事件 ID（高位为1）
SOMEIP_PORT    = 30509   # SOME/IP 端口
SOMEIP_SD_PORT = 30490   # SD 端口
```

#### 漏洞注入模式 (VulnerabilityMode)

用于第三阶段 CVE 复现和第四阶段 Fuzz 测试：

```python
# SOME/IP 协议层漏洞
ALLOW_OVERSIZED_PAYLOAD    = False  # 允许超大 payload
IGNORE_PROTOCOL_VERSION    = False  # 忽略协议版本检查
IGNORE_INTERFACE_VERSION   = False  # 忽略接口版本检查
ALLOW_MALFORMED_LENGTH     = False  # 允许畸形 length 字段
ALLOW_EMPTY_PAYLOAD_REQUEST = False # 允许空 payload 请求

# SOME/IP-SD 漏洞
NO_SUBSCRIBE_LIMIT         = False  # 不限制订阅数量
IGNORE_SERVICE_EXISTENCE   = False  # 忽略服务存在性检查
ALLOW_HUGE_TTL             = False  # 允许超大 TTL
IGNORE_OPTION_PARSE_ERROR  = False  # 忽略选项解析错误

# 日志控制
ENABLE_FUZZ_LOG            = False  # 启用详细 fuzz 日志
```

使用示例：

```python
from someip.message_types import VulnerabilityMode

# 启用特定漏洞模式
VulnerabilityMode.ALLOW_OVERSIZED_PAYLOAD = True

# 启用所有漏洞模式（危险！仅用于测试）
VulnerabilityMode.enable_all()

# 恢复安全状态
VulnerabilityMode.disable_all()
```

### 3. server.py - 服务端实现

#### SomeIPServer (TCP)

```python
server = SomeIPServer(
    host="127.0.0.1",
    port=30509,
    event_interval_sec=1.0,  # 事件推送间隔
)

# 注册自定义处理器
server.register_handler(
    service_id=0x1234,
    method_id=0x0001,
    handler=my_handler,
)

server.start()  # 启动服务
server.stop()   # 停止服务
```

#### SomeIPUDPServer (UDP)

```python
udp_server = SomeIPUDPServer(
    host="127.0.0.1",
    port=30509,
    event_interval_sec=1.0,
)
udp_server.start()
```

### 4. sd_server.py - SD 服务端

```python
from someip.sd_server import SomeIPSDServer

sd_server = SomeIPSDServer(
    host="127.0.0.1",
    port=30490,
    enable_periodic_offer=True,  # 启用周期性广播
)

# 注册服务
sd_server.register_service(
    service_id=0x1234,
    instance_id=0x0001,
    major_version=0x01,
    minor_version=0x01,
    ttl=0xFFFFFF,
)

sd_server.start()
```

#### SD 服务端常量

```python
MAX_SUBSCRIPTIONS = 1000        # 最大订阅数量（DoS 防护）
CLIENT_TIMEOUT_SEC = 10.0       # 客户端超时时间
CYCLIC_OFFER_INTERVAL_SEC = 2.0 # 周期性广播间隔
```

### 5. entries.py - SD Entry 编解码

#### Entry 类型

```python
SD_ENTRY_TYPE_FIND_SERVICE    = 0x00  # 查找服务
SD_ENTRY_TYPE_OFFER_SERVICE   = 0x01  # 提供服务
SD_ENTRY_TYPE_SUBSCRIBE       = 0x06  # 订阅事件组
SD_ENTRY_TYPE_SUBSCRIBE_ACK   = 0x07  # 订阅确认
```

#### 数据结构

```python
from someip.entries import SDServiceEntry, SDEventgroupEntry

# Service Entry (用于 Find/Offer)
entry = SDServiceEntry(
    entry_type=SD_ENTRY_TYPE_OFFER_SERVICE,
    service_id=0x1234,
    instance_id=0x0001,
    major_version=0x01,
    ttl=3,
    minor_version=0x00000001,
)

# Eventgroup Entry (用于 Subscribe/Ack)
entry = SDEventgroupEntry(
    entry_type=SD_ENTRY_TYPE_SUBSCRIBE,
    service_id=0x1234,
    instance_id=0x0001,
    major_version=0x01,
    ttl=3,
    counter=0,
    eventgroup_id=0x0001,
)
```

### 6. options.py - SD Option 编解码

```python
from someip.options import SDIPv4EndpointOption, pack_ipv4_endpoint_option

option = SDIPv4EndpointOption(
    ipv4="127.0.0.1",
    port=30509,
    l4_protocol=0x11,  # UDP
)

packed = pack_ipv4_endpoint_option(option)
```

## 测试套件

### 运行完整测试

```bash
# 从项目根目录运行
python run_someip_server.py
```

### SD 专项异常测试

运行 SD 专项异常测试，验证服务发现和订阅管理的边界情况：

```bash
# 终端1：启动 SD 服务器
python run_someip_server.py --sd-only

# 终端2：运行测试（从 someip 目录）
cd someip
python sd_special_cases.py
```

**测试覆盖：**

| 测试用例 | 说明 | 预期结果 |
|---------|------|---------|
| TTL Extremes | TTL=0 和 TTL=0xFFFFFF 编解码 | 编解码正确 |
| Missing Service ID | 请求不存在的服务 (0xDEAD) | 无响应 |
| Missing Eventgroup ID | 订阅不存在的事件组 (0xBEEF) | NACK (TTL=0) |
| Unreachable IP Subscribe | 带不可达 IP (192.0.2.100) 的订阅 | ACK 接受 |
| Duplicate FindService | 重复服务发现请求 | 每次返回 OfferService |
| Same Service Two IPs | 同一服务从不同端口订阅 | 两个都接受 |
| StopSubscribe | TTL=0 取消订阅 | 正确移除订阅 |

**实际测试结果：**

```
####################################################################
# SOME/IP-SD Special Cases Test Suite
####################################################################

--------------------------------------------------------------------
[PASS] TTL Extremes (0 and max) -> TTL extremes: OK (got OFFER)
[PASS] Missing Service ID -> Missing Service ID: correctly no response
[PASS] Missing Eventgroup ID -> Missing Eventgroup ID: NACK
[PASS] Unreachable IP Subscribe -> Unreachable IP Subscribe: accepted
[PASS] Duplicate FindService -> Duplicate FindService: 5/5 got OfferService
[PASS] Same Service Two IPs -> Same Service Two IPs: both accepted
[PASS] StopSubscribe (TTL=0) -> StopSubscribe: correctly unsubscribed
--------------------------------------------------------------------
[SUMMARY] 7/7 passed
```

## 日志格式

### 服务端日志

```
[INFO] SOME/IP server listening on 127.0.0.1:30509
[INFO] Client connected: ('127.0.0.1', 50001) (clients: 1/100)
[INFO] RECV addr=('127.0.0.1', 50001), service=0x1234, method=0x0001, type=0x00, req=0x00010001, payload=68656c6c6f
[INFO] RESULT addr=('127.0.0.1', 50001), req=0x00010001, ..., outcome=echo_response
[INFO] Client disconnected: ('127.0.0.1', 50001)
```

### SD 服务端日志

```
[INFO] SOME/IP-SD server listening on 127.0.0.1:30490
[INFO] SD RECV addr=('127.0.0.1', 50002), flags=0xC0, entries_length=16, options_count=0
[INFO] SD FindService from ('127.0.0.1', 50002): service=0x1234, instance=0x0001
[INFO] SD response sent to ('127.0.0.1', 50002), 1 entry(ies)
[INFO] SD Subscription recorded: (4660, 1, 1, ('127.0.0.1', 50002)), total subscriptions: 1
```

### Fuzz 日志（启用 VulnerabilityMode.ENABLE_FUZZ_LOG 时）

```
[FUZZ] Allowing oversized payload: 131072 bytes
[FUZZ] Ignoring protocol version mismatch: 255
```

## Wireshark 抓包指南

### 启用 SOME/IP 协议解析

Wireshark 3.0+ 版本内置 SOME/IP 解析器，但需要正确配置才能自动识别。

#### 方法一：自动识别（推荐）

Wireshark 会自动识别以下端口的流量为 SOME/IP：
- TCP/UDP 端口 30509（标准 SOME/IP 端口）
- UDP 端口 30490（标准 SOME/IP-SD 端口）

如果过滤器 `someip` 没有结果显示：

打开工具栏中的“分析”，点击“启用的协议”，搜索 someip，勾选未被勾选的选项

#### 方法二：使用显示过滤器

```
# 过滤 SOME/IP 流量
someip                          # 自动识别的 SOME/IP 流量
tcp.port == 30509               # TCP SOME/IP
udp.port == 30509               # UDP SOME/IP
udp.port == 30490               # SOME/IP-SD

# 组合过滤
tcp.port == 30509 || udp.port == 30509 || udp.port == 30490
```

### 抓包操作步骤

1. **启动服务端**
   ```bash
   python run_someip_server.py --server-only
   ```

2. **Wireshark 开始捕获**
   - 选择网卡：本地回环（Loopback）或实际网卡
   - 过滤器输入：`tcp.port == 30509 || udp.port == 30490`

3. **生成测试流量**
   ```bash
   # 终端2：运行测试套件
   python run_someip_server.py

   # 或运行异常流量生成器
   python run_someip_server.py --anomaly-gen
   
   # 或运行 SD 专项测试
   cd someip && python sd_special_cases.py
   ```

4. **分析抓包结果**
   - 确认协议树显示 `Scalable service-Oriented Middleware over IP (SOME/IP)`
   - 展开 Message ID 验证 Service ID / Method ID 分离
   - 验证 Length、Request ID、Message Type 等字段

### 字段边界参考

```
SOME/IP Header (16 bytes):
  [0-3]   Message ID (4 bytes)
    [0-1]   Service ID (2 bytes)
    [2-3]   Method ID (2 bytes)
  [4-7]   Length (4 bytes) - payload length + 8
  [8-11]  Request ID (4 bytes)
    [8-9]   Client ID (2 bytes)
    [10-11] Session ID (2 bytes)
  [12]    Protocol Version (1 byte)
  [13]    Interface Version (1 byte)
  [14]    Message Type (1 byte)
  [15]    Return Code (1 byte)

SOME/IP-SD Entry (16 bytes):
  [0]     Type (1 byte)
  [1]     Index 1st options (1 byte)
  [2]     Index 2nd options (1 byte)
  [3]     Number of options (1 byte)
  [4-5]   Service ID (2 bytes)
  [6-7]   Instance ID (2 bytes)
  [8]     Major Version (1 byte)
  [9-11]  TTL (3 bytes)
  [12-15] Minor Version / Counter+Eventgroup (4 bytes)
```

### 常见问题

**Q: 抓不到本地回环流量？**
A: Windows 需要安装 Npcap 并选择 "Npcap Loopback Adapter"；macOS/Linux 使用 `lo0` 或 `lo` 接口。


## 安全特性

1. **连接数限制**: `MAX_CLIENTS = 100` 防止 DoS
2. **Payload 大小限制**: `MAX_PAYLOAD_LEN = 64KB` 防止内存耗尽
3. **订阅数量限制**: `MAX_SUBSCRIPTIONS = 1000` 防止资源耗尽
4. **客户端超时**: 自动清理不活跃的客户端
5. **漏洞注入模式**: 可控的漏洞场景模拟

## 后续阶段依赖

| 阶段 | 依赖模块 | 说明 |
|------|----------|------|
| 第二阶段 (抓包) | server.py, sd_server.py | 生成正常流量供 Wireshark 分析 |
| 第二阶段 (SD) | entries.py, options.py, sd_special_cases.py | Entry/Option 编解码及专项测试 |
| 第三阶段 (CVE) | VulnerabilityMode | 漏洞注入开关 |
| 第四阶段 (Fuzz) | protocol.py | 边界值测试基础 |

## 注意事项

1. **生产环境禁用漏洞模式**: 确保 `VulnerabilityMode.is_vulnerable()` 返回 `False`
2. **端口冲突**: SD 服务端使用 30490 端口，确保未被占用
3. **防火墙**: 测试时可能需要关闭防火墙或开放相应端口
4. **多线程**: 服务端使用多线程，注意线程安全
5. **测试顺序**: 运行 SD 专项测试前务必先启动 SD 服务器
6. **Python 版本**: 需要 Python 3.10+

## 参考资料

- [AUTOSAR SOME/IP Protocol Specification](https://www.autosar.org/standards/classic-platform/)
- [Wireshark SOME/IP Dissector](https://www.wireshark.org/docs/dfref/s/someip.html)
```
