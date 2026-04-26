# 当前实现状态

本文档按项目阶段说明当前已经完成的能力，以及每阶段的验证方式。

## 阶段总览

* 第一阶段：已完成核心功能，代码可运行，可联调。
* 第二阶段：已完成 Python 版 SOME/IP-SD、专项测试脚本、抓包分析文档；可验证，但仍属于实验实现。
* 第三阶段：基本未开始，`cve/` 仍为占位。
* 第四阶段：基本未开始，`fuzz/` 仍为占位。

---

## 第一阶段：DoIP + SOME/IP 基础协议实现

### 已实现内容

* DoIP 服务端：
  * UDP Discovery / Vehicle Announcement
  * Routing Activation
  * Alive Check
  * Diagnostic Message / Diagnostic ACK（`0x8001 / 0x8002`）
* DoIP Routing Activation 返回码：
  * 成功激活：`0x10`
  * 非法 Source Address：`0x00`
  * 同一连接重复激活：`0x03`
  * Source Address 已在其他连接激活：`0x02`
* DoIP 客户端：
  * Discovery
  * TCP 连接
  * Routing Activation
  * 主动 Alive Check
  * 主动发送 Diagnostic Message
* SOME/IP 基础服务端：
  * `Request`
  * `Request No Return`
  * `Notification`
  * `Response`
  * `Error`
* SOME/IP 业务能力：
  * Request / Response
  * 周期事件推送
  * 基于 `(service_id, method_id)` 的 handler 分发
* SOME/IP 基础异常处理：
  * 未知方法返回错误响应
  * 非法消息类型返回错误响应
  * 畸形长度触发连接关闭

### 如何验证

#### 1. DoIP 一键联调

```powershell
& 'C:\Users\zhong\anaconda3\python.exe' -B run_doip_server.py
```

预期：

* 输出 `DoIP Full Integration Test Suite`
* 最终显示 `[SUMMARY] 6/6 passed`

#### 2. DoIP 客户端手工联调

终端1：

```powershell
& 'C:\Users\zhong\anaconda3\python.exe' -B run_doip_server.py --server-only
```

终端2：

```powershell
& 'C:\Users\zhong\anaconda3\python.exe' -B -m doip.client
```

预期：

* 能看到 Discovery 成功
* 能看到 Routing Activation 成功
* 能看到 Alive Check 成功
* 能看到 `DIAG_SEND` / `DIAG_RECV`

#### 3. SOME/IP 一键联调

```powershell
& 'C:\Users\zhong\anaconda3\python.exe' -B run_someip_server.py
```

预期：

* 输出 `SOME/IP Full Integration Test Suite (TCP + UDP + SD)`
* 最终显示 `[SUMMARY] 11/11 passed`

---

## 第二阶段：SOME/IP-SD + 抓包分析

### 已实现内容

* SOME/IP-SD 服务端：
  * `FindService`
  * `OfferService`
  * `Subscribe`
  * `SubscribeAck`
* SD 数据结构：
  * Service Entry 编解码
  * Eventgroup Entry 编解码
  * IPv4 Endpoint Option 编解码
* SD 运行机制：
  * 周期 OfferService
  * 订阅记录与超时清理
  * StopSubscribe（`TTL=0`）
* SD 边界校验：
  * 未知 Service ID：不响应
  * 未知 Eventgroup ID：返回 `NACK`
  * 不可达 IP Subscribe：可接收
  * 同一服务多端口订阅：可接收
* 抓包与分析产物：
  * `capture/doip_normal.pcap`
  * `capture/doip_nack_case.pcap`
  * `capture/someip_normal.pcap`
  * `capture/someip_sd_normal.pcap`
  * `capture/wireshark_notes.md`
  * `capture/blackbox_inference.md`
* vsomeip 对照能力：
  * 已有 `someip/vsomeip_compare.md`
  * 已有 `environment/vsomeip_build.sh`
  * 当前定位为行为对照与辅助验证，不作为主线最小验收项

### 如何验证

#### 1. 仅验证 SD 服务端

终端1：

```powershell
& 'C:\Users\zhong\anaconda3\python.exe' -B run_someip_server.py --sd-only
```

终端2：

```powershell
& 'C:\Users\zhong\anaconda3\python.exe' -B someip\sd_special_cases.py
```

预期：

* 最终显示 `[SUMMARY] 7/7 passed`
* `Missing Eventgroup ID` 显示为 `correctly rejected (got NACK)`

#### 2. 通过完整联调覆盖 SD

```powershell
& 'C:\Users\zhong\anaconda3\python.exe' -B run_someip_server.py
```

预期：

* 能看到 `SD: FindService -> OfferService`
* 能看到 `SD: Subscribe -> SubscribeAck`
* 能看到 `SD: Periodic OfferService`

#### 3. Wireshark 抓包验证

DoIP 抓包建议：

```powershell
& 'C:\Users\zhong\anaconda3\python.exe' -B run_doip_server.py --server-only
```

```powershell
& 'C:\Users\zhong\anaconda3\python.exe' -B -m doip.client
```

SOME/IP / SD 抓包建议：

```powershell
& 'C:\Users\zhong\anaconda3\python.exe' -B run_someip_server.py --server-only
```

或：

```powershell
& 'C:\Users\zhong\anaconda3\python.exe' -B run_someip_server.py --sd-only
```

抓包时关注端口：

* DoIP：`13400`
* SOME/IP：`30509`
* SOME/IP-SD：`30490`

#### 4. vsomeip 对照验证

当前仓库已具备：

* `vsomeip` 构建脚本
* `vsomeip` 行为对照说明文档

推荐在 WSL / Ubuntu 中验证：

```bash
cd environment
chmod +x vsomeip_build.sh
./vsomeip_build.sh
```

构建完成后，可继续按 `someip/vsomeip_compare.md` 中的说明运行 sample，观察 `OfferService / FindService / Subscribe / SubscribeAck` 的对照行为。

说明：

* 这部分当前用于对照分析
* 不计入当前最小联调验收命令

---

## 当前建议的最小验收命令

```powershell
& 'C:\Users\zhong\anaconda3\python.exe' -B run_doip_server.py
& 'C:\Users\zhong\anaconda3\python.exe' -B run_someip_server.py
```

如果要单独验收 SD：

```powershell
& 'C:\Users\zhong\anaconda3\python.exe' -B run_someip_server.py --sd-only
& 'C:\Users\zhong\anaconda3\python.exe' -B someip\sd_special_cases.py
```
