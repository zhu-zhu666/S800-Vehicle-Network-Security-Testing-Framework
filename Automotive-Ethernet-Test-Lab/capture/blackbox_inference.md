# DoIP 黑盒推断

## 一、实验现象概述

通过对 DoIP（ISO 13400）通信过程抓包分析，可以观察到完整的诊断通信流程，包括：

### 车辆发现阶段
- `0x0001`：Vehicle Identification Request
- `0x0004`：Vehicle Announcement（返回 ECU 信息）
- 获取 ECU 逻辑地址：`0x0E80`

### 路由激活阶段
- `0x0005`：Routing Activation Request（携带 SA）
- `0x0006`：Routing Activation Response（返回状态码）
- 正常返回 `0x10`，表示激活成功

### 连接保持阶段
- `0x0007 / 0x0008`：Alive Check 请求/响应
- 周期约 2 秒，用于维持 TCP 会话

### 诊断通信阶段
- `0x8001`：Diagnostic Message
- `0x8002`：Diagnostic ACK（ACK code = 0x00）

说明系统已正确实现基于 DoIP 的 UDS 诊断通信链路。

---

## 二、Source Address 范围与含义

### 实验观测

| SA 值 | 结果 |
|-------|------|
| 0x0E01 | ✅ 激活成功（0x10） |
| 0x0E00 | ✅ 激活成功 |
| 0x0000 | ❌ 返回 0x00 |
| 0xFFFF | ❌ 返回 0x00 |

### 推断结论

- Source Address 用于标识**诊断测试仪身份**
- 同一 SA 与 TCP 连接绑定，不能重复激活
- SA = 0x0000 为非法地址（保留）
- Source Address 范围为：0x0000-0xFFFF
- 系统对 SA 存在有效性校验机制

> **注意：** 0xFFFF 在标准中通常为特殊地址，但在本实验实现中被判定为非法（返回 0x00），说明该实现对地址范围进行了限制。

---

## 三、Target Address 与 ECU 对应关系

### 抓包现象

| 字段 | 值 |
|------|-----|
| Entity Address | 0x0E80 |
| Diagnostic Target Address | 0x0E80 |

### 推断结论

- `0x0E80` 表示 ECU（DoIP 实体）
- 在以下场景均出现：
  - Routing Activation Response
  - Alive Check Response
  - Diagnostic ACK
- Target Address 与 ECU 一一对应
- 构成诊断通信的目标节点

---

## 四、Payload Type 分布规律

| Payload Type | 名称 | 方向 | 功能 |
|--------------|------|------|------|
| 0x0001 | Vehicle Identification Request | Client → Server | 车辆发现 |
| 0x0004 | Vehicle Announcement | Server → Client | ECU 信息返回 |
| 0x0005 | Routing Activation Request | Client → Server | 建立会话 |
| 0x0006 | Routing Activation Response | Server → Client | 返回状态 |
| 0x0007 | Alive Check Request | Client → Server | 心跳检测 |
| 0x0008 | Alive Check Response | Server → Client | 心跳响应 |
| 0x8001 | Diagnostic Message | Client → Server | 诊断请求 |
| 0x8002 | Diagnostic ACK | Server → Client | 诊断确认 |
| 0x0000 | Generic NACK | Server → Client | 异常响应 |

### 规律总结

- `0x0001 ~ 0x0008`：控制类消息（发现 / 会话 / 心跳）
- `0x8000 以上`：诊断数据传输类消息
- `0x0000`：错误处理类消息

---

## 五、NACK 行为黑盒推断

通过异常测试，系统表现出以下三类负响应：

| 场景 | 条件 | 返回码 |
|------|------|--------|
| 非法 SA | SA = 0x0000 / 0xFFFF | 0x00 |
| 重复激活 | 同一 SA 再次激活 | 0x03 |
| 连接数超限 | 超过最大连接数（≈10） | 0x01 |

### 推断结论

- 系统实现了：
  - SA 合法性校验
  - 会话唯一性约束
  - 并发连接数限制
- NACK 机制用于保护 ECU 资源与状态一致性

---

## 六、与 CAN tx/rx ID 的可能关系（推断）

| DoIP 字段 | 类比 CAN |
|-----------|----------|
| Source Address | 类似 tx_id |
| Target Address | 类似 rx_id |

### 推断说明

- 二者均用于标识通信双方
- 均采用请求-响应模式
- UDS 诊断数据在 DoIP 与 CAN 中一致，仅传输层不同

> **注意：** 此为协议层设计类比关系，并非直接数值映射。

---

# SOME/IP-SD 黑盒推断

## 一、服务发现流程分析

抓包中观察到的报文顺序：

| 步骤 | 方向 | 报文类型 | 说明 |
|------|------|----------|------|
| 1 | 客户端 → 服务端 | FindService | 查询服务是否存在 |
| 2 | 服务端 → 客户端 | OfferService | 声明提供服务 |
| 3 | 客户端 → 服务端 | Subscribe Eventgroup | 订阅事件组 |
| 4 | 服务端 → 客户端 | SubscribeAck | 确认订阅成功 |

**黑盒推断：**

> 抓包结果表明系统严格按照 Find → Offer → Subscribe → SubscribeAck 顺序执行，且未出现乱序或缺失报文，说明服务端状态机实现较为完整，具备标准 SOME/IP-SD 会话控制能力。

---

## 二、Service ID / Instance ID / Eventgroup ID 推断

| 字段 | 值 | 出现位置 |
|------|---|----------|
| Service ID | 0x1234 | 所有 SD 报文 |
| Instance ID | 0x0001 | 所有 SD 报文 |
| Eventgroup ID | 0x0001 | Subscribe / SubscribeAck |

**黑盒推断：**

> Service ID 与 Instance ID 在所有报文中固定不变，说明系统中仅存在单一服务实例。Eventgroup ID 同样固定，推测该服务仅提供一个事件组。这种单一化设计降低了服务发现复杂度，属于简化实现特征。

---

## 三、Options 字段行为推断

| 报文类型 | Options 携带情况 | 内容 |
|----------|-----------------|------|
| FindService | 不携带 | — |
| OfferService | 携带 | IPv4 Endpoint（127.0.0.1:30509，UDP） |
| Subscribe | 不携带 | — |
| SubscribeAck | 不携带 | — |

**黑盒推断：**

> OfferService 中携带 IPv4 Endpoint，明确告知客户端服务访问地址。Subscribe/SubscribeAck 未携带 Endpoint Option，结合抓包中通信行为可推测：服务端通过 UDP 源地址（IP+端口）隐式维护订阅关系，而非依赖显式 Option 绑定。这是一种简化但有效的实现方式。

---

## 四、TTL 行为推断

抓包观察：

| 报文类型 | TTL 值 | 行为 |
|----------|--------|------|
| OfferService | **16777215** | 服务声明有效期（几乎永久） |
| Subscribe | **3** | 订阅有效期 |
| SubscribeAck | **3** | 确认订阅有效期 |

**黑盒推断：**

> OfferService 的 TTL 为 16777215（约 2^24-1），接近协议允许的最大值，表明服务端采用**永久有效**的服务声明策略，无需周期性重发 Offer。这是一种简化实现，降低了服务发现阶段的管理开销。
>
> 而 Subscribe / SubscribeAck 的 TTL 仅为 3，说明订阅关系采用**短生命周期**策略。客户端需要在 TTL 过期前重新订阅，否则订阅关系将自动失效。这种设计可能用于：
> - 定期验证客户端是否仍在线
> - 防止僵尸订阅占用服务端资源
> - 强制客户端维持活跃状态

**对比分析：**

| 声明类型 | TTL | 策略 | 推测原因 |
|----------|-----|------|----------|
| 服务声明（Offer） | 16777215（永久） | 静态 | 服务固定存在，无需刷新 |
| 订阅关系（Subscribe） | 3（短期） | 动态 | 需定期续订，验证客户端存活 |

**黑盒结论：**

> 系统采用**服务永久 + 订阅短期**的不对称 TTL 策略。服务端声明一次后长期有效，而订阅关系需要客户端定期刷新。这种设计在保证服务可用性的同时，实现了对客户端连接状态的有效管理。

---

## 五、通信地址推断

| 角色 | 地址 | 端口 | 传输层 |
|------|------|------|--------|
| 服务端 | 127.0.0.1 | 30509 | UDP |
| 客户端 | 源地址 | 动态端口 | UDP |

**黑盒推断：**

> 服务端固定使用 UDP 端口 30509，客户端使用动态端口。服务发现阶段完全基于 UDP，未涉及 TCP，符合 SOME/IP-SD 典型实现。

---

## 六、SD 与 SOME/IP 的关系推断

| 协议 | 职责 | 时序 |
|------|------|------|
| SOME/IP-SD | 服务发现、事件订阅 | 前置阶段 |
| SOME/IP | 业务数据通信 | 订阅完成后 |

**黑盒推断：**

> SOME/IP-SD 与 SOME/IP 分层清晰：SD 负责建立订阅关系，业务通信复用已建立的通道。两者协同完成完整通信流程，未观察到 SD 干扰业务数据或反之。

---

# SOME/IP 黑盒推断

## 一、Service ID 枚举规律

通过抓包分析，当前实现中仅观察到单一 Service：

- Service ID = **0x1234**

未发现其他 Service ID，说明：

- 服务端仅注册了一个服务实例
- 不存在多服务枚举机制（或未启用）

**黑盒结论：**

> 当前 SOME/IP 实现为**单服务架构**，Service ID 固定为 0x1234，无动态枚举行为。

---

## 二、Method ID 分布规律

抓包中主要出现三类 Method：

| Method ID | 类型 | 含义推断 |
|-----------|------|----------|
| 0x0001 | 请求-响应 / 单向请求 | 正常业务方法 |
| 0x0002 | 请求-错误响应 | 异常/未实现方法 |
| 0x8001 | Notification | 事件推送 |

**关键规律：**

- **0x0001**
  - 支持：Request → Response、Request No Return、Error（异常输入时）
- **0x0002**
  - Request 后返回 ERROR（0x03）
- **0x8001**
  - 服务端周期性主动发送（Event）

**黑盒结论：**

> Method ID 呈现明显分层：
> - 低位（0x0001）→ 正常业务方法
> - 未实现方法（0x0002）→ 触发错误处理
> - 高位（0x8xxx）→ 事件（Notification）
>
> 符合 SOME/IP 规范（事件 ID 最高位为 1）。

---

## 三、响应长度分布

统计结果：

| Method | 请求长度 | 响应长度 |
|--------|----------|----------|
| 0x0001 | 12 / 16 | 12 / 32 |
| 0x0002 | 22 | 33 |
| 0x8001 | - | 24 |

**规律总结：**

- 请求长度 ≈ Header(16B) + Payload
- 响应长度随 payload 增大而增加
- Error 报文长度明显更长（包含错误描述）

**黑盒结论：**

> SOME/IP 报文长度符合：
> - **Length = payload + 8**（协议定义）
> - 错误响应通常更长（携带错误信息）

---

## 四、Return Code 分布

抓包观察到：

| Return Code | 含义 | 出现场景 |
|-------------|------|----------|
| 0x00 | E_OK | 正常响应 |
| 0x03 | E_UNKNOWN_METHOD | 调用 0x0002 |
| 0x0A | E_WRONG_MESSAGE_TYPE | 错误消息类型 |

**行为特点：**

- 正常调用 → 0x00
- 方法不存在 → 0x03
- 消息类型错误 → 0x0A

**黑盒结论：**

> Return Code 实现较完整，具备基本异常检测能力：
> - 方法级错误检测 ✓
> - 消息类型校验 ✓
> - 无明显异常返回缺失问题

---

## 五、Payload 边界推断

1. 正常处理区（Safe Region）
范围：payload ≤ 65535 bytes 
特征： 
服务端返回正常响应（Return Code = 0x00） 
无明显延迟或异常行为 
说明系统在该范围内可稳定处理请求。

2. 临界边界点（Critical Boundary）
关键转折点：
65535 → OK
65536 → RESET
说明系统在 2^16（65536）附近存在严格的长度边界限制行为。

3. 异常区域（Failure Region）
观测现象： 
payload = 65536 时触发 TCP 连接重置（RST） 
未返回协议层错误响应（如 NACK 或 ERROR Response） 
推断行为： 
异常发生在协议解析之后的处理阶段 
系统未对超长 payload 进行协议层拦截或错误返回 
可能进入内存处理阶段后触发异常（如 buffer overflow 或长度字段处理错误） 

---

## DoIP 总结

通过黑盒分析可得：

- DoIP 基于 TCP 实现诊断通信，流程清晰（发现 → 激活 → 心跳 → 诊断）
- Source Address 用于标识测试仪，并参与会话管理
- Entity Address 标识 ECU，是通信目标节点
- Payload Type 明确划分通信阶段
- 系统具备基本的异常防护能力（NACK 机制）

整体实现符合 DoIP 协议基本行为特征。

## SOME/IP-SD 总结

通过黑盒分析可知，该 SOME/IP-SD 实现具备完整的服务发现能力，整体遵循标准通信流程。系统采用单服务单实例架构，Service ID 与 Instance ID 固定，Eventgroup 数量有限，体现出简化设计特征。

在实现机制上，服务端通过 OfferService 提供 Endpoint 信息，而订阅关系基于源地址隐式维护，未依赖 Option 绑定。

TTL 策略呈现不对称特征：
- **服务声明（Offer）**：TTL = 16777215（几乎永久），服务端静态声明
- **订阅关系（Subscribe）**：TTL = 3（短期），客户端需定期续订

整体来看，该实现功能完整但结构较简化，适合作为基础实验环境，后续可进一步通过异常输入与模糊测试验证其鲁棒性与安全性。

## SOME/IP 总结

通过黑盒分析可知，该 SOME/IP 实现具备完整的基础通信能力，包括请求-响应、单向请求以及事件推送机制。Service ID 固定，Method ID 分层清晰，符合 SOME/IP 协议设计规范。Return Code 能够正确反映常见异常情况，协议健壮性较好。

同时，该实现为简化版本：仅支持单服务、少量方法，payload 结构较简单，未涉及复杂数据编码。
