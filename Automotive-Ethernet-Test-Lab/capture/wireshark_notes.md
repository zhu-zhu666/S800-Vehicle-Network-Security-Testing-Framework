# Wireshark 使用笔记

## 一、Wireshark 自动解析字段

以下字段可由 Wireshark 自动解析，无需人工干预：

### DoIP 自动解析字段

| 字段 | 示例值 | 说明 |
|------|--------|------|
| Protocol Version | 0x02 | DoIP 协议版本 |
| Inverse Version | 0xFD | 反版本校验 |
| Payload Type (doip.type) | 0x0005 / 0x8001 | 消息类型 |
| Payload Length | 0x00000009 | 负载长度 |
| Source Address (doip.source_address) | 0x0E01 | 测试仪地址 |
| Target Address (doip.target_address) | 0x0E80 | ECU 地址 |
| Response Code | 0x10 / 0x00 / 0x01 / 0x03 | 响应状态 |

### SOME/IP 自动解析字段

| 字段 | 示例值 | 说明 |
|------|--------|------|
| Service ID (someip.serviceid) | 0x1234 | 服务标识 |
| Method ID (someip.methodid) | 0x0001 / 0x0002 / 0x8001 | 方法标识 |
| Length | 12 / 16 / 22 / 24 / 32 / 33 | 报文长度 |
| Client ID | 0x0001 / 0x0000 | 客户端标识 |
| Session ID | 0x0001 / 0x0000 | 会话标识 |
| SOME/IP Version | 0x01 | 协议版本 |
| Interface Version | 0x01 | 接口版本 |
| Message Type (someip.messagetype) | 0x00 / 0x01 / 0x02 / 0x80 / 0x81 | 消息类型 |
| Return Code (someip.returncode) | 0x00 / 0x03 / 0x0A | 返回码 |

### SOME/IP-SD 自动解析字段

| 字段 | 示例值 | 说明 |
|------|--------|------|
| Entry Type (someipsd.entry.type) | 0x00 / 0x01 / 0x06 / 0x07 | 条目类型 |
| Service ID (someipsd.entry.serviceid) | 0x1234 | 服务标识 |
| Instance ID (someipsd.entry.instanceid) | 0x0001 | 实例标识 |
| TTL (someipsd.entry.ttl) | 0xFFFFFF / 0x03 | 生存时间 |

---

## 二、手动配置字段

> 手动配置字段并非 Wireshark 无法解析，而是指在构造报文、进行主动测试或模糊测试（Fuzzing）时需要人为指定的字段。

以下字段在构造 DoIP / SOME/IP 报文或进行模糊测试（Fuzzing）时，需要人为设置：

### DoIP 手动配置字段

| 字段 | 说明 |
|------|------|
| Source Address | 测试仪地址，需要手动指定（如 0x0E01），必须为合法值 |
| Target Address | 目标 ECU 地址（如 0x0E80） |
| Payload Type | 根据通信阶段选择（如 0x0005、0x8001） |
| Activation Type | 路由激活类型（通常为 0x00） |
| User Data | 诊断数据（UDS payload，需要人工构造） |

### SOME/IP 手动配置字段

| 字段 | 说明 |
|------|------|
| Service ID | 要调用的服务（如 0x1234） |
| Method ID | 要调用的方法（如 0x0001 / 0x0002 / 0x8001） |
| Client ID | 客户端标识（可自定义） |
| Session ID | 会话标识（通常递增或固定） |
| Message Type | 请求 / 单向请求 / 通知（0x00 / 0x01 / 0x02 等） |
| Payload | 业务数据（如 "ping" / "register"） |

### SOME/IP-SD 手动配置字段

| 字段 | 说明 |
|------|------|
| Service ID | 要查找或订阅的服务 |
| Instance ID | 服务实例 |
| Eventgroup ID | 订阅的事件组 |
| TTL | 订阅有效期 |
| Entry Type | Find / Offer / Subscribe / SubscribeAck |
| Options（可选） | Endpoint 信息（部分实现需手动提供） |

---

## 三、常用过滤器

### DoIP 过滤器

| 过滤目标 | 过滤器表达式 |
|----------|--------------|
| 所有 DoIP 包 | `tcp.port == 13400` |
| Vehicle Identification Request | `doip.type == 0x0001` |
| Vehicle Announcement | `doip.type == 0x0004` |
| Routing Activation Request | `doip.type == 0x0005` |
| Routing Activation Response | `doip.type == 0x0006` |
| Alive Check Request | `doip.type == 0x0007` |
| Alive Check Response | `doip.type == 0x0008` |
| Diagnostic Message | `doip.type == 0x8001` |
| Diagnostic ACK | `doip.type == 0x8002` |
| Generic NACK | `doip.type == 0x0000` |
| 特定源地址 | `doip.source_address == 0x0E01` |
| 特定目标地址 | `doip.target_address == 0x0E80` |
| 源地址 + 目标地址组合 | `doip.source_address == 0x0E01 and doip.target_address == 0x0E80` |

### SOME/IP 过滤器

| 过滤目标 | 过滤器表达式 |
|----------|--------------|
| 所有 SOME/IP 包 | `someip` |
| SOME/IP（排除 SD） | `someip and !(someipsd)` |
| 特定 Service ID | `someip.serviceid == 0x1234` |
| 特定 Method ID | `someip.methodid == 0x0001` |
| Request 消息 | `someip.messagetype == 0x00` |
| Response 消息 | `someip.messagetype == 0x01` |
| Notification 消息 | `someip.messagetype == 0x02` |
| Error 消息 | `someip.messagetype == 0x81` |
| 正常响应（E_OK） | `someip.returncode == 0x00` |
| 错误响应 | `someip.returncode != 0x00` |
| 组合过滤 | `someip.serviceid == 0x1234 and someip.methodid == 0x0001 and someip.messagetype == 0x00 and someip.returncode == 0x00` |

### SOME/IP-SD 过滤器

| 过滤目标 | 过滤器表达式 |
|----------|--------------|
| 所有 SOME/IP-SD 包 | `someipsd` |
| FindService | `someipsd.entry.type == 0x00` |
| OfferService | `someipsd.entry.type == 0x01` |
| Subscribe | `someipsd.entry.type == 0x06` |
| SubscribeAck | `someipsd.entry.type == 0x07` |
| 特定 Service ID | `someipsd.entry.serviceid == 0x1234` |
| 特定 Instance ID | `someipsd.entry.instanceid == 0x0001` |
| TTL 为 0xFFFFFF | `someipsd.entry.ttl == 0xFFFFFF` |
| TTL 为 0x03 | `someipsd.entry.ttl == 0x03` |

### 组合过滤器

| 过滤目标 | 过滤器表达式 |
|----------|--------------|
| DoIP 诊断消息 | `doip.type == 0x8001 or doip.type == 0x8002` |
| 排除心跳包 | `doip and !(doip.type == 0x0007 or doip.type == 0x0008)` |
| DoIP + SOME/IP（排除 SD）一起看 | `tcp.port == 13400 or (someip and !(someipsd))` |
| 特定端口（SOME/IP 业务） | `udp.port == 30509` |
| 特定端口（SOME/IP-SD） | `udp.port == 30490` |

---

## 四、抓包技巧与注意事项

### 4.1 抓包准备

| 步骤 | 说明 |
|------|------|
| 选择正确的网卡 | 使用 `127.0.0.1` 通信时选 **Loopback Adapter**（Npcap Loopback Adapter） |
| 设置抓包过滤器 | 提前过滤减少无关流量，如 `tcp port 13400 or udp port 30509 or udp port 30490` |
| 关闭其他应用 | 避免干扰，关闭其他使用相同端口的应用 |

### 4.2 抓包过滤器 vs 显示过滤器

| 类型 | 区别 | 示例 |
|------|------|------|
| **抓包过滤器** | 抓包时丢弃不符合条件的包，不可恢复 | `tcp port 13400` |
| **显示过滤器** | 只隐藏显示，包仍在文件中，可恢复 | `doip.type == 0x8001` |

> ⚠️ 建议：抓包时尽量少用抓包过滤器，用显示过滤器更安全，避免漏掉关键包。

### 4.3 常见问题与解决

| 问题 | 可能原因 | 解决方法 |
|------|----------|----------|
| Wireshark 看不到 DoIP 字段 | 未识别 DoIP 协议 | 右键 → Decode As → Transport: TCP → Current: DoIP |
| SOME/IP 字段显示为 raw data | 端口未识别 | Decode As → UDP port 30509 → SOME/IP |
| SOME/IP-SD 不解析 | 端口未识别 | Decode As → UDP port 30490 → SOME/IP |
| 抓不到 127.0.0.1 流量 | 网卡选择错误 | 选择 Npcap Loopback Adapter（Windows）或使用 `dumpcap -i lo`（Linux） |


### 4.4 导出包的注意事项

| 选项 | 说明 |
|------|------|
| **Displayed** | 只导出当前显示过滤后的包（✅ 推荐） |
| **Captured** | 导出全部捕获的包（❌ 不选） |
| **Marked packets only** | 只导出标记的包 |
| **Range** | 手动指定包号范围 |

> 导出前先应用显示过滤器，然后选择 **Displayed**，这样导出的包就是过滤后的结果。

### 4.5颜色标识（可选配置）

可以在 Wireshark 中配置颜色规则，便于快速识别：

| 协议类型 | 建议颜色 | 过滤表达式 |
|----------|----------|--------------|
| DoIP 诊断消息 | 绿色 | `doip.type == 0x8001` |
| DoIP NACK | 红色 | `doip.type == 0x0000` |
| SOME/IP 正常响应 | 蓝色 | `someip.returncode == 0x00` |
| SOME/IP 错误响应 | 橙色 | `someip.returncode != 0x00` |
| SOME/IP-SD Find | 浅紫 | `someipsd.entry.type == 0x00` |
| SOME/IP-SD Offer | 紫色 | `someipsd.entry.type == 0x01` |
| SOME/IP-SD Subscribe | 深紫 | `someipsd.entry.type == 0x06` |

---

## 五、参考资料 

- Wireshark 官方文档：https://www.wireshark.org/docs/
- DoIP dissector：https://wiki.wireshark.org/DoIP
- SOME/IP dissector：https://wiki.wireshark.org/SOME/IP
