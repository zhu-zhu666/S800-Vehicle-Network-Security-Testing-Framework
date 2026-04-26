# 开发方式说明

为了避免 7 个人同时修改代码导致仓库混乱，本项目采用 **branch 分支开发 + 阶段结束统一合并** 的方式。
> **平时写自己的 branch，阶段结束上交合并即可。**

原则：

* 每个人只在自己的 branch 上开发
* 禁止直接提交到 main
* 每个阶段结束后，统一把通过测试的代码合并到 main，再通知进行下一阶段
* 下一阶段成员统一从 main 开始继续开发

---

---

## 每个人对应的 branch

| 成员 | branch   |
| -- | -------- |
| A  | phase1-a |
| B  | phase1-b |
| C  | phase2-c |
| D  | phase2-d |
| E  | phase3-e |
| F  | phase4-f |
| G  | phase4-g |

---

## 第一次开始（必须执行）

### 1. 克隆仓库

```bash id="i4q4hv"
git clone 仓库地址
```

---

### 2. 进入项目目录

```bash id="n3uxtk"
cd Automotive-Ethernet-Test-Lab
```

---

### 3. 创建并切换到自己的 branch（第一次）

例如 A：

```bash id="4e3r70"
git checkout -b phase1-a
```

例如 B：

```bash id="dysj86"
git checkout -b phase1-b
```

如果 branch 已经创建过，直接切换：

```bash id="rz2z6o"
git checkout phase1-a
```

---

### 4. 第一次推送自己的 branch

例如 A：

```bash id="1bg11d"
git push origin phase1-a
```

---

## 每天开始写代码前（必须执行）

先切到自己的 branch，再同步 main 最新版本。

例如 A：

```bash id="7mjlwm"
git checkout phase1-a
git pull origin main
```

作用：

确保自己的开发基于最新稳定版本。

---

## 写完代码后的提交流程（统一）

### 1. 查看修改内容

```bash id="0zjlwm"
git status
```

---

### 2. 添加修改

```bash id="jlwmx0"
git add .
```

---

### 3. 提交（必须写清楚说明）

例如：

```bash id="jlwmx1"
git commit -m "finish doip server first version"
```

禁止：

```text id="jlwmx2"
update
test
123
```

---

### 4. 推送到自己的 branch

例如 A：

```bash id="jlwmx3"
git push origin phase1-a
```

---



---

## 阶段结束怎么做

每个阶段结束后：

* 组长检查当前 branch 内容
* 确认代码可运行
* 统一 merge 到 main

然后下一阶段成员：

```bash id="jlwmx5"
git checkout main
git pull
```

再开始自己的开发。

---

## 禁止事项

禁止：

* 直接提交 main
* 修改别人负责的目录
* 不说明直接覆盖文件
* 随意删除公共文件

---




# Automotive-Ethernet-Test-Lab

## 项目简介

本项目用于构建一个面向车载以太网协议的安全测试实验框架，围绕 DoIP 与 SOME/IP 协议展开协议实现、抓包分析、黑盒推断、漏洞复现与 fuzzing 测试。

重点研究协议：

* DoIP（Diagnostics over IP）：车载诊断通信协议，用于通过以太网承载诊断报文
* SOME/IP（Scalable service-Oriented Middleware over IP）：AUTOSAR 服务通信协议，用于 ECU 间服务调用与事件发布

最终目标：

1. 自行实现 DoIP / SOME/IP 基础协议栈
2. 使用 Wireshark 验证协议报文结构与 dissector 覆盖情况
3. 在没有 ARXML / FIBEX / vsomeip 配置的前提下建立黑盒分析方法
4. 收集并分析相关公开 CVE，在模拟器中引入缺陷进行验证复现
5. 实现 DoIP 与 SOME/IP 的结构化 fuzzer
6. 与 Scapy automotive、vsomeip 等开源实现进行行为对照与检测能力对比
7. 形成统一实验框架，可进行完整演示

---

# 一、工具链（统一）

本项目统一使用以下工具链：

* Scapy automotive
* boofuzz
* Wireshark（automotive / SOME/IP dissector）
* vsomeip
* doipy 或同类开源 DoIP 实现
* Python socket

---

# 二、项目总体时间安排（按阶段）分工仅作为参考，每次更新项目请同步更新各个readme

---

# 第一阶段（第1-3周）：协议机理还原与环境构造（2人）

负责人：

* 成员 A
* 成员 B

目标：

完成基础协议实现，搭建实验目标。

---

## 第一阶段任务 1：DoIP 协议实现（成员 A）

目录：`doip/`

负责文件：

* doip/server.py
* doip/protocol.py
* doip/routing_activation.py
* doip/alive_check.py
* doip/payloads.py
* doip/nack_cases.py

职责：

* 实现 UDP 广播发现
* 实现 DoIP 服务端
* 实现 Routing Activation 主流程
* 实现 Routing Activation ACK / NACK
* 实现 Alive Check
* 实现 payload type `0x8001 / 0x8002` 承载逻辑

必须覆盖的 Routing Activation NACK：

* 无效 Source Address（`0x00`）
* 重复激活（同一连接重复激活返回 `0x03`）
* Source Address 已在其他连接激活（`0x02`）
* 非法逻辑地址

统一要求：

* 监听 IP：127.0.0.1
* 监听端口：13400

---

## 第一阶段任务 2：DoIP Client + SOME/IP 基础实现（成员 B）

负责文件：

* doip/client.py
* doip/scapy_compare.md
* someip/server.py
* someip/protocol.py
* someip/message_types.py
* someip/event_push.py

职责：

### DoIP

* discovery
* Routing Activation
* Alive Check
* 使用 Scapy DoIP 做行为对照

### SOME/IP

必须实现五种 Message Type：

* Request
* Request No Return
* Notification
* Response
* Error

必须实现：

* Request / Response
* Event 推送（主动周期发送）

统一要求：

* SOME/IP Port：30509
* Service ID：0x1234
* Method ID：0x0001

---

## 第一阶段阶段产出

必须交付：

* DoIP server / client 可运行
* SOME/IP server 第一版可运行
* 第一份正常抓包

---

# 第二阶段（第4-6周）：黑盒流量分析与工具适配（2人）

负责人：

* 成员 C
* 成员 D

目标：

建立黑盒分析方法并完成 SOME/IP-SD。

---

## 第二阶段任务 1：Wireshark 抓包与黑盒推断（成员 C）

目录：`capture/`

负责文件：

* capture/wireshark_notes.md
* capture/blackbox_inference.md

职责：

* 抓取 DoIP 正常流量
* 抓取 SOME/IP 正常流量
* 抓取 SOME/IP-SD 流量

验证：

* automotive dissector
* SOME/IP dissector

必须输出：

### 自动解析字段

### 需要手动配置字段

### SOME/IP 黑盒推断

* Service ID 枚举规律
* Method ID 分布规律
* 响应长度分布
* Return Code 分布
* payload 边界推断

### DoIP 黑盒推断

* Source Address 含义
* Target Address 含义
* 与 CAN tx/rx id 的可能关系

---

## 第二阶段任务 2：SOME/IP-SD + vsomeip 对照（成员 D）

目录：`someip/`

负责文件：

* someip/sd.py
* someip/entries.py
* someip/options.py
* someip/sd_special_cases.py
* someip/vsomeip_compare.md
* environment/vsomeip_build.sh

职责：

必须实现：

### OfferService

### FindService

### Subscribe

### SubscribeAck

必须覆盖：

### Entry Type 1（Service Entry）

用于：

* OfferService
* FindService

### Entry Type 2（Eventgroup Entry）

用于：

* Subscribe
* SubscribeAck

### Option 字段

至少包含：

* IP
* Port
* Protocol

额外：

* 编译并运行 vsomeip example
* 对比 Python 实现与 vsomeip 的行为差异

专项异常测试：

* TTL 极端值
* 不存在 Service ID
* 不存在 Eventgroup ID
* 不可达 IP Subscribe
* 快速重复 OfferService
* 同一服务两个 IP Offer

---

## 第二阶段阶段产出

必须交付：

* Wireshark 分析文档
* vsomeip 行为对照说明
* SD 专项测试脚本

---

# 第三阶段（第4-6周，同时进行）：CVE 漏洞收集与复现（1人）

负责人：

* 成员 E

目录：`cve/`

负责文件：

* cve/cve_report.md
* cve/root_cause_notes.md
* cve/reproduction_notes.md
* cve/doip_related_cves.md
* cve/someip_related_cves.md
* cve/vsomeip_related_cves.md

来源：

* NVD
* ICS-CERT
* Argus
* NCC Group
* Computest
* Riscure

重点：

* DoIP Routing Activation 绕过
* SOME/IP 反序列化错误
* SOME/IP-SD 资源耗尽
* vsomeip 已知漏洞
* AUTOSAR TCP/IP 栈漏洞

统一记录格式：

```text
CVE | 协议 | 根因 | 风险字段 | 影响结果 | 是否复现 | 对应模块
```

要求：

在模拟器中引入缺陷验证复现。

---

## 第三阶段阶段产出

* 第一版 CVE 对照表
* 至少 3 个漏洞可映射到现有模块

---

# 第四阶段（第7-9周）：Fuzzer 实现与评估（2人）

负责人：

* 成员 F
* 成员 G

目录：`fuzz/`

---

## 第四阶段任务 1：DoIP fuzz（成员 F）

负责文件：

* fuzz/doip_fuzz.py
* fuzz/doip_session_init.py

职责：

必须：

* boofuzz 接入 DoIP
* session 中嵌入 Routing Activation 初始化逻辑

变异：

* Protocol Version
* Payload Type 保留值
* Length 与实际不一致
* Routing Activation 异常值
* Alive Check 异常响应
* Target Address 未注册逻辑地址

---

## 第四阶段任务 2：SOME/IP fuzz（成员 G）

负责文件：

* fuzz/someip_fuzz.py
* fuzz/someip_mutators.py
* fuzz/scapy_baseline.py
* fuzz/coverage_compare.md

职责：

必须：

### 长度递增请求

### 字节翻转定位关键字段

### 边界集中变异：

* 整数边界
* 超长字符串
* 枚举越界

必须：

* 用 Scapy automotive 跑相同覆盖范围
* 与自实现 fuzzer 做覆盖率对比
* 对照阶段三 CVE 检测能力差异

---

## 第四阶段阶段产出

* fuzz 脚本
* fuzz 抓包
* 覆盖率对照结果

---

# 三、项目结构示意图（示意）

```text
Automotive-Ethernet-Test-Lab/
│
├── README.md
├── requirements.txt
│
├── doip/
│   ├── README.md
│   ├── server.py
│   ├── client.py
│   ├── protocol.py
│   ├── routing_activation.py
│   ├── alive_check.py
│   ├── payloads.py
│   ├── nack_cases.py
│   └── scapy_compare.md
│
├── someip/
│   ├── README.md
│   ├── server.py
│   ├── client.py
│   ├── protocol.py
│   ├── message_types.py
│   ├── event_push.py
│   ├── sd.py
│   ├── entries.py
│   ├── options.py
│   ├── sd_special_cases.py
│   └── vsomeip_compare.md
│
├── fuzz/
│   ├── README.md
│   ├── doip_fuzz.py
│   ├── someip_fuzz.py
│   ├── doip_session_init.py
│   ├── someip_mutators.py
│   ├── scapy_baseline.py
│   ├── fuzz_result_notes.md
│   └── coverage_compare.md
│
├── capture/
│   ├── README.md
│   ├── doip_normal.pcap
│   ├── doip_nack_cases.pcap
│   ├── doip_fuzz.pcap
│   ├── someip_normal.pcap
│   ├── someip_sd_normal.pcap
│   ├── someip_sd_special_cases.pcap
│   ├── someip_fuzz.pcap
│   ├── wireshark_notes.md
│   └── blackbox_inference.md
│
├── cve/
│   ├── README.md
│   ├── cve_report.md
│   ├── root_cause_notes.md
│   ├── reproduction_notes.md
│   ├── doip_related_cves.md
│   ├── someip_related_cves.md
│   └── vsomeip_related_cves.md
│
├── environment/
│   ├── README.md
│   ├── setup_windows.md
│   ├── setup_wsl.md
│   ├── Dockerfile
│   ├── vsomeip_build.sh
│   ├── doip_open_source_notes.md
│   └── dependency_notes.md
│
└── docs/
    ├── architecture.md
    ├── weekly_report.md
    ├── task_mapping.md
    ├── phase1_delivery.md
    ├── phase2_delivery.md
    ├── phase3_delivery.md
    ├── phase4_delivery.md
    ├── integration_plan.md
    └── final_demo_plan.md
```

---

# 四、统一接口与统一规范

## 统一端口

* DoIP：13400
* SOME/IP：30509

## 统一测试地址

* 127.0.0.1

## 统一日志格式

```text
[INFO] ...
[ERROR] ...
[FUZZ] ...
```

## 统一抓包文件命名

```text
协议_场景.pcap
```

例如：

* doip_normal.pcap
* doip_fuzz.pcap
* someip_normal.pcap

---

# 五、统一开发环境

## 第一层（全员）

必须具备：

* Python 3.10
* Git
* Wireshark

requirements.txt：

```text
scapy
boofuzz
```

安装：

```bash
pip install -r requirements.txt
```

---

## 第二层（推荐）

WSL2 + Ubuntu 22.04：

推荐：

* B
* D
* F / G

---

# 六、GitHub 协作规则

branch：

* phase1-a
* phase1-b
* phase2-c
* phase2-d
* phase3-e
* phase4-f
* phase4-g

禁止直接提交 main。

---

# 七、联调顺序

1. DoIP server
2. DoIP client
3. SOME/IP server
4. SOME/IP-SD
5. Wireshark 抓包
6. fuzz 接入
7. CVE / Scapy 对照分析

---

# 八、最终展示目标

完整展示：

* DoIP 正常通信
* SOME/IP 正常通信
* SOME/IP-SD 服务发现与订阅
* Wireshark 抓包
* 黑盒推断结果
* fuzz 异常输入
* vsomeip 行为对照
* Scapy 检测能力对照
* CVE 根因与复现结果对照
