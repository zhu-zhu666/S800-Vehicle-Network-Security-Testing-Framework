```markdown
# WSL 环境配置流程

vsomeip 依赖 Linux 环境进行编译和运行，在 Windows 原生环境下支持较差。  
因此使用 Windows Subsystem for Linux（WSL）提供稳定的 Linux 开发与运行环境。

---

## 1. 安装 WSL

### （1）开启功能并安装

在 **Windows PowerShell**（以管理员身份运行）中执行：

```bash
wsl --install -d Ubuntu
```

执行后系统会自动：

- 启用 WSL 功能
- 下载 Ubuntu
- 设置为 WSL2

### （2）重启系统

安装完成后按提示重启电脑。

### （3）初始化 Ubuntu

重启后首次打开 Ubuntu，会提示：

- 输入用户名（自定义）
- 设置密码（输入时不显示）

完成后进入 Linux 终端。

---

## 2. （可选）迁移至 D 盘

若 C 盘空间不足，建议迁移。

### （1）关闭 WSL

```bash
wsl --shutdown
```

### （2）导出 Ubuntu

```bash
wsl --export Ubuntu D:\ubuntu.tar
```

### （3）删除原系统（释放 C 盘）

```bash
wsl --unregister Ubuntu
```

### （4）导入到 D 盘

```bash
mkdir D:\WSL
wsl --import Ubuntu D:\WSL\Ubuntu D:\ubuntu.tar --version 2
```

### （5）启动验证

```bash
wsl
```

进入终端即表示成功。

---

## 3. 安装基础环境

进入 WSL 后执行：

```bash
sudo apt update
sudo apt install python3 python3-venv python3-pip git -y
```

**说明：**

- `python3`：Python 解释器
- `python3-venv`：虚拟环境支持
- `pip`：包管理工具
- `git`：版本控制工具

---

## 4. 项目导入

将项目从 Windows 复制到 Linux：

```bash
cp -r "/mnt/d/项目路径/Automotive-Ethernet-Test-Lab-main" ~/
```

进入项目目录：

```bash
cd ~/Automotive-Ethernet-Test-Lab-main
```

**注意：**

- `/mnt/d` 表示 Windows 的 D 盘
- 建议将项目复制到 `~`（Linux 主目录）再开发

---

## 5. 创建虚拟环境

```bash
python3 -m venv venv
```

激活虚拟环境：

```bash
source venv/bin/activate
```

**成功标志：**

```bash
(venv) 用户名@主机名:~/项目路径$
```

---

## 6. 使用 VS Code 连接

在项目目录执行：

```bash
code .
```

**说明：**

- 会自动打开 VS Code
- 自动连接 WSL 环境

**成功标志：**

- 左下角显示：`WSL: Ubuntu`

---

## 7. 绑定 Python 解释器（可选）

若 VS Code 未自动识别虚拟环境，可手动指定。

在项目目录创建：

```bash
.vscode/settings.json
```

写入：

```json
{
    "python.defaultInterpreterPath": "./venv/bin/python"
}
```

保存后重启 VS Code。

---

## 8. 验证环境

执行：

```bash
python --version
pwd
which python
```

**期望结果：**

- Python 版本正常（如 3.12.x）
- 当前路径为项目目录
- Python 路径指向：`.../venv/bin/python`

---

## 9. 构建 vsomeip

在项目的 `environment` 目录下提供了自动构建脚本：

```bash
cd environment
chmod +x vsomeip_build.sh
./vsomeip_build.sh
```

### 脚本说明

该脚本会自动完成以下步骤：

- 克隆 vsomeip 官方仓库（若本地不存在）
- 创建构建目录 `build`
- 使用 CMake 生成构建文件
- 编译 vsomeip

**核心流程如下：**

```bash
git clone https://github.com/COVESA/vsomeip.git
cd vsomeip
mkdir build && cd build
cmake ..
make -j$(nproc)
```

构建成功后会输出：

```
vsomeip build complete
```

---

## 10. 编译与运行示例程序

### 10.1 编译示例程序

vsomeip 默认不会编译所有示例程序，对于除 `hello_world` 以外的示例需要手动编译。

进入构建目录（包含 subscribe/notify 示例）：

```bash
cd environment/vsomeip/build
make subscribe-sample -j2
make notify-sample -j2
```

### 10.2 运行示例

#### （1）OfferService / FindService

在两个终端中分别运行：

**终端1（服务端）**

```bash
./hello_world_service
```

**终端2（客户端）**

```bash
./hello_world_client
```

#### （2）subscribe / notify

在两个终端中分别运行：

**终端1（服务端）**

```bash
export VSOMEIP_CONFIGURATION=../../config/vsomeip-local.json
export VSOMEIP_APPLICATION_NAME=service-sample
./notify-sample
```

**终端2（客户端）**

```bash
export VSOMEIP_CONFIGURATION=../../config/vsomeip-local.json
export VSOMEIP_APPLICATION_NAME=client-sample
./subscribe-sample
```

---
```
