# 日志异常智能分析告警系统

一个功能完整的日志异常智能分析与告警系统，使用Python开发，支持多格式日志解析、异常自动识别、规则匹配、定时监控和多渠道告警推送。

---

## 功能特性

### 核心功能
- 📂 **多格式日志解析**：支持标准格式、JSON、Nginx、Apache等多种日志格式，自动识别格式
- 🏷️ **日志分级分类**：支持DEBUG/INFO/WARNING/ERROR/CRITICAL五级，自动分类为系统/网络/数据库/应用/安全/性能/业务等类别
- 🔍 **关键词规则匹配**：支持关键词、正则表达式、日志级别匹配，规则优先级管理
- 🤖 **异常自动识别**：自动识别Java/Python/.NET等多种语言的异常，堆栈跟踪解析，异常严重程度评估
- ⏰ **定时扫描监控**：支持单次扫描、定时扫描、实时文件监控三种模式
- 📢 **多渠道告警推送**：支持控制台、邮件、钉钉机器人、企业微信机器人、自定义Webhook等多种告警渠道
- 📊 **统计分析与报表导出**：支持JSON/CSV/Excel/HTML多种格式导出，完整的统计分析功能
- 👥 **权限分级管理**：5级权限体系（访客/查看者/操作员/管理员/超级管理员），支持装饰器和上下文管理器

### 技术特性
- 代码带详细中文注释，结构清晰，易于理解和二次开发
- 模块化设计，各功能模块独立，便于扩展和维护
- 支持增量读取，避免重复解析
- 告警去重和节流机制
- 完整的命令行界面和交互式模式
- 适合练手项目和课程作业

---

## 项目结构

```
log_analyzer/
├── __init__.py              # 包初始化
├── main.py                  # 主程序入口（命令行界面）
├── config/                  # 配置管理模块
│   ├── __init__.py
│   ├── config_manager.py    # 系统配置管理
│   ├── rule_manager.py      # 规则配置管理
│   └── user_manager.py      # 用户权限配置管理
├── core/                    # 核心功能模块
│   ├── __init__.py
│   ├── log_reader.py        # 日志读取与解析
│   ├── log_classifier.py    # 日志分级分类
│   ├── rule_matcher.py      # 关键词规则匹配
│   ├── anomaly_detector.py  # 异常自动识别
│   ├── scheduler.py         # 定时扫描监控
│   ├── notifier.py          # 告警消息推送
│   └── reporter.py          # 统计分析与报表导出
├── utils/                   # 工具模块
│   ├── __init__.py
│   └── permissions.py       # 权限管理工具
├── data/                    # 数据目录
│   └── logs/                # 示例日志文件
│       ├── sample.log       # 标准格式示例日志
│       └── sample_json.log  # JSON格式示例日志
├── config/                  # 配置文件目录（运行时自动生成）
│   ├── system_config.yaml   # 系统配置
│   ├── rules.yaml           # 规则配置
│   ├── users.yaml           # 用户配置
│   └── roles.yaml           # 角色配置
├── requirements.txt         # 依赖配置
└── README.md                # 本文件
```

---

## 环境要求

- Python 3.8+
- pip 包管理器

---

## 安装步骤

### 1. 安装依赖

```bash
pip install -r requirements.txt
```

或者手动安装：

```bash
pip install pyyaml schedule pandas openpyxl xlsxwriter requests python-dateutil colorama watchdog
```

### 2. 可选依赖说明

| 依赖包 | 用途 | 是否必需 |
|--------|------|----------|
| pyyaml | YAML配置文件解析 | 必需 |
| schedule | 定时任务调度 | 可选（定时扫描功能） |
| pandas | 数据处理 | 可选（报表功能增强） |
| openpyxl | Excel导出 | 可选（Excel导出功能） |
| requests | HTTP请求 | 可选（钉钉/企业微信/Webhook告警） |
| colorama | 命令行颜色输出 | 可选（美化输出） |
| watchdog | 文件监控 | 可选（实时监控功能） |

---

## 快速开始

### 方式一：交互式模式（推荐新手使用）

```bash
cd d:\ai_code\052
python -m log_analyzer.main
```

系统会自动使用默认管理员账号登录（用户名: `admin`，密码: `admin123`），然后进入交互式命令行。

### 方式二：命令行参数模式

执行单次扫描：

```bash
python -m log_analyzer.main --scan --source ./data/logs
```

启动定时扫描：

```bash
python -m log_analyzer.main --schedule --interval 300 --source ./data/logs
```

扫描并导出报表：

```bash
python -m log_analyzer.main --scan --source ./data/logs --export excel --output ./report.xlsx
```

---

## 交互式命令详解

进入交互式模式后，可以使用以下命令：

### 用户管理命令

| 命令 | 说明 | 示例 |
|------|------|------|
| `login <用户名> <密码>` | 用户登录 | `login admin admin123` |
| `logout` | 用户登出 | `logout` |
| `whoami` | 显示当前用户信息 | `whoami` |

### 日志源管理命令

| 命令 | 说明 | 示例 |
|------|------|------|
| `add_source <路径> [格式] [编码] [递归]` | 添加日志源 | `add_source ./data/logs auto utf-8 true` |

**格式参数可选值：**
- `auto` - 自动识别（默认）
- `standard` - 标准格式
- `json` - JSON格式
- `nginx` - Nginx访问日志
- `apache` - Apache访问日志

### 扫描操作命令

| 命令 | 说明 | 示例 |
|------|------|------|
| `scan [incremental]` | 执行扫描 | `scan` 或 `scan incremental` |

**参数说明：**
- `incremental` - 增量扫描，只读取上次扫描后的新增内容

### 监控操作命令

| 命令 | 说明 | 示例 |
|------|------|------|
| `start_schedule <间隔秒数>` | 启动定时扫描 | `start_schedule 300` |
| `stop` | 停止所有监控 | `stop` |

### 规则管理命令

| 命令 | 说明 | 示例 |
|------|------|------|
| `list_rules [all]` | 列出规则 | `list_rules` 或 `list_rules all` |

**参数说明：**
- `all` - 显示所有规则（包括禁用的），默认只显示启用的

### 报表操作命令

| 命令 | 说明 | 示例 |
|------|------|------|
| `report [标题]` | 生成分析报表 | `report 每日日志分析` |
| `export <格式> <输出路径>` | 导出报表 | `export excel ./report.xlsx` |

**导出格式可选值：**
- `json` - JSON格式
- `csv` - CSV格式
- `excel` - Excel格式（需要openpyxl）
- `html` - HTML格式

### 其他命令

| 命令 | 说明 |
|------|------|
| `stats` | 显示系统统计信息 |
| `help` | 显示帮助信息 |
| `exit` / `quit` | 退出系统 |

---

## 权限体系说明

系统采用5级权限体系：

| 级别 | 角色名 | 权限说明 |
|------|--------|----------|
| 0 | 访客 | 只读查看仪表盘和日志 |
| 10 | 查看者 | 查看日志、报表、告警 |
| 20 | 操作员 | 执行扫描、导出报表 |
| 30 | 管理员 | 管理规则、配置告警、管理配置 |
| 40 | 超级管理员 | 用户管理、系统配置、全权限 |

### 默认账号

系统首次运行时会创建默认账号：

| 用户名 | 密码 | 角色 | 说明 |
|--------|------|------|------|
| admin | admin123 | 超级管理员 | 全权限账号 |

---

## 配置说明

### 系统配置文件 (config/system_config.yaml)

```yaml
log_sources:
  - path: ./data/logs
    format: auto
    encoding: utf-8
    recursive: true
    file_patterns:
      - '*.log'
      - '*.txt'

scheduler:
  enabled: true
  interval_seconds: 300
  scan_on_startup: true

alert:
  enabled: true
  min_level: ERROR
  deduplication_seconds: 60
  channels: []

output_dir: ./data/output
log_level: INFO
```

### 规则配置文件 (config/rules.yaml)

系统内置了多条默认规则，你可以根据需要添加或修改规则。每条规则包含以下字段：

| 字段 | 说明 | 示例 |
|------|------|------|
| id | 规则ID | RULE-001 |
| name | 规则名称 | 错误日志匹配 |
| type | 规则类型 | keyword/regex/level/anomaly |
| pattern | 匹配模式 | ERROR |
| severity | 告警级别 | DEBUG/INFO/WARNING/ERROR/CRITICAL |
| description | 描述 | 匹配包含ERROR的日志 |
| enabled | 是否启用 | true/false |
| priority | 优先级（越大越高） | 10 |
| tags | 标签 | ["error", "level"] |

### 告警渠道配置

#### 配置邮件告警

在代码中配置（或扩展配置文件）：

```python
app.configure_alert_channel(
    'email',
    smtp_server='smtp.example.com',
    smtp_port=465,
    sender_email='alert@example.com',
    sender_password='your_password',
    recipients=['admin@example.com', 'dev@example.com'],
    use_ssl=True
)
```

#### 配置钉钉机器人

```python
app.configure_alert_channel(
    'dingtalk',
    webhook_url='https://oapi.dingtalk.com/robot/send?access_token=your_token',
    secret='your_secret'  # 可选，开启签名验证时需要
)
```

#### 配置企业微信机器人

```python
app.configure_alert_channel(
    'wechat',
    webhook_url='https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=your_key'
)
```

---

## 使用示例

### 示例1：基本扫描流程

```bash
# 进入交互式模式
python -m log_analyzer.main

# 添加日志源
add_source ./data/logs

# 执行扫描
scan

# 查看统计
stats

# 生成报表
report

# 导出Excel报表
export excel ./report.xlsx

# 退出
exit
```

### 示例2：命令行快速扫描并导出

```bash
# 扫描并导出JSON报表
python -m log_analyzer.main --scan --source ./data/logs --export json --output ./report.json

# 扫描并导出Excel报表
python -m log_analyzer.main --scan --source ./data/logs --export excel --output ./report.xlsx

# 扫描并导出HTML报表（可直接在浏览器打开）
python -m log_analyzer.main --scan --source ./data/logs --export html --output ./report.html
```

### 示例3：启动定时监控

```bash
# 启动定时扫描，每5分钟扫描一次
python -m log_analyzer.main --schedule --interval 300 --source ./data/logs
```

按 `Ctrl+C` 停止监控。

---

## 支持的日志格式

### 1. 标准格式（自动识别）

```
2026-04-30 08:00:01,123 INFO [main] com.example.Application - 应用程序启动
[2026-04-30 08:00:01] [INFO] [main] 应用程序启动
INFO: 应用程序启动
```

### 2. JSON格式

```json
{"timestamp":"2026-04-30T08:00:01.123Z","level":"INFO","message":"应用程序启动"}
```

### 3. Nginx访问日志格式

```
192.168.1.100 - - [30/Apr/2026:08:00:01 +0800] "GET /api/orders HTTP/1.1" 200 1234 "http://example.com" "Mozilla/5.0"
```

### 4. Apache访问日志格式

```
192.168.1.100 - user01 [30/Apr/2026:08:00:01 +0800] "GET /api/orders HTTP/1.1" 200 1234
```

---

## 异常识别能力

系统能够自动识别以下类型的异常：

### 异常类型

| 类型 | 说明 | 示例 |
|------|------|------|
| EXCEPTION | 异常 | NullPointerException, SQLException |
| ERROR | 错误 | 程序错误 |
| STACK_TRACE | 堆栈跟踪 | 多行堆栈信息 |
| CONNECTION_ERROR | 连接错误 | Connection refused |
| TIMEOUT | 超时 | Read timeout |
| MEMORY_ERROR | 内存错误 | OutOfMemoryError |
| SECURITY_VIOLATION | 安全违规 | 认证失败、权限不足 |
| PERFORMANCE_ISSUE | 性能问题 | 慢查询、高CPU |
| DATA_CORRUPTION | 数据损坏 | 数据完整性错误 |
| CONFIGURATION_ERROR | 配置错误 | 配置缺失、无效 |

### 严重程度评估

系统会根据以下因素自动评估异常严重程度：

1. **日志级别**：ERROR/CRITICAL级别会提高严重程度
2. **异常类型**：内存错误、安全违规等会标记为严重
3. **关键词匹配**：包含fatal、critical、urgent等关键词会提高严重程度

---

## 扩展开发指南

### 添加新的规则类型

在 `log_analyzer/config/rule_manager.py` 中扩展 `RuleType` 枚举，然后在 `log_analyzer/core/rule_matcher.py` 中添加对应的匹配逻辑。

### 添加新的告警渠道

在 `log_analyzer/core/notifier.py` 中：

1. 扩展 `AlertChannel` 枚举
2. 添加对应的 `_push_to_xxx` 方法
3. 在 `push` 方法中添加调用逻辑

### 添加新的日志格式

在 `log_analyzer/core/log_reader.py` 中：

1. 扩展 `LogFormat` 枚举
2. 添加对应的正则表达式模式
3. 添加对应的 `parse_xxx_line` 方法
4. 在 `detect_format` 方法中添加格式识别逻辑

---

## 常见问题

### Q1: 如何修改默认账号密码？

方法一：使用交互式命令（需要以管理员身份登录）
```
# 登录后修改当前用户密码
# （需要在代码中扩展此功能，或直接修改配置文件）
```

方法二：直接修改 `config/users.yaml` 文件

注意：密码是SHA-256哈希值，你需要手动生成新密码的哈希值。

### Q2: 如何添加自定义规则？

编辑 `config/rules.yaml` 文件，参考现有规则的格式添加新规则，然后重启系统或重新加载规则。

### Q3: 系统支持大日志文件吗？

是的，系统支持：
- 增量读取：只读取新增内容
- 流式处理：边读边处理，不一次性加载整个文件到内存
- 可配置的文件模式匹配

对于非常大的日志文件（GB级别），建议：
1. 使用增量扫描模式
2. 分批处理
3. 考虑使用日志轮转

### Q4: 告警会重复发送吗？

默认情况下，系统有60秒的去重窗口，相同的告警在60秒内不会重复发送。你可以通过 `notifier.set_deduplication_interval(seconds)` 调整这个时间。

### Q5: 如何查看系统日志？

系统日志保存在 `./data/logs/app.log` 文件中，包含系统运行时的详细信息。

---

## 课程作业参考要点

如果你将此项目作为课程作业，可以重点关注以下方面：

### 技术亮点
1. **模块化设计**：各功能模块独立，职责清晰
2. **设计模式应用**：
   - 单例模式（配置管理器）
   - 工厂模式（日志解析器）
   - 观察者模式（告警推送）
   - 策略模式（规则匹配）
3. **数据结构与算法**：
   - 正则表达式优化
   - 哈希表去重
   - 优先级队列（规则优先级）
4. **并发处理**：
   - 多线程定时任务
   - 文件监控线程
   - 线程安全的资源访问

### 功能扩展建议
1. 实现Web界面（使用Flask/Django）
2. 添加机器学习异常检测模型
3. 实现日志聚合（支持Elasticsearch）
4. 添加图表可视化（使用matplotlib/plotly）
5. 实现告警升级机制

---

## 更新日志

### v1.0.0 (2026-04-30)
- 初始版本发布
- 实现所有核心功能
- 添加详细中文注释
- 提供完整的使用文档

---

## 许可证

MIT License

---

## 联系方式

如有问题或建议，欢迎提交Issue或Pull Request。

---

**祝使用愉快！** 🎉
