"""
日志异常智能分析告警系统
Log Anomaly Intelligent Analysis and Alert System

功能模块：
- 批量读取多格式日志文件
- 日志分级分类
- 关键词规则匹配
- 自动识别程序异常与报错
- 定时扫描监控
- 异常实时标记
- 告警消息推送
- 分析结果统计与导出报表
- 权限分级管理

作者：AI Assistant
版本：1.0.0
"""

__version__ = "1.0.0"
__author__ = "AI Assistant"

# 导出核心模块
from .config import ConfigManager, RuleManager, UserManager
from .core import LogReader, LogClassifier, RuleMatcher, AnomalyDetector
from .core import Scheduler, Notifier, Reporter
from .utils import PermissionManager

__all__ = [
    "ConfigManager",
    "RuleManager", 
    "UserManager",
    "LogReader",
    "LogClassifier",
    "RuleMatcher",
    "AnomalyDetector",
    "Scheduler",
    "Notifier",
    "Reporter",
    "PermissionManager"
]
