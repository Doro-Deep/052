"""
告警消息推送模块
Notifier Module

功能：
- 告警消息构建
- 支持多种推送渠道（邮件、钉钉、企业微信、Webhook等）
- 告警去重和节流
- 告警历史记录
"""

import os
import re
import json
import time
import smtplib
import logging
import threading
from typing import Dict, Any, List, Optional, Callable
from dataclasses import dataclass, field, asdict
from enum import Enum
from datetime import datetime, timedelta
from collections import defaultdict
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.header import Header

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False
    logging.warning("requests库未安装，HTTP告警推送功能将不可用")

from .log_reader import LogEntry
from .log_classifier import ClassificationResult
from .rule_matcher import MatchResult
from .anomaly_detector import AnomalyInfo, AnomalySeverity
from ..config.rule_manager import AlertLevel


class AlertChannel(Enum):
    """告警渠道枚举"""
    CONSOLE = "console"           # 控制台输出
    EMAIL = "email"               # 邮件
    DINGTALK = "dingtalk"         # 钉钉机器人
    WECHAT = "wechat"             # 企业微信机器人
    FEISHU = "feishu"             # 飞书机器人
    WEBHOOK = "webhook"           # 自定义Webhook
    FILE = "file"                 # 写入文件


class AlertStatus(Enum):
    """告警状态枚举"""
    NEW = "new"                   # 新告警
    ACTIVE = "active"             # 活动中
    ACKNOWLEDGED = "acknowledged" # 已确认
    RESOLVED = "resolved"         # 已解决
    SUPPRESSED = "suppressed"     # 已抑制


@dataclass
class AlertMessage:
    """
    告警消息数据类
    """
    alert_id: str
    title: str
    message: str
    severity: AlertLevel
    source: str = ""
    
    # 关联信息
    log_entry: Optional[LogEntry] = None
    classification: Optional[ClassificationResult] = None
    match_result: Optional[MatchResult] = None
    anomaly_info: Optional[AnomalyInfo] = None
    
    # 元数据
    created_at: datetime = None
    status: AlertStatus = AlertStatus.NEW
    tags: List[str] = field(default_factory=list)
    extra_data: Dict[str, Any] = field(default_factory=dict)
    
    # 推送相关
    sent_channels: List[str] = field(default_factory=list)
    deduplication_key: str = ""
    
    def __post_init__(self):
        if self.created_at is None:
            self.created_at = datetime.now()
        
        # 生成去重键（如果没有提供）
        if not self.deduplication_key:
            self.deduplication_key = self._generate_deduplication_key()
    
    def _generate_deduplication_key(self) -> str:
        """
        生成去重键
        
        Returns:
            str: 去重键
        """
        # 使用标题、严重级别和消息摘要作为去重依据
        key_parts = [
            self.title,
            self.severity.name,
            self.source
        ]
        
        # 添加日志消息的前100个字符
        if self.message:
            key_parts.append(self.message[:100])
        
        # 合并为字符串并计算哈希
        import hashlib
        key_str = "|".join(str(p) for p in key_parts if p)
        return hashlib.md5(key_str.encode('utf-8')).hexdigest()
    
    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        result = {
            'alert_id': self.alert_id,
            'title': self.title,
            'message': self.message,
            'severity': self.severity.name,
            'severity_value': self.severity.value,
            'source': self.source,
            'created_at': self.created_at.isoformat(),
            'status': self.status.value,
            'tags': self.tags,
            'extra_data': self.extra_data,
            'sent_channels': self.sent_channels,
            'deduplication_key': self.deduplication_key
        }
        
        # 添加日志信息
        if self.log_entry:
            result['log_file'] = self.log_entry.source_file
            result['log_line'] = self.log_entry.line_number
            result['log_level'] = self.log_entry.level
            if self.log_entry.timestamp:
                result['log_timestamp'] = self.log_entry.timestamp.isoformat()
        
        if self.anomaly_info:
            result['anomaly_type'] = self.anomaly_info.anomaly_type.value
            result['exception_name'] = self.anomaly_info.exception_name
            result['error_code'] = self.anomaly_info.error_code
        
        return result
    
    def to_email_format(self) -> str:
        """
        转换为邮件格式
        
        Returns:
            str: 邮件内容
        """
        lines = [
            f"【告警】{self.title}",
            f"",
            f"严重级别: {self.severity.name}",
            f"告警时间: {self.created_at.strftime('%Y-%m-%d %H:%M:%S')}",
            f"来源: {self.source or '未知'}",
            f"",
            f"告警详情:",
            f"{self.message}",
            f"",
        ]
        
        if self.log_entry:
            lines.extend([
                f"关联日志:",
                f"  文件: {self.log_entry.source_file}",
                f"  行号: {self.log_entry.line_number}",
                f"  级别: {self.log_entry.level}",
            ])
            if self.log_entry.timestamp:
                lines.append(f"  时间: {self.log_entry.timestamp}")
        
        if self.anomaly_info:
            lines.extend([
                f"",
                f"异常信息:",
                f"  类型: {self.anomaly_info.anomaly_type.value}",
            ])
            if self.anomaly_info.exception_name:
                lines.append(f"  异常名: {self.anomaly_info.exception_name}")
            if self.anomaly_info.error_code:
                lines.append(f"  错误码: {self.anomaly_info.error_code}")
        
        if self.tags:
            lines.append(f"")
            lines.append(f"标签: {', '.join(self.tags)}")
        
        return "\n".join(lines)
    
    def to_markdown_format(self) -> str:
        """
        转换为Markdown格式（适用于钉钉、企业微信等）
        
        Returns:
            str: Markdown格式的消息
        """
        lines = [
            f"### 【告警】{self.title}",
            f"",
            f"**严重级别**: {self.severity.name}",
            f"**告警时间**: {self.created_at.strftime('%Y-%m-%d %H:%M:%S')}",
            f"**来源**: {self.source or '未知'}",
            f"",
            f"**告警详情**:",
            f"```",
            f"{self.message}",
            f"```",
        ]
        
        if self.log_entry:
            lines.extend([
                f"",
                f"**关联日志**:",
                f"- 文件: `{self.log_entry.source_file}`",
                f"- 行号: {self.log_entry.line_number}",
                f"- 级别: {self.log_entry.level}",
            ])
        
        if self.tags:
            lines.extend([
                f"",
                f"**标签**: {', '.join(self.tags)}",
            ])
        
        return "\n".join(lines)


class Notifier:
    """
    告警推送器
    
    负责构建告警消息并通过多种渠道推送，
    支持告警去重和节流。
    """
    
    def __init__(self):
        """
        初始化告警推送器
        """
        self.logger = logging.getLogger(__name__)
        
        # 渠道配置
        self._channel_configs: Dict[AlertChannel, Dict[str, Any]] = {}
        
        # 告警历史
        self._alert_history: List[AlertMessage] = []
        self._max_history_size = 1000
        
        # 去重和节流
        self._deduplication_cache: Dict[str, datetime] = {}
        self._deduplication_seconds = 60  # 默认60秒内相同告警不重复发送
        
        # 锁
        self._lock = threading.Lock()
        
        # 自定义推送函数
        self._custom_pushers: Dict[str, Callable] = {}
    
    def configure_channel(self, channel: AlertChannel, config: Dict[str, Any]):
        """
        配置告警渠道
        
        Args:
            channel: 告警渠道
            config: 渠道配置
        """
        with self._lock:
            self._channel_configs[channel] = config.copy()
            self.logger.info(f"已配置告警渠道: {channel.value}")
    
    def configure_email(self, smtp_server: str, smtp_port: int, 
                        sender_email: str, sender_password: str,
                        recipients: List[str], use_ssl: bool = True):
        """
        配置邮件渠道
        
        Args:
            smtp_server: SMTP服务器地址
            smtp_port: SMTP端口
            sender_email: 发件人邮箱
            sender_password: 发件人密码
            recipients: 收件人列表
            use_ssl: 是否使用SSL
        """
        config = {
            'smtp_server': smtp_server,
            'smtp_port': smtp_port,
            'sender_email': sender_email,
            'sender_password': sender_password,
            'recipients': recipients,
            'use_ssl': use_ssl
        }
        self.configure_channel(AlertChannel.EMAIL, config)
    
    def configure_dingtalk(self, webhook_url: str, secret: str = None):
        """
        配置钉钉机器人
        
        Args:
            webhook_url: Webhook地址
            secret: 签名密钥（可选）
        """
        config = {
            'webhook_url': webhook_url,
            'secret': secret
        }
        self.configure_channel(AlertChannel.DINGTALK, config)
    
    def configure_wechat(self, webhook_url: str):
        """
        配置企业微信机器人
        
        Args:
            webhook_url: Webhook地址
        """
        config = {
            'webhook_url': webhook_url
        }
        self.configure_channel(AlertChannel.WECHAT, config)
    
    def configure_webhook(self, name: str, url: str, method: str = "POST",
                          headers: Dict[str, str] = None, pusher: Callable = None):
        """
        配置自定义Webhook
        
        Args:
            name: Webhook名称
            url: Webhook地址
            method: HTTP方法
            headers: 请求头
            pusher: 自定义推送函数
        """
        if pusher:
            self._custom_pushers[name] = pusher
            self.logger.info(f"已注册自定义推送器: {name}")
        else:
            config = {
                'url': url,
                'method': method.upper(),
                'headers': headers or {}
            }
            # 使用Webhook名称作为配置键
            self._channel_configs[name] = config
    
    def set_deduplication_interval(self, seconds: int):
        """
        设置去重间隔
        
        Args:
            seconds: 间隔秒数
        """
        self._deduplication_seconds = seconds
        self.logger.info(f"告警去重间隔已设置为: {seconds} 秒")
    
    def _should_deduplicate(self, alert: AlertMessage) -> bool:
        """
        检查是否应该去重
        
        Args:
            alert: 告警消息
            
        Returns:
            bool: 是否应该去重（True表示不发送）
        """
        key = alert.deduplication_key
        
        with self._lock:
            if key in self._deduplication_cache:
                last_sent = self._deduplication_cache[key]
                if datetime.now() - last_sent < timedelta(seconds=self._deduplication_seconds):
                    self.logger.debug(f"告警被去重: {alert.title}")
                    return True
            
            # 更新缓存
            self._deduplication_cache[key] = datetime.now()
            
            # 清理过期的缓存
            cutoff = datetime.now() - timedelta(seconds=self._deduplication_seconds * 2)
            expired_keys = [k for k, v in self._deduplication_cache.items() if v < cutoff]
            for k in expired_keys:
                del self._deduplication_cache[k]
        
        return False
    
    def create_alert_from_anomaly(self, anomaly: AnomalyInfo) -> AlertMessage:
        """
        从异常信息创建告警
        
        Args:
            anomaly: 异常信息
            
        Returns:
            AlertMessage: 告警消息
        """
        # 映射异常严重级别到告警级别
        severity_map = {
            AnomalySeverity.CRITICAL: AlertLevel.CRITICAL,
            AnomalySeverity.HIGH: AlertLevel.ERROR,
            AnomalySeverity.MEDIUM: AlertLevel.WARNING,
            AnomalySeverity.LOW: AlertLevel.INFO,
            AnomalySeverity.INFO: AlertLevel.DEBUG,
        }
        
        severity = severity_map.get(anomaly.severity, AlertLevel.WARNING)
        
        # 构建标题
        if anomaly.exception_name:
            title = f"检测到 {anomaly.exception_name}"
        else:
            title = f"检测到 {anomaly.anomaly_type.value}"
        
        # 构建消息
        message_parts = [anomaly.message]
        
        if anomaly.error_code:
            message_parts.append(f"\n错误码: {anomaly.error_code}")
        
        if anomaly.stack_trace:
            message_parts.append(f"\n堆栈跟踪（{len(anomaly.stack_trace)}帧）:")
            for i, frame in enumerate(anomaly.stack_trace[:5]):  # 只显示前5帧
                if frame.method_name and frame.file_name:
                    message_parts.append(f"  at {frame.method_name} ({frame.file_name}:{frame.line_number})")
        
        message = "\n".join(message_parts)
        
        # 构建标签
        tags = [anomaly.anomaly_type.value, anomaly.severity.name.lower()]
        if anomaly.exception_name:
            tags.append(anomaly.exception_name)
        
        # 创建告警
        alert = AlertMessage(
            alert_id=f"alert_{datetime.now().strftime('%Y%m%d%H%M%S')}_{int(time.time() * 1000) % 1000:03d}",
            title=title,
            message=message,
            severity=severity,
            source=anomaly.log_entry.source_file if anomaly.log_entry else "",
            log_entry=anomaly.log_entry,
            anomaly_info=anomaly,
            tags=tags,
            extra_data={
                'confidence': anomaly.confidence,
                'stack_trace_count': len(anomaly.stack_trace)
            }
        )
        
        return alert
    
    def create_alert_from_match(self, match: MatchResult, 
                                 classification: ClassificationResult = None) -> AlertMessage:
        """
        从规则匹配结果创建告警
        
        Args:
            match: 匹配结果
            classification: 分类结果
            
        Returns:
            AlertMessage: 告警消息
        """
        # 构建标题
        title = f"规则匹配: {match.rule.name}"
        
        # 构建消息
        message_parts = [
            f"匹配规则: {match.rule.name}",
            f"规则ID: {match.rule.id}",
            f"规则类型: {match.rule.type.value}",
            f"匹配文本: {match.matched_text}",
            f"",
            f"日志消息:",
            f"{match.log_entry.message}"
        ]
        
        if match.capture_groups:
            message_parts.append(f"\n捕获组: {', '.join(match.capture_groups)}")
        
        message = "\n".join(message_parts)
        
        # 构建标签
        tags = [match.rule.type.value]
        if match.rule.tags:
            tags.extend(match.rule.tags)
        
        # 创建告警
        alert = AlertMessage(
            alert_id=f"alert_{datetime.now().strftime('%Y%m%d%H%M%S')}_{int(time.time() * 1000) % 1000:03d}",
            title=title,
            message=message,
            severity=match.rule.severity,
            source=match.log_entry.source_file,
            log_entry=match.log_entry,
            match_result=match,
            classification=classification,
            tags=tags
        )
        
        return alert
    
    def _push_to_console(self, alert: AlertMessage) -> bool:
        """
        推送到控制台
        
        Args:
            alert: 告警消息
            
        Returns:
            bool: 是否成功
        """
        try:
            from colorama import Fore, Style, init
            init()
            
            # 根据严重级别选择颜色
            color_map = {
                AlertLevel.CRITICAL: Fore.RED + Style.BRIGHT,
                AlertLevel.ERROR: Fore.RED,
                AlertLevel.WARNING: Fore.YELLOW,
                AlertLevel.INFO: Fore.CYAN,
                AlertLevel.DEBUG: Fore.WHITE,
            }
            
            color = color_map.get(alert.severity, Fore.WHITE)
            reset = Style.RESET_ALL
            
            print(f"\n{color}{'='*60}{reset}")
            print(f"{color}[{alert.severity.name}] {alert.title}{reset}")
            print(f"{color}时间: {alert.created_at.strftime('%Y-%m-%d %H:%M:%S')}{reset}")
            print(f"{color}来源: {alert.source}{reset}")
            print(f"{color}{'-'*60}{reset}")
            print(f"{alert.message}")
            print(f"{color}{'='*60}{reset}\n")
            
            return True
        except Exception as e:
            self.logger.error(f"推送到控制台失败: {e}")
            # 降级到简单打印
            print(f"[ALERT] {alert.title}: {alert.message}")
            return True
    
    def _push_to_email(self, alert: AlertMessage, config: Dict[str, Any]) -> bool:
        """
        推送到邮件
        
        Args:
            alert: 告警消息
            config: 邮件配置
            
        Returns:
            bool: 是否成功
        """
        try:
            smtp_server = config.get('smtp_server', '')
            smtp_port = config.get('smtp_port', 25)
            sender_email = config.get('sender_email', '')
            sender_password = config.get('sender_password', '')
            recipients = config.get('recipients', [])
            use_ssl = config.get('use_ssl', True)
            
            if not all([smtp_server, sender_email, sender_password, recipients]):
                self.logger.error("邮件配置不完整")
                return False
            
            # 构建邮件
            msg = MIMEMultipart()
            msg['From'] = sender_email
            msg['To'] = ', '.join(recipients)
            msg['Subject'] = Header(f"【告警】{alert.title}", 'utf-8')
            
            # 邮件正文
            body = alert.to_email_format()
            msg.attach(MIMEText(body, 'plain', 'utf-8'))
            
            # 发送邮件
            if use_ssl:
                with smtplib.SMTP_SSL(smtp_server, smtp_port) as server:
                    server.login(sender_email, sender_password)
                    server.sendmail(sender_email, recipients, msg.as_string())
            else:
                with smtplib.SMTP(smtp_server, smtp_port) as server:
                    server.ehlo()
                    server.starttls()
                    server.login(sender_email, sender_password)
                    server.sendmail(sender_email, recipients, msg.as_string())
            
            self.logger.info(f"邮件已发送至: {recipients}")
            return True
            
        except Exception as e:
            self.logger.error(f"发送邮件失败: {e}")
            return False
    
    def _push_to_dingtalk(self, alert: AlertMessage, config: Dict[str, Any]) -> bool:
        """
        推送到钉钉机器人
        
        Args:
            alert: 告警消息
            config: 钉钉配置
            
        Returns:
            bool: 是否成功
        """
        if not HAS_REQUESTS:
            self.logger.error("requests库未安装，无法推送钉钉告警")
            return False
        
        try:
            webhook_url = config.get('webhook_url', '')
            secret = config.get('secret')
            
            if not webhook_url:
                self.logger.error("钉钉Webhook地址未配置")
                return False
            
            # 计算签名（如果配置了secret）
            timestamp = str(round(time.time() * 1000))
            sign = ""
            
            if secret:
                import hmac
                import hashlib
                import base64
                
                string_to_sign = f"{timestamp}\n{secret}"
                hmac_code = hmac.new(
                    secret.encode('utf-8'),
                    string_to_sign.encode('utf-8'),
                    digestmod=hashlib.sha256
                ).digest()
                sign = base64.b64encode(hmac_code).decode('utf-8')
                
                # 添加签名到URL
                if '?' in webhook_url:
                    webhook_url += f"&timestamp={timestamp}&sign={sign}"
                else:
                    webhook_url += f"?timestamp={timestamp}&sign={sign}"
            
            # 构建消息
            markdown_text = alert.to_markdown_format()
            
            # 钉钉Markdown消息格式
            payload = {
                "msgtype": "markdown",
                "markdown": {
                    "title": f"【告警】{alert.title}",
                    "text": markdown_text
                }
            }
            
            # 发送请求
            response = requests.post(
                webhook_url,
                headers={'Content-Type': 'application/json'},
                data=json.dumps(payload, ensure_ascii=False).encode('utf-8')
            )
            
            result = response.json()
            if result.get('errcode') == 0:
                self.logger.info("钉钉告警已发送")
                return True
            else:
                self.logger.error(f"钉钉告警发送失败: {result}")
                return False
                
        except Exception as e:
            self.logger.error(f"推送钉钉告警失败: {e}")
            return False
    
    def _push_to_wechat(self, alert: AlertMessage, config: Dict[str, Any]) -> bool:
        """
        推送到企业微信机器人
        
        Args:
            alert: 告警消息
            config: 企业微信配置
            
        Returns:
            bool: 是否成功
        """
        if not HAS_REQUESTS:
            self.logger.error("requests库未安装，无法推送企业微信告警")
            return False
        
        try:
            webhook_url = config.get('webhook_url', '')
            
            if not webhook_url:
                self.logger.error("企业微信Webhook地址未配置")
                return False
            
            # 构建消息
            markdown_text = alert.to_markdown_format()
            
            # 企业微信Markdown消息格式
            payload = {
                "msgtype": "markdown",
                "markdown": {
                    "content": markdown_text
                }
            }
            
            # 发送请求
            response = requests.post(
                webhook_url,
                headers={'Content-Type': 'application/json'},
                data=json.dumps(payload, ensure_ascii=False).encode('utf-8')
            )
            
            result = response.json()
            if result.get('errcode') == 0:
                self.logger.info("企业微信告警已发送")
                return True
            else:
                self.logger.error(f"企业微信告警发送失败: {result}")
                return False
                
        except Exception as e:
            self.logger.error(f"推送企业微信告警失败: {e}")
            return False
    
    def _push_to_webhook(self, alert: AlertMessage, config: Dict[str, Any]) -> bool:
        """
        推送到自定义Webhook
        
        Args:
            alert: 告警消息
            config: Webhook配置
            
        Returns:
            bool: 是否成功
        """
        if not HAS_REQUESTS:
            self.logger.error("requests库未安装，无法推送Webhook告警")
            return False
        
        try:
            url = config.get('url', '')
            method = config.get('method', 'POST')
            headers = config.get('headers', {})
            
            if not url:
                self.logger.error("Webhook地址未配置")
                return False
            
            # 构建请求体
            payload = alert.to_dict()
            
            # 发送请求
            if method == 'GET':
                response = requests.get(url, params=payload, headers=headers)
            else:
                response = requests.post(
                    url,
                    headers={'Content-Type': 'application/json', **headers},
                    data=json.dumps(payload, ensure_ascii=False).encode('utf-8')
                )
            
            if response.status_code in (200, 201, 202, 204):
                self.logger.info(f"Webhook告警已发送: {url}")
                return True
            else:
                self.logger.error(f"Webhook告警发送失败，状态码: {response.status_code}")
                return False
                
        except Exception as e:
            self.logger.error(f"推送Webhook告警失败: {e}")
            return False
    
    def push(self, alert: AlertMessage, channels: List[AlertChannel] = None,
             min_severity: AlertLevel = AlertLevel.WARNING) -> bool:
        """
        推送告警
        
        Args:
            alert: 告警消息
            channels: 推送渠道列表（如果为None则使用所有已配置的渠道）
            min_severity: 最低推送级别
            
        Returns:
            bool: 是否至少有一个渠道推送成功
        """
        # 检查严重级别
        if alert.severity.value < min_severity.value:
            self.logger.debug(f"告警级别低于阈值，不推送: {alert.title}")
            return False
        
        # 去重检查
        if self._should_deduplicate(alert):
            return False
        
        # 确定推送渠道
        if channels is None:
            # 使用所有已配置的渠道
            channels = list(self._channel_configs.keys())
        
        success_count = 0
        
        for channel in channels:
            try:
                if channel == AlertChannel.CONSOLE:
                    # 控制台总是可用
                    if self._push_to_console(alert):
                        alert.sent_channels.append(channel.value)
                        success_count += 1
                elif channel in self._channel_configs:
                    config = self._channel_configs[channel]
                    
                    if channel == AlertChannel.EMAIL:
                        if self._push_to_email(alert, config):
                            alert.sent_channels.append(channel.value)
                            success_count += 1
                    elif channel == AlertChannel.DINGTALK:
                        if self._push_to_dingtalk(alert, config):
                            alert.sent_channels.append(channel.value)
                            success_count += 1
                    elif channel == AlertChannel.WECHAT:
                        if self._push_to_wechat(alert, config):
                            alert.sent_channels.append(channel.value)
                            success_count += 1
                    else:
                        # 尝试作为通用Webhook
                        if self._push_to_webhook(alert, config):
                            alert.sent_channels.append(channel.value)
                            success_count += 1
                            
            except Exception as e:
                self.logger.error(f"推送到 {channel.value} 失败: {e}")
        
        # 记录告警历史
        with self._lock:
            self._alert_history.append(alert)
            if len(self._alert_history) > self._max_history_size:
                self._alert_history = self._alert_history[-self._max_history_size:]
        
        return success_count > 0
    
    def push_batch(self, alerts: List[AlertMessage], channels: List[AlertChannel] = None,
                   min_severity: AlertLevel = AlertLevel.WARNING) -> int:
        """
        批量推送告警
        
        Args:
            alerts: 告警消息列表
            channels: 推送渠道列表
            min_severity: 最低推送级别
            
        Returns:
            int: 成功推送的告警数量
        """
        success_count = 0
        
        for alert in alerts:
            if self.push(alert, channels, min_severity):
                success_count += 1
        
        return success_count
    
    def get_alert_history(self, limit: int = 100, 
                          severity: AlertLevel = None) -> List[AlertMessage]:
        """
        获取告警历史
        
        Args:
            limit: 返回数量限制
            severity: 按严重级别过滤（可选）
            
        Returns:
            List[AlertMessage]: 告警历史列表
        """
        with self._lock:
            history = self._alert_history.copy()
        
        # 按时间倒序
        history.reverse()
        
        # 过滤
        if severity:
            history = [a for a in history if a.severity == severity]
        
        # 限制数量
        return history[:limit]
    
    def get_statistics(self, hours: int = 24) -> Dict[str, Any]:
        """
        获取告警统计
        
        Args:
            hours: 统计时间范围（小时）
            
        Returns:
            Dict[str, Any]: 统计信息
        """
        with self._lock:
            history = self._alert_history.copy()
        
        # 过滤时间范围
        cutoff = datetime.now() - timedelta(hours=hours)
        recent_alerts = [a for a in history if a.created_at >= cutoff]
        
        stats = {
            'total_alerts': len(recent_alerts),
            'by_severity': defaultdict(int),
            'by_channel': defaultdict(int),
            'by_hour': defaultdict(int),
            'top_alerts': []
        }
        
        # 统计
        alert_counts = defaultdict(int)
        for alert in recent_alerts:
            # 按严重级别
            stats['by_severity'][alert.severity.name] += 1
            
            # 按渠道
            for channel in alert.sent_channels:
                stats['by_channel'][channel] += 1
            
            # 按小时
            hour_key = alert.created_at.strftime('%Y-%m-%d %H:00')
            stats['by_hour'][hour_key] += 1
            
            # 统计重复告警
            alert_counts[alert.deduplication_key] += 1
        
        # 转换为普通字典
        stats['by_severity'] = dict(stats['by_severity'])
        stats['by_channel'] = dict(stats['by_channel'])
        stats['by_hour'] = dict(sorted(stats['by_hour'].items()))
        
        # 获取top告警
        sorted_alerts = sorted(alert_counts.items(), key=lambda x: x[1], reverse=True)
        stats['top_alerts'] = [
            {'count': count, 'key': key}
            for key, count in sorted_alerts[:10]
        ]
        
        return stats
