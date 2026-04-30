"""
系统配置管理模块
System Configuration Management Module

功能：
- 加载和管理系统配置
- 支持YAML格式配置文件
- 提供配置验证和默认值设置
"""

import os
import yaml
import logging
from typing import Dict, Any, Optional
from dataclasses import dataclass, field, asdict


@dataclass
class LogSourceConfig:
    """日志源配置"""
    path: str
    format: str = "auto"
    encoding: str = "utf-8"
    recursive: bool = True
    file_patterns: list = field(default_factory=lambda: ["*.log", "*.txt"])


@dataclass
class SchedulerConfig:
    """定时任务配置"""
    enabled: bool = True
    interval_seconds: int = 300
    scan_on_startup: bool = True


@dataclass
class AlertConfig:
    """告警配置"""
    enabled: bool = True
    min_level: str = "ERROR"
    deduplication_seconds: int = 60
    channels: list = field(default_factory=list)


@dataclass
class SystemConfig:
    """系统配置"""
    log_sources: list = field(default_factory=list)
    scheduler: SchedulerConfig = field(default_factory=SchedulerConfig)
    alert: AlertConfig = field(default_factory=AlertConfig)
    output_dir: str = "./data/output"
    log_level: str = "INFO"


class ConfigManager:
    """
    系统配置管理器
    
    负责加载、验证和管理系统配置文件，
    提供配置的统一访问接口。
    """
    
    DEFAULT_CONFIG_PATH = "./config/system_config.yaml"
    
    def __init__(self, config_path: Optional[str] = None):
        """
        初始化配置管理器
        
        Args:
            config_path: 配置文件路径，默认为 DEFAULT_CONFIG_PATH
        """
        self.config_path = config_path or self.DEFAULT_CONFIG_PATH
        self.config: SystemConfig = SystemConfig()
        self.logger = logging.getLogger(__name__)
        
        # 加载配置
        self._load_config()
    
    def _load_config(self) -> None:
        """
        加载配置文件
        
        如果配置文件不存在，使用默认配置
        """
        if os.path.exists(self.config_path):
            try:
                with open(self.config_path, 'r', encoding='utf-8') as f:
                    config_data = yaml.safe_load(f)
                self.config = self._parse_config(config_data)
                self.logger.info(f"配置文件已加载: {self.config_path}")
            except Exception as e:
                self.logger.error(f"加载配置文件失败: {e}，使用默认配置")
                self.config = SystemConfig()
        else:
            self.logger.warning(f"配置文件不存在: {self.config_path}，使用默认配置")
            # 创建默认配置文件
            self._create_default_config()
    
    def _parse_config(self, config_data: Dict[str, Any]) -> SystemConfig:
        """
        解析配置数据
        
        Args:
            config_data: 从YAML文件读取的配置字典
            
        Returns:
            SystemConfig: 解析后的系统配置对象
        """
        system_config = SystemConfig()
        
        # 解析日志源配置
        if "log_sources" in config_data:
            for source in config_data["log_sources"]:
                log_source = LogSourceConfig(
                    path=source.get("path", ""),
                    format=source.get("format", "auto"),
                    encoding=source.get("encoding", "utf-8"),
                    recursive=source.get("recursive", True),
                    file_patterns=source.get("file_patterns", ["*.log", "*.txt"])
                )
                system_config.log_sources.append(log_source)
        
        # 解析定时任务配置
        if "scheduler" in config_data:
            scheduler = config_data["scheduler"]
            system_config.scheduler = SchedulerConfig(
                enabled=scheduler.get("enabled", True),
                interval_seconds=scheduler.get("interval_seconds", 300),
                scan_on_startup=scheduler.get("scan_on_startup", True)
            )
        
        # 解析告警配置
        if "alert" in config_data:
            alert = config_data["alert"]
            system_config.alert = AlertConfig(
                enabled=alert.get("enabled", True),
                min_level=alert.get("min_level", "ERROR"),
                deduplication_seconds=alert.get("deduplication_seconds", 60),
                channels=alert.get("channels", [])
            )
        
        # 解析其他系统配置
        system_config.output_dir = config_data.get("output_dir", "./data/output")
        system_config.log_level = config_data.get("log_level", "INFO")
        
        return system_config
    
    def _create_default_config(self) -> None:
        """
        创建默认配置文件
        """
        # 确保目录存在
        os.makedirs(os.path.dirname(self.config_path), exist_ok=True)
        
        # 默认配置数据
        default_config = {
            "log_sources": [
                {
                    "path": "./data/logs",
                    "format": "auto",
                    "encoding": "utf-8",
                    "recursive": True,
                    "file_patterns": ["*.log", "*.txt"]
                }
            ],
            "scheduler": {
                "enabled": True,
                "interval_seconds": 300,
                "scan_on_startup": True
            },
            "alert": {
                "enabled": True,
                "min_level": "ERROR",
                "deduplication_seconds": 60,
                "channels": []
            },
            "output_dir": "./data/output",
            "log_level": "INFO"
        }
        
        try:
            with open(self.config_path, 'w', encoding='utf-8') as f:
                yaml.dump(default_config, f, default_flow_style=False, allow_unicode=True)
            self.logger.info(f"默认配置文件已创建: {self.config_path}")
        except Exception as e:
            self.logger.error(f"创建默认配置文件失败: {e}")
    
    def get_config(self) -> SystemConfig:
        """
        获取系统配置
        
        Returns:
            SystemConfig: 系统配置对象
        """
        return self.config
    
    def get_log_sources(self) -> list:
        """
        获取日志源配置列表
        
        Returns:
            list: LogSourceConfig对象列表
        """
        return self.config.log_sources
    
    def get_scheduler_config(self) -> SchedulerConfig:
        """
        获取定时任务配置
        
        Returns:
            SchedulerConfig: 定时任务配置对象
        """
        return self.config.scheduler
    
    def get_alert_config(self) -> AlertConfig:
        """
        获取告警配置
        
        Returns:
            AlertConfig: 告警配置对象
        """
        return self.config.alert
    
    def update_config(self, key: str, value: Any) -> bool:
        """
        更新配置项
        
        Args:
            key: 配置项键名（支持点分隔，如 "scheduler.interval_seconds"）
            value: 新的配置值
            
        Returns:
            bool: 是否更新成功
        """
        try:
            keys = key.split('.')
            current = self.config
            
            for k in keys[:-1]:
                if hasattr(current, k):
                    current = getattr(current, k)
                else:
                    self.logger.error(f"配置项不存在: {key}")
                    return False
            
            last_key = keys[-1]
            if hasattr(current, last_key):
                setattr(current, last_key, value)
                self.logger.info(f"配置项已更新: {key} = {value}")
                return True
            else:
                self.logger.error(f"配置项不存在: {key}")
                return False
        except Exception as e:
            self.logger.error(f"更新配置失败: {e}")
            return False
    
    def save_config(self) -> bool:
        """
        保存当前配置到文件
        
        Returns:
            bool: 是否保存成功
        """
        try:
            # 转换配置对象为字典
            config_dict = {
                "log_sources": [asdict(source) for source in self.config.log_sources],
                "scheduler": asdict(self.config.scheduler),
                "alert": asdict(self.config.alert),
                "output_dir": self.config.output_dir,
                "log_level": self.config.log_level
            }
            
            # 确保目录存在
            os.makedirs(os.path.dirname(self.config_path), exist_ok=True)
            
            with open(self.config_path, 'w', encoding='utf-8') as f:
                yaml.dump(config_dict, f, default_flow_style=False, allow_unicode=True)
            
            self.logger.info(f"配置文件已保存: {self.config_path}")
            return True
        except Exception as e:
            self.logger.error(f"保存配置文件失败: {e}")
            return False
