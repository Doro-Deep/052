"""
规则配置管理模块
Rule Configuration Management Module

功能：
- 加载和管理关键词匹配规则
- 支持自定义规则的增删改查
- 规则优先级管理
"""

import os
import yaml
import logging
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, field, asdict
from enum import Enum


class RuleType(Enum):
    """规则类型枚举"""
    KEYWORD = "keyword"  # 关键词匹配
    REGEX = "regex"      # 正则表达式匹配
    LEVEL = "level"      # 日志级别匹配
    ANOMALY = "anomaly"  # 异常模式匹配


class AlertLevel(Enum):
    """告警级别枚举"""
    DEBUG = 0
    INFO = 1
    WARNING = 2
    ERROR = 3
    CRITICAL = 4


@dataclass
class Rule:
    """规则配置数据类"""
    id: str
    name: str
    type: RuleType
    pattern: str
    severity: AlertLevel
    description: str = ""
    enabled: bool = True
    priority: int = 0
    tags: list = field(default_factory=list)
    created_at: str = ""
    updated_at: str = ""


class RuleManager:
    """
    规则管理器
    
    负责加载、验证和管理关键词匹配规则，
    提供规则的统一访问和管理接口。
    """
    
    DEFAULT_RULES_PATH = "./config/rules.yaml"
    
    def __init__(self, rules_path: Optional[str] = None):
        """
        初始化规则管理器
        
        Args:
            rules_path: 规则配置文件路径，默认为 DEFAULT_RULES_PATH
        """
        self.rules_path = rules_path or self.DEFAULT_RULES_PATH
        self.rules: List[Rule] = []
        self.logger = logging.getLogger(__name__)
        
        # 加载规则
        self._load_rules()
    
    def _load_rules(self) -> None:
        """
        加载规则配置文件
        
        如果配置文件不存在，创建默认规则
        """
        if os.path.exists(self.rules_path):
            try:
                with open(self.rules_path, 'r', encoding='utf-8') as f:
                    rules_data = yaml.safe_load(f)
                self.rules = self._parse_rules(rules_data)
                self.logger.info(f"规则配置文件已加载: {self.rules_path}，共 {len(self.rules)} 条规则")
            except Exception as e:
                self.logger.error(f"加载规则配置文件失败: {e}，使用默认规则")
                self._create_default_rules()
        else:
            self.logger.warning(f"规则配置文件不存在: {self.rules_path}，创建默认规则")
            self._create_default_rules()
    
    def _parse_rules(self, rules_data: List[Dict[str, Any]]) -> List[Rule]:
        """
        解析规则数据
        
        Args:
            rules_data: 从YAML文件读取的规则列表
            
        Returns:
            List[Rule]: 解析后的规则对象列表
        """
        parsed_rules = []
        
        if not rules_data:
            return parsed_rules
        
        for rule_data in rules_data:
            try:
                # 解析规则类型
                rule_type = RuleType(rule_data.get("type", "keyword"))
                
                # 解析告警级别
                severity = AlertLevel[rule_data.get("severity", "WARNING")]
                
                # 创建规则对象
                rule = Rule(
                    id=rule_data.get("id", ""),
                    name=rule_data.get("name", ""),
                    type=rule_type,
                    pattern=rule_data.get("pattern", ""),
                    severity=severity,
                    description=rule_data.get("description", ""),
                    enabled=rule_data.get("enabled", True),
                    priority=rule_data.get("priority", 0),
                    tags=rule_data.get("tags", []),
                    created_at=rule_data.get("created_at", ""),
                    updated_at=rule_data.get("updated_at", "")
                )
                
                parsed_rules.append(rule)
            except Exception as e:
                self.logger.error(f"解析规则失败: {rule_data.get('name', '未知规则')}，错误: {e}")
        
        # 按优先级排序（优先级高的在前）
        parsed_rules.sort(key=lambda x: x.priority, reverse=True)
        
        return parsed_rules
    
    def _create_default_rules(self) -> None:
        """
        创建默认规则配置
        """
        # 确保目录存在
        os.makedirs(os.path.dirname(self.rules_path), exist_ok=True)
        
        # 默认规则列表
        default_rules = [
            {
                "id": "RULE-001",
                "name": "错误日志匹配",
                "type": "keyword",
                "pattern": "ERROR",
                "severity": "ERROR",
                "description": "匹配包含ERROR的日志",
                "enabled": True,
                "priority": 10,
                "tags": ["error", "level"]
            },
            {
                "id": "RULE-002",
                "name": "警告日志匹配",
                "type": "keyword",
                "pattern": "WARNING",
                "severity": "WARNING",
                "description": "匹配包含WARNING的日志",
                "enabled": True,
                "priority": 5,
                "tags": ["warning", "level"]
            },
            {
                "id": "RULE-003",
                "name": "异常匹配",
                "type": "keyword",
                "pattern": "Exception",
                "severity": "ERROR",
                "description": "匹配包含Exception的日志",
                "enabled": True,
                "priority": 15,
                "tags": ["exception", "error"]
            },
            {
                "id": "RULE-004",
                "name": "数据库连接错误",
                "type": "keyword",
                "pattern": "database connection",
                "severity": "CRITICAL",
                "description": "匹配数据库连接相关错误",
                "enabled": True,
                "priority": 20,
                "tags": ["database", "critical"]
            },
            {
                "id": "RULE-005",
                "name": "内存溢出",
                "type": "keyword",
                "pattern": "OutOfMemory",
                "severity": "CRITICAL",
                "description": "匹配内存溢出错误",
                "enabled": True,
                "priority": 25,
                "tags": ["memory", "critical"]
            },
            {
                "id": "RULE-006",
                "name": "空指针异常",
                "type": "keyword",
                "pattern": "NullPointerException",
                "severity": "ERROR",
                "description": "匹配空指针异常",
                "enabled": True,
                "priority": 15,
                "tags": ["exception", "java"]
            },
            {
                "id": "RULE-007",
                "name": "超时错误",
                "type": "keyword",
                "pattern": "Timeout",
                "severity": "WARNING",
                "description": "匹配超时错误",
                "enabled": True,
                "priority": 8,
                "tags": ["timeout", "network"]
            },
            {
                "id": "RULE-008",
                "name": "SQL错误",
                "type": "regex",
                "pattern": "SQL.*Exception|SQLException",
                "severity": "ERROR",
                "description": "匹配SQL相关错误",
                "enabled": True,
                "priority": 18,
                "tags": ["sql", "database"]
            }
        ]
        
        try:
            with open(self.rules_path, 'w', encoding='utf-8') as f:
                yaml.dump(default_rules, f, default_flow_style=False, allow_unicode=True)
            
            # 重新加载规则
            self.rules = self._parse_rules(default_rules)
            self.logger.info(f"默认规则配置文件已创建: {self.rules_path}")
        except Exception as e:
            self.logger.error(f"创建默认规则配置文件失败: {e}")
    
    def get_all_rules(self) -> List[Rule]:
        """
        获取所有规则
        
        Returns:
            List[Rule]: 所有规则对象列表
        """
        return self.rules
    
    def get_enabled_rules(self) -> List[Rule]:
        """
        获取所有启用的规则
        
        Returns:
            List[Rule]: 启用的规则对象列表
        """
        return [rule for rule in self.rules if rule.enabled]
    
    def get_rule_by_id(self, rule_id: str) -> Optional[Rule]:
        """
        根据ID获取规则
        
        Args:
            rule_id: 规则ID
            
        Returns:
            Optional[Rule]: 规则对象，如果不存在则返回None
        """
        for rule in self.rules:
            if rule.id == rule_id:
                return rule
        return None
    
    def get_rules_by_tag(self, tag: str) -> List[Rule]:
        """
        根据标签获取规则
        
        Args:
            tag: 标签名称
            
        Returns:
            List[Rule]: 包含该标签的规则列表
        """
        return [rule for rule in self.rules if tag in rule.tags]
    
    def get_rules_by_severity(self, severity: AlertLevel) -> List[Rule]:
        """
        根据告警级别获取规则
        
        Args:
            severity: 告警级别
            
        Returns:
            List[Rule]: 该级别及以上的规则列表
        """
        return [rule for rule in self.rules if rule.severity.value >= severity.value]
    
    def add_rule(self, rule: Rule) -> bool:
        """
        添加新规则
        
        Args:
            rule: 规则对象
            
        Returns:
            bool: 是否添加成功
        """
        # 检查规则ID是否已存在
        if self.get_rule_by_id(rule.id):
            self.logger.error(f"规则ID已存在: {rule.id}")
            return False
        
        self.rules.append(rule)
        # 重新按优先级排序
        self.rules.sort(key=lambda x: x.priority, reverse=True)
        
        self.logger.info(f"规则已添加: {rule.name} ({rule.id})")
        return self.save_rules()
    
    def update_rule(self, rule_id: str, updates: Dict[str, Any]) -> bool:
        """
        更新规则
        
        Args:
            rule_id: 规则ID
            updates: 更新的键值对
            
        Returns:
            bool: 是否更新成功
        """
        rule = self.get_rule_by_id(rule_id)
        if not rule:
            self.logger.error(f"规则不存在: {rule_id}")
            return False
        
        for key, value in updates.items():
            if hasattr(rule, key):
                # 特殊处理枚举类型
                if key == "type" and isinstance(value, str):
                    value = RuleType(value)
                elif key == "severity" and isinstance(value, str):
                    value = AlertLevel[value]
                setattr(rule, key, value)
        
        # 重新按优先级排序
        self.rules.sort(key=lambda x: x.priority, reverse=True)
        
        self.logger.info(f"规则已更新: {rule.name} ({rule.id})")
        return self.save_rules()
    
    def delete_rule(self, rule_id: str) -> bool:
        """
        删除规则
        
        Args:
            rule_id: 规则ID
            
        Returns:
            bool: 是否删除成功
        """
        rule = self.get_rule_by_id(rule_id)
        if not rule:
            self.logger.error(f"规则不存在: {rule_id}")
            return False
        
        self.rules.remove(rule)
        self.logger.info(f"规则已删除: {rule.name} ({rule.id})")
        return self.save_rules()
    
    def toggle_rule(self, rule_id: str) -> bool:
        """
        切换规则的启用/禁用状态
        
        Args:
            rule_id: 规则ID
            
        Returns:
            bool: 是否切换成功
        """
        rule = self.get_rule_by_id(rule_id)
        if not rule:
            self.logger.error(f"规则不存在: {rule_id}")
            return False
        
        rule.enabled = not rule.enabled
        status = "启用" if rule.enabled else "禁用"
        self.logger.info(f"规则已{status}: {rule.name} ({rule.id})")
        return self.save_rules()
    
    def save_rules(self) -> bool:
        """
        保存当前规则到文件
        
        Returns:
            bool: 是否保存成功
        """
        try:
            # 转换规则对象为字典
            rules_dict = []
            for rule in self.rules:
                rule_dict = asdict(rule)
                # 转换枚举为字符串
                rule_dict["type"] = rule.type.value
                rule_dict["severity"] = rule.severity.name
                rules_dict.append(rule_dict)
            
            # 确保目录存在
            os.makedirs(os.path.dirname(self.rules_path), exist_ok=True)
            
            with open(self.rules_path, 'w', encoding='utf-8') as f:
                yaml.dump(rules_dict, f, default_flow_style=False, allow_unicode=True)
            
            self.logger.info(f"规则配置文件已保存: {self.rules_path}")
            return True
        except Exception as e:
            self.logger.error(f"保存规则配置文件失败: {e}")
            return False
