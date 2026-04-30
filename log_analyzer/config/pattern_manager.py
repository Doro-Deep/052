"""
异常模式配置管理模块
Anomaly Pattern Configuration Management Module

功能：
- 从配置文件加载异常模式
- 支持动态添加/修改/删除模式
- 模式热重载
"""

import os
import re
import yaml
import logging
from typing import Dict, Any, List, Optional, Callable, Pattern
from dataclasses import dataclass, field, asdict
from enum import Enum
from datetime import datetime

from ..constants import AnomalyPatternType, AnomalyType, AnomalySeverity, DEFAULT_ANOMALY_PATTERNS


@dataclass
class AnomalyPattern:
    """
    异常模式数据类
    """
    id: str
    name: str
    pattern: str
    anomaly_type: AnomalyType
    pattern_type: AnomalyPatternType
    enabled: bool = True
    confidence: float = 0.8
    language: str = ""
    description: str = ""
    tags: List[str] = field(default_factory=list)
    priority: int = 0
    created_at: str = ""
    updated_at: str = ""
    
    # 编译后的正则表达式（运行时使用）
    _compiled_pattern: Optional[Pattern] = None
    
    def compile(self) -> bool:
        """
        编译正则表达式
        
        Returns:
            bool: 是否编译成功
        """
        try:
            self._compiled_pattern = re.compile(self.pattern, re.IGNORECASE)
            return True
        except re.error as e:
            logging.error(f"模式编译失败: {self.id} - {e}")
            return False
    
    def get_compiled(self) -> Optional[Pattern]:
        """
        获取编译后的正则表达式
        
        Returns:
            Optional[Pattern]: 编译后的正则表达式
        """
        if self._compiled_pattern is None:
            self.compile()
        return self._compiled_pattern
    
    def match(self, text: str) -> Optional['PatternMatchResult']:
        """
        匹配文本
        
        Args:
            text: 要匹配的文本
            
        Returns:
            Optional[PatternMatchResult]: 匹配结果，未匹配返回None
        """
        compiled = self.get_compiled()
        if compiled is None:
            return None
        
        match = compiled.search(text)
        if match:
            return PatternMatchResult(
                pattern=self,
                matched_text=match.group(0),
                capture_groups=list(match.groups()) if match.groups() else [],
                start=match.start(),
                end=match.end()
            )
        
        return None


@dataclass
class PatternMatchResult:
    """
    模式匹配结果
    """
    pattern: AnomalyPattern
    matched_text: str
    capture_groups: List[str] = field(default_factory=list)
    start: int = 0
    end: int = 0


class PatternManager:
    """
    异常模式管理器
    
    负责从配置文件加载异常模式，
    支持动态管理和热重载。
    """
    
    DEFAULT_PATTERNS_PATH = "./config/anomaly_patterns.yaml"
    
    def __init__(self, patterns_path: str = None):
        """
        初始化模式管理器
        
        Args:
            patterns_path: 模式配置文件路径
        """
        self.logger = logging.getLogger(__name__)
        self.patterns_path = patterns_path or self.DEFAULT_PATTERNS_PATH
        self.patterns: Dict[str, AnomalyPattern] = {}
        self.patterns_by_type: Dict[AnomalyPatternType, List[AnomalyPattern]] = defaultdict(list)
        self._last_load_time: Optional[datetime] = None
        self._reload_callbacks: List[Callable] = []
        
        # 加载模式
        self._load_patterns()
    
    def _load_patterns(self) -> None:
        """
        从配置文件加载模式
        
        如果配置文件不存在，创建默认配置
        """
        self.patterns.clear()
        self.patterns_by_type.clear()
        
        if os.path.exists(self.patterns_path):
            try:
                with open(self.patterns_path, 'r', encoding='utf-8') as f:
                    patterns_data = yaml.safe_load(f)
                
                if patterns_data:
                    self._parse_patterns(patterns_data)
                
                self._last_load_time = datetime.now()
                self.logger.info(f"模式配置文件已加载: {self.patterns_path}，共 {len(self.patterns)} 个模式")
                return
                
            except Exception as e:
                self.logger.error(f"加载模式配置文件失败: {e}，使用默认模式")
        
        # 创建默认配置
        self.logger.warning(f"模式配置文件不存在或加载失败: {self.patterns_path}，使用默认模式")
        self._create_default_patterns()
    
    def _parse_patterns(self, patterns_data: Dict[str, Any]) -> None:
        """
        解析模式数据
        
        Args:
            patterns_data: 从配置文件读取的模式数据
        """
        pattern_counter = 1
        
        for pattern_type_str, pattern_list in patterns_data.items():
            try:
                pattern_type = AnomalyPatternType(pattern_type_str)
            except ValueError:
                self.logger.warning(f"未知的模式类型: {pattern_type_str}，跳过")
                continue
            
            if not isinstance(pattern_list, list):
                self.logger.warning(f"模式类型 {pattern_type_str} 的数据格式不正确，期望列表")
                continue
            
            for pattern_data in pattern_list:
                try:
                    # 解析异常类型
                    anomaly_type_str = pattern_data.get('anomaly_type', 'error')
                    try:
                        anomaly_type = AnomalyType(anomaly_type_str)
                    except ValueError:
                        anomaly_type = AnomalyType.ERROR
                    
                    # 创建模式对象
                    pattern = AnomalyPattern(
                        id=pattern_data.get('id', f"PATTERN_{pattern_counter:04d}"),
                        name=pattern_data.get('name', f"未命名模式 {pattern_counter}"),
                        pattern=pattern_data.get('pattern', ''),
                        anomaly_type=anomaly_type,
                        pattern_type=pattern_type,
                        enabled=pattern_data.get('enabled', True),
                        confidence=pattern_data.get('confidence', 0.8),
                        language=pattern_data.get('language', ''),
                        description=pattern_data.get('description', ''),
                        tags=pattern_data.get('tags', []),
                        priority=pattern_data.get('priority', 0),
                        created_at=pattern_data.get('created_at', ''),
                        updated_at=pattern_data.get('updated_at', '')
                    )
                    
                    # 编译模式
                    if pattern.enabled:
                        if pattern.compile():
                            self.patterns[pattern.id] = pattern
                            self.patterns_by_type[pattern_type].append(pattern)
                        else:
                            self.logger.warning(f"模式编译失败，已禁用: {pattern.id}")
                    else:
                        self.patterns[pattern.id] = pattern
                    
                    pattern_counter += 1
                    
                except Exception as e:
                    self.logger.error(f"解析模式失败: {e}")
        
        # 按优先级排序
        for pattern_type in self.patterns_by_type:
            self.patterns_by_type[pattern_type].sort(key=lambda x: x.priority, reverse=True)
    
    def _create_default_patterns(self) -> None:
        """
        创建默认模式配置
        """
        # 确保目录存在
        os.makedirs(os.path.dirname(self.patterns_path) or '.', exist_ok=True)
        
        try:
            # 保存默认模式到文件
            with open(self.patterns_path, 'w', encoding='utf-8') as f:
                yaml.dump(DEFAULT_ANOMALY_PATTERNS, f, default_flow_style=False, allow_unicode=True)
            
            # 重新加载
            self._load_patterns()
            
        except Exception as e:
            self.logger.error(f"创建默认模式配置文件失败: {e}")
            
            # 直接从默认常量加载
            self.logger.info("直接从默认常量加载模式...")
            self._parse_patterns(DEFAULT_ANOMALY_PATTERNS)
    
    def get_all_patterns(self) -> List[AnomalyPattern]:
        """
        获取所有模式
        
        Returns:
            List[AnomalyPattern]: 所有模式列表
        """
        return list(self.patterns.values())
    
    def get_enabled_patterns(self) -> List[AnomalyPattern]:
        """
        获取所有启用的模式
        
        Returns:
            List[AnomalyPattern]: 启用的模式列表
        """
        return [p for p in self.patterns.values() if p.enabled]
    
    def get_patterns_by_type(self, pattern_type: AnomalyPatternType) -> List[AnomalyPattern]:
        """
        按类型获取模式
        
        Args:
            pattern_type: 模式类型
            
        Returns:
            List[AnomalyPattern]: 该类型的模式列表
        """
        return self.patterns_by_type.get(pattern_type, [])
    
    def get_pattern_by_id(self, pattern_id: str) -> Optional[AnomalyPattern]:
        """
        按ID获取模式
        
        Args:
            pattern_id: 模式ID
            
        Returns:
            Optional[AnomalyPattern]: 模式对象，不存在返回None
        """
        return self.patterns.get(pattern_id)
    
    def add_pattern(self, pattern: AnomalyPattern) -> bool:
        """
        添加新模式
        
        Args:
            pattern: 模式对象
            
        Returns:
            bool: 是否添加成功
        """
        if pattern.id in self.patterns:
            self.logger.error(f"模式ID已存在: {pattern.id}")
            return False
        
        # 编译模式
        if pattern.enabled and not pattern.compile():
            self.logger.error(f"模式编译失败: {pattern.id}")
            return False
        
        # 添加到集合
        self.patterns[pattern.id] = pattern
        if pattern.enabled:
            self.patterns_by_type[pattern.pattern_type].append(pattern)
            # 重新排序
            self.patterns_by_type[pattern.pattern_type].sort(key=lambda x: x.priority, reverse=True)
        
        self.logger.info(f"模式已添加: {pattern.name} ({pattern.id})")
        
        # 保存到文件
        return self.save_patterns()
    
    def update_pattern(self, pattern_id: str, updates: Dict[str, Any]) -> bool:
        """
        更新模式
        
        Args:
            pattern_id: 模式ID
            updates: 更新的键值对
            
        Returns:
            bool: 是否更新成功
        """
        pattern = self.patterns.get(pattern_id)
        if not pattern:
            self.logger.error(f"模式不存在: {pattern_id}")
            return False
        
        # 记录旧的状态
        old_enabled = pattern.enabled
        old_type = pattern.pattern_type
        
        # 更新字段
        for key, value in updates.items():
            if hasattr(pattern, key):
                # 特殊处理枚举类型
                if key == 'anomaly_type' and isinstance(value, str):
                    try:
                        value = AnomalyType(value)
                    except ValueError:
                        pass
                elif key == 'pattern_type' and isinstance(value, str):
                    try:
                        value = AnomalyPatternType(value)
                    except ValueError:
                        pass
                
                setattr(pattern, key, value)
        
        # 处理启用状态变化
        if pattern.enabled != old_enabled:
            if pattern.enabled:
                # 启用模式
                if pattern.compile():
                    self.patterns_by_type[pattern.pattern_type].append(pattern)
                else:
                    self.logger.error(f"模式编译失败，无法启用: {pattern.id}")
                    pattern.enabled = False
            else:
                # 禁用模式
                if pattern.pattern_type in self.patterns_by_type:
                    self.patterns_by_type[pattern.pattern_type] = [
                        p for p in self.patterns_by_type[pattern.pattern_type]
                        if p.id != pattern_id
                    ]
        
        # 处理类型变化
        elif pattern.pattern_type != old_type and pattern.enabled:
            # 从旧类型移除
            if old_type in self.patterns_by_type:
                self.patterns_by_type[old_type] = [
                    p for p in self.patterns_by_type[old_type]
                    if p.id != pattern_id
                ]
            # 添加到新类型
            if pattern.compile():
                self.patterns_by_type[pattern.pattern_type].append(pattern)
        
        # 重新排序
        for pt in self.patterns_by_type:
            self.patterns_by_type[pt].sort(key=lambda x: x.priority, reverse=True)
        
        self.logger.info(f"模式已更新: {pattern.name} ({pattern.id})")
        return self.save_patterns()
    
    def delete_pattern(self, pattern_id: str) -> bool:
        """
        删除模式
        
        Args:
            pattern_id: 模式ID
            
        Returns:
            bool: 是否删除成功
        """
        pattern = self.patterns.get(pattern_id)
        if not pattern:
            self.logger.error(f"模式不存在: {pattern_id}")
            return False
        
        # 从类型集合移除
        if pattern.pattern_type in self.patterns_by_type:
            self.patterns_by_type[pattern.pattern_type] = [
                p for p in self.patterns_by_type[pattern.pattern_type]
                if p.id != pattern_id
            ]
        
        # 从主集合移除
        del self.patterns[pattern_id]
        
        self.logger.info(f"模式已删除: {pattern.name} ({pattern_id})")
        return self.save_patterns()
    
    def match_text(self, text: str, 
                   pattern_types: List[AnomalyPatternType] = None) -> List[PatternMatchResult]:
        """
        使用所有模式匹配文本
        
        Args:
            text: 要匹配的文本
            pattern_types: 要使用的模式类型列表（None表示使用所有类型）
            
        Returns:
            List[PatternMatchResult]: 匹配结果列表
        """
        results = []
        
        # 确定要使用的模式类型
        types_to_use = pattern_types or list(self.patterns_by_type.keys())
        
        for pattern_type in types_to_use:
            patterns = self.patterns_by_type.get(pattern_type, [])
            for pattern in patterns:
                if not pattern.enabled:
                    continue
                
                match_result = pattern.match(text)
                if match_result:
                    results.append(match_result)
        
        # 按置信度和优先级排序
        results.sort(key=lambda x: (x.pattern.confidence, x.pattern.priority), reverse=True)
        
        return results
    
    def register_reload_callback(self, callback: Callable) -> None:
        """
        注册重载回调函数
        
        Args:
            callback: 回调函数
        """
        self._reload_callbacks.append(callback)
    
    def reload(self) -> bool:
        """
        热重载模式配置
        
        Returns:
            bool: 是否重载成功
        """
        self.logger.info("开始热重载模式配置...")
        
        try:
            self._load_patterns()
            
            # 调用回调函数
            for callback in self._reload_callbacks:
                try:
                    callback()
                except Exception as e:
                    self.logger.error(f"调用重载回调函数失败: {e}")
            
            self.logger.info("模式配置热重载完成")
            return True
            
        except Exception as e:
            self.logger.error(f"热重载模式配置失败: {e}")
            return False
    
    def save_patterns(self) -> bool:
        """
        保存当前模式到配置文件
        
        Returns:
            bool: 是否保存成功
        """
        try:
            # 按类型分组
            patterns_by_type = defaultdict(list)
            for pattern in self.patterns.values():
                pattern_dict = {
                    'id': pattern.id,
                    'name': pattern.name,
                    'pattern': pattern.pattern,
                    'anomaly_type': pattern.anomaly_type.value,
                    'enabled': pattern.enabled,
                    'confidence': pattern.confidence,
                    'priority': pattern.priority,
                }
                
                if pattern.language:
                    pattern_dict['language'] = pattern.language
                if pattern.description:
                    pattern_dict['description'] = pattern.description
                if pattern.tags:
                    pattern_dict['tags'] = pattern.tags
                
                patterns_by_type[pattern.pattern_type.value].append(pattern_dict)
            
            # 确保目录存在
            os.makedirs(os.path.dirname(self.patterns_path) or '.', exist_ok=True)
            
            # 保存到文件
            with open(self.patterns_path, 'w', encoding='utf-8') as f:
                yaml.dump(dict(patterns_by_type), f, default_flow_style=False, allow_unicode=True)
            
            self._last_load_time = datetime.now()
            self.logger.info(f"模式配置已保存到: {self.patterns_path}")
            return True
            
        except Exception as e:
            self.logger.error(f"保存模式配置失败: {e}")
            return False


# 向后兼容：提供默认模式列表供老代码使用
def get_default_pattern_tuples() -> Dict[str, List[tuple]]:
    """
    获取默认模式（以元组形式，用于向后兼容）
    
    Returns:
        Dict[str, List[tuple]]: 模式字典
    """
    result = {}
    
    for pattern_type_str, pattern_list in DEFAULT_ANOMALY_PATTERNS.items():
        tuples = []
        for pattern_data in pattern_list:
            pattern = pattern_data.get('pattern', '')
            anomaly_type_str = pattern_data.get('anomaly_type', 'error')
            try:
                anomaly_type = AnomalyType(anomaly_type_str)
            except ValueError:
                anomaly_type = AnomalyType.ERROR
            
            # 添加额外参数（如language）
            extra = {}
            if 'language' in pattern_data:
                extra['language'] = pattern_data['language']
            
            if extra:
                tuples.append((pattern, anomaly_type, extra))
            else:
                tuples.append((pattern, anomaly_type))
        
        result[pattern_type_str] = tuples
    
    return result
