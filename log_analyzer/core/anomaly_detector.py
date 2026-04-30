"""
异常自动识别模块
Anomaly Detector Module

功能：
- 自动识别程序异常与报错
- 识别常见的异常模式（Java、Python、.NET等）
- 识别堆栈跟踪信息
- 识别错误码和错误信息
- 提供异常严重程度评估

重构说明：
- 异常模式从硬编码移至配置文件 (config/anomaly_patterns.yaml)
- 使用 PatternManager 动态加载和管理模式
- 支持模式热重载
"""

import re
import logging
from typing import Dict, Any, List, Optional, Tuple
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime
from collections import defaultdict

from .log_reader import LogEntry
from .log_classifier import ClassificationResult
from ..config.pattern_manager import (
    PatternManager, 
    AnomalyPattern, 
    PatternMatchResult
)
from ..constants import LogLevel, LOG_LEVEL_VALUES, AnomalyType, AnomalySeverity


@dataclass
class StackFrame:
    """堆栈帧数据类"""
    class_name: str = ""
    method_name: str = ""
    file_name: str = ""
    line_number: int = 0
    module: str = ""
    raw_frame: str = ""


@dataclass
class AnomalyInfo:
    """异常信息数据类"""
    log_entry: LogEntry
    anomaly_type: AnomalyType
    severity: AnomalySeverity
    message: str = ""
    exception_name: str = ""
    error_code: str = ""
    stack_trace: List[StackFrame] = field(default_factory=list)
    raw_stack_trace: List[str] = field(default_factory=list)
    detected_patterns: List[str] = field(default_factory=list)
    confidence: float = 0.0
    detection_time: datetime = None
    related_logs: List[LogEntry] = field(default_factory=list)
    matched_patterns: List[AnomalyPattern] = field(default_factory=list)
    
    def __post_init__(self):
        if self.detection_time is None:
            self.detection_time = datetime.now()
    
    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        return {
            'log_file': self.log_entry.source_file,
            'line_number': self.log_entry.line_number,
            'timestamp': self.log_entry.timestamp.isoformat() if self.log_entry.timestamp else None,
            'anomaly_type': self.anomaly_type.value,
            'severity': self.severity.name,
            'severity_value': self.severity.value,
            'message': self.message,
            'exception_name': self.exception_name,
            'error_code': self.error_code,
            'stack_trace_lines': len(self.stack_trace),
            'confidence': self.confidence,
            'detection_time': self.detection_time.isoformat(),
            'matched_patterns': [p.id for p in self.matched_patterns]
        }


class AnomalyDetector:
    """
    异常检测器
    
    负责自动识别日志中的异常和错误，
    支持多种编程语言的异常模式识别。
    
    重构后：
    - 使用 PatternManager 从配置文件加载异常模式
    - 支持模式的动态添加、修改和热重载
    - 不再硬编码模式定义
    """
    
    # 堆栈跟踪帧解析模式（仍保留硬编码，因为这是结构解析而非模式匹配）
    STACK_TRACE_FRAME_PATTERNS = [
        # Java堆栈帧
        (re.compile(r'\s*at\s+([a-zA-Z0-9_.$]+)\.([a-zA-Z0-9_$<>]+)\(([^:]*):?(\d*)\)'), 'java'),
        # Python堆栈帧
        (re.compile(r'\s*File\s+"([^"]+)",\s+line\s+(\d+),?\s+in\s+([a-zA-Z0-9_]+)'), 'python'),
        # .NET堆栈帧
        (re.compile(r'\s*at\s+([a-zA-Z0-9_.]+)\.([a-zA-Z0-9_]+)\(([^)]*)\)'), 'dotnet'),
        # C/C++堆栈帧
        (re.compile(r'\s*#\d+\s+0x[0-9a-fA-F]+\s+in\s+([a-zA-Z0-9_]+)'), 'cpp'),
    ]
    
    def __init__(self, pattern_manager: PatternManager = None, patterns_path: str = None):
        """
        初始化异常检测器
        
        Args:
            pattern_manager: 模式管理器实例（可选）
            patterns_path: 模式配置文件路径（可选，用于创建新的PatternManager）
        """
        self.logger = logging.getLogger(__name__)
        
        # 初始化模式管理器
        if pattern_manager:
            self.pattern_manager = pattern_manager
        else:
            self.pattern_manager = PatternManager(patterns_path)
        
        # 注册模式重载回调
        self.pattern_manager.register_reload_callback(self._on_patterns_reloaded)
        
        # 堆栈跟踪上下文（用于跨行的堆栈跟踪识别）
        self._stack_trace_context: Dict[str, List[str]] = defaultdict(list)
        
        self.logger.info(f"异常检测器初始化完成，加载了 {len(self.pattern_manager.get_enabled_patterns())} 个启用的模式")
    
    def _on_patterns_reloaded(self):
        """
        模式重载回调
        """
        self.logger.info(f"模式已热重载，当前启用的模式数: {len(self.pattern_manager.get_enabled_patterns())}")
    
    def reload_patterns(self) -> bool:
        """
        热重载模式配置
        
        Returns:
            bool: 是否重载成功
        """
        return self.pattern_manager.reload()
    
    def get_pattern_manager(self) -> PatternManager:
        """
        获取模式管理器
        
        Returns:
            PatternManager: 模式管理器实例
        """
        return self.pattern_manager
    
    def _detect_exception_type(self, text: str) -> List[Tuple[AnomalyType, str, float, AnomalyPattern]]:
        """
        检测异常类型
        
        重构后：使用 PatternManager 进行模式匹配
        
        Args:
            text: 日志文本
            
        Returns:
            List[Tuple[AnomalyType, str, float, AnomalyPattern]]: 
                检测到的异常类型列表（类型、匹配文本、置信度、匹配的模式对象）
        """
        results = []
        
        # 使用 PatternManager 匹配所有启用的模式
        match_results = self.pattern_manager.match_text(text)
        
        for match_result in match_results:
            pattern = match_result.pattern
            
            # 提取异常名称（如果有捕获组）
            if match_result.capture_groups:
                exception_name = match_result.capture_groups[0]
            else:
                exception_name = match_result.matched_text
            
            results.append((
                pattern.anomaly_type,
                exception_name,
                pattern.confidence,
                pattern
            ))
        
        return results
    
    def _detect_stack_trace(self, text: str, log_entry: LogEntry) -> Tuple[List[StackFrame], List[str]]:
        """
        检测堆栈跟踪
        
        Args:
            text: 日志文本
            log_entry: 日志条目
            
        Returns:
            Tuple[List[StackFrame], List[str]]: 解析后的堆栈帧列表和原始堆栈跟踪行
        """
        stack_frames = []
        raw_lines = []
        
        # 检查是否是堆栈跟踪的开始（使用模式管理器检测）
        from ..constants import AnomalyPatternType
        stack_trace_patterns = self.pattern_manager.get_patterns_by_type(AnomalyPatternType.STACK_TRACE)
        for pattern in stack_trace_patterns:
            if pattern.enabled and pattern.match(text):
                raw_lines.append(text)
                break
        
        # 解析堆栈帧
        for pattern, lang in self.STACK_TRACE_FRAME_PATTERNS:
            match = pattern.search(text)
            if match:
                raw_lines.append(text)
                
                # 解析堆栈帧
                frame = StackFrame(raw_frame=text)
                
                if lang == 'java':
                    frame.class_name = match.group(1) or ""
                    frame.method_name = match.group(2) or ""
                    frame.file_name = match.group(3) or ""
                    if match.group(4):
                        try:
                            frame.line_number = int(match.group(4))
                        except ValueError:
                            pass
                elif lang == 'python':
                    frame.file_name = match.group(1) or ""
                    if match.group(2):
                        try:
                            frame.line_number = int(match.group(2))
                        except ValueError:
                            pass
                    frame.method_name = match.group(3) or ""
                elif lang == 'dotnet':
                    frame.class_name = match.group(1) or ""
                    frame.method_name = match.group(2) or ""
                
                stack_frames.append(frame)
        
        return stack_frames, raw_lines
    
    def _detect_error_code(self, text: str) -> str:
        """
        检测错误码
        
        重构后：使用 PatternManager 进行错误码模式匹配
        
        Args:
            text: 日志文本
            
        Returns:
            str: 检测到的错误码，未检测到返回空字符串
        """
        from ..constants import AnomalyPatternType
        
        # 使用错误码模式匹配
        error_code_patterns = self.pattern_manager.get_patterns_by_type(AnomalyPatternType.ERROR_CODE)
        
        for pattern in error_code_patterns:
            if not pattern.enabled:
                continue
            
            match_result = pattern.match(text)
            if match_result:
                # 优先使用捕获组
                if match_result.capture_groups:
                    return match_result.capture_groups[0]
                else:
                    return match_result.matched_text
        
        return ""
    
    def _assess_severity(self, anomaly_type: AnomalyType, log_level: str, text: str,
                         matched_patterns: List[AnomalyPattern] = None) -> AnomalySeverity:
        """
        评估异常的严重程度
        
        Args:
            anomaly_type: 异常类型
            log_level: 日志级别
            text: 日志文本
            matched_patterns: 匹配的模式列表（用于从配置中获取置信度）
            
        Returns:
            AnomalySeverity: 严重程度
        """
        text_lower = text.lower()
        
        # 基础严重程度（基于异常类型）
        base_severity = {
            AnomalyType.EXCEPTION: AnomalySeverity.HIGH,
            AnomalyType.ERROR: AnomalySeverity.HIGH,
            AnomalyType.STACK_TRACE: AnomalySeverity.HIGH,
            AnomalyType.CONNECTION_ERROR: AnomalySeverity.MEDIUM,
            AnomalyType.TIMEOUT: AnomalySeverity.MEDIUM,
            AnomalyType.MEMORY_ERROR: AnomalySeverity.CRITICAL,
            AnomalyType.SECURITY_VIOLATION: AnomalySeverity.CRITICAL,
            AnomalyType.PERFORMANCE_ISSUE: AnomalySeverity.LOW,
            AnomalyType.DATA_CORRUPTION: AnomalySeverity.HIGH,
            AnomalyType.CONFIGURATION_ERROR: AnomalySeverity.MEDIUM,
            AnomalyType.UNKNOWN: AnomalySeverity.INFO,
        }.get(anomaly_type, AnomalySeverity.INFO)
        
        severity_value = base_severity.value
        
        # 根据匹配的模式调整（如果模式有更高的优先级）
        if matched_patterns:
            for pattern in matched_patterns:
                # 可以根据模式的优先级或其他属性调整严重程度
                if pattern.priority >= 10:
                    severity_value = min(5, severity_value + 0.5)
        
        # 使用统一的日志级别定义 LOG_LEVEL_VALUES
        log_level = log_level.upper() if log_level else ""
        
        # 获取日志级别的数值
        level_value = LOG_LEVEL_VALUES.get(log_level, -1)
        
        # 根据日志级别调整严重程度
        if level_value >= 5:  # CRITICAL/FATAL
            severity_value = min(5, severity_value + 1)
        elif level_value == 4:  # ERROR
            severity_value = min(5, severity_value + 0)
        elif level_value == 3:  # WARNING/WARN
            severity_value = max(1, severity_value - 1)
        elif level_value <= 1:  # INFO/DEBUG
            severity_value = max(1, severity_value - 2)
        
        # 根据关键词调整
        high_severity_keywords = [
            'fatal', 'critical', 'urgent', 'emergency', 'panic',
            'out of memory', 'heap space', 'stack overflow',
            'deadlock', 'data corruption', 'security breach',
            'unauthorized access', 'data loss'
        ]
        
        for keyword in high_severity_keywords:
            if keyword in text_lower:
                severity_value = min(5, severity_value + 1)
                break
        
        # 转换回枚举
        for severity in AnomalySeverity:
            if severity.value == severity_value:
                return severity
            elif severity.value > severity_value:
                continue
            else:
                # 找到不超过计算值的最高严重程度
                pass
        
        return AnomalySeverity.INFO
    
    def detect(self, log_entry: LogEntry, classification: ClassificationResult = None) -> Optional[AnomalyInfo]:
        """
        检测单个日志条目中的异常
        
        Args:
            log_entry: 日志条目
            classification: 分类结果（可选）
            
        Returns:
            Optional[AnomalyInfo]: 检测到的异常信息，未检测到返回None
        """
        text = f"{log_entry.message} {log_entry.raw_line}"
        
        # 检测异常类型
        anomalies = self._detect_exception_type(text)
        
        matched_patterns = []
        if anomalies:
            matched_patterns = [a[3] for a in anomalies]
        
        if not anomalies:
            # 检查日志级别（使用统一的 LOG_LEVEL_VALUES）
            log_level = log_entry.level.upper() if log_entry.level else ""
            level_value = LOG_LEVEL_VALUES.get(log_level, -1)
            
            if level_value >= 4:  # ERROR/CRITICAL/FATAL
                # 即使没有匹配到特定模式，高严重级别的日志也标记为异常
                anomalies = [(AnomalyType.ERROR, log_level, 0.6, None)]
            else:
                return None
        
        # 选择置信度最高的异常类型
        best_anomaly = max(anomalies, key=lambda x: x[2])
        anomaly_type, matched_text, confidence, best_pattern = best_anomaly
        
        # 检测堆栈跟踪
        stack_frames, raw_stack_trace = self._detect_stack_trace(text, log_entry)
        
        # 检测错误码
        error_code = self._detect_error_code(text)
        
        # 评估严重程度
        log_level = classification.level if classification else log_entry.level
        severity = self._assess_severity(anomaly_type, log_level, text, matched_patterns)
        
        # 构建异常信息
        anomaly_info = AnomalyInfo(
            log_entry=log_entry,
            anomaly_type=anomaly_type,
            severity=severity,
            message=log_entry.message,
            exception_name=matched_text if anomaly_type == AnomalyType.EXCEPTION else "",
            error_code=error_code,
            stack_trace=stack_frames,
            raw_stack_trace=raw_stack_trace,
            detected_patterns=[a[1] for a in anomalies],
            confidence=confidence,
            matched_patterns=[p for p in matched_patterns if p]
        )
        
        return anomaly_info
    
    def detect_batch(self, log_entries: List[LogEntry], 
                     classifications: List[ClassificationResult] = None) -> List[AnomalyInfo]:
        """
        批量检测异常
        
        Args:
            log_entries: 日志条目列表
            classifications: 分类结果列表（可选）
            
        Returns:
            List[AnomalyInfo]: 检测到的异常信息列表
        """
        anomalies = []
        
        for i, log_entry in enumerate(log_entries):
            classification = None
            if classifications and i < len(classifications):
                classification = classifications[i]
            
            anomaly = self.detect(log_entry, classification)
            if anomaly:
                anomalies.append(anomaly)
        
        return anomalies
    
    def group_anomalies(self, anomalies: List[AnomalyInfo]) -> Dict[str, List[AnomalyInfo]]:
        """
        对异常进行分组
        
        Args:
            anomalies: 异常信息列表
            
        Returns:
            Dict[str, List[AnomalyInfo]]: 分组后的异常（按异常类型分组）
        """
        groups = defaultdict(list)
        
        for anomaly in anomalies:
            groups[anomaly.anomaly_type.value].append(anomaly)
        
        return dict(groups)
    
    def get_anomaly_statistics(self, anomalies: List[AnomalyInfo]) -> Dict[str, Any]:
        """
        获取异常统计信息
        
        Args:
            anomalies: 异常信息列表
            
        Returns:
            Dict[str, Any]: 统计信息
        """
        if not anomalies:
            return {
                'total': 0,
                'by_type': {},
                'by_severity': {},
                'top_exceptions': [],
                'affected_files': []
            }
        
        stats = {
            'total': len(anomalies),
            'by_type': defaultdict(int),
            'by_severity': defaultdict(int),
            'exception_counts': defaultdict(int),
            'file_counts': defaultdict(int)
        }
        
        for anomaly in anomalies:
            # 按类型统计
            stats['by_type'][anomaly.anomaly_type.value] += 1
            
            # 按严重程度统计
            stats['by_severity'][anomaly.severity.name] += 1
            
            # 统计异常名称
            if anomaly.exception_name:
                stats['exception_counts'][anomaly.exception_name] += 1
            
            # 统计受影响的文件
            stats['file_counts'][anomaly.log_entry.source_file] += 1
        
        # 转换为普通字典
        stats['by_type'] = dict(stats['by_type'])
        stats['by_severity'] = dict(stats['by_severity'])
        
        # 获取前10个异常
        sorted_exceptions = sorted(
            stats['exception_counts'].items(),
            key=lambda x: x[1],
            reverse=True
        )
        stats['top_exceptions'] = [{'name': name, 'count': count} for name, count in sorted_exceptions[:10]]
        
        # 获取受影响的文件
        sorted_files = sorted(
            stats['file_counts'].items(),
            key=lambda x: x[1],
            reverse=True
        )
        stats['affected_files'] = [{'file': f, 'count': c} for f, c in sorted_files[:10]]
        
        del stats['exception_counts']
        del stats['file_counts']
        
        return stats
    
    def clear_context(self, file_key: str = None) -> None:
        """
        清除上下文
        
        Args:
            file_key: 文件键，如果为None则清除所有上下文
        """
        if file_key:
            if file_key in self._stack_trace_context:
                del self._stack_trace_context[file_key]
        else:
            self._stack_trace_context.clear()


# 向后兼容：保留旧的模式定义，用于老代码调用
# 注意：新代码应该使用 PatternManager

# 这些变量保留用于向后兼容，但新代码不应该直接使用
# 请改用 PatternManager 来管理模式

# 以下变量标记为弃用，将在未来版本中移除
import warnings

_deprecated_msg = "直接使用硬编码模式已弃用，请使用 PatternManager"

def _get_deprecated_patterns():
    """获取弃用的模式定义（用于向后兼容）"""
    warnings.warn(_deprecated_msg, DeprecationWarning, stacklevel=2)
    
    # 从默认常量获取
    from ..constants import DEFAULT_ANOMALY_PATTERNS
    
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


# 以下属性保留用于向后兼容（不推荐使用）
@property
def JAVA_EXCEPTION_PATTERNS(self):
    warnings.warn(_deprecated_msg, DeprecationWarning, stacklevel=2)
    return []

@property
def PYTHON_EXCEPTION_PATTERNS(self):
    warnings.warn(_deprecated_msg, DeprecationWarning, stacklevel=2)
    return []

@property
def DOTNET_EXCEPTION_PATTERNS(self):
    warnings.warn(_deprecated_msg, DeprecationWarning, stacklevel=2)
    return []

@property
def GENERAL_EXCEPTION_PATTERNS(self):
    warnings.warn(_deprecated_msg, DeprecationWarning, stacklevel=2)
    return []
