"""
异常自动识别模块
Anomaly Detector Module

功能：
- 自动识别程序异常与报错
- 识别常见的异常模式（Java、Python、.NET等）
- 识别堆栈跟踪信息
- 识别错误码和错误信息
- 提供异常严重程度评估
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


class AnomalyType(Enum):
    """异常类型枚举"""
    EXCEPTION = "exception"           # 异常
    ERROR = "error"                   # 错误
    STACK_TRACE = "stack_trace"       # 堆栈跟踪
    CONNECTION_ERROR = "connection_error"  # 连接错误
    TIMEOUT = "timeout"               # 超时
    MEMORY_ERROR = "memory_error"     # 内存错误
    SECURITY_VIOLATION = "security_violation"  # 安全违规
    PERFORMANCE_ISSUE = "performance_issue"    # 性能问题
    DATA_CORRUPTION = "data_corruption"        # 数据损坏
    CONFIGURATION_ERROR = "configuration_error" # 配置错误
    UNKNOWN = "unknown"               # 未知


class AnomalySeverity(Enum):
    """异常严重程度枚举"""
    CRITICAL = 5   # 严重：系统不可用，需要立即处理
    HIGH = 4       # 高：主要功能受影响
    MEDIUM = 3     # 中：次要功能受影响
    LOW = 2        # 低：轻微问题，不影响主要功能
    INFO = 1       # 信息：可能是潜在问题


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
            'detection_time': self.detection_time.isoformat()
        }


class AnomalyDetector:
    """
    异常检测器
    
    负责自动识别日志中的异常和错误，
    支持多种编程语言的异常模式识别。
    """
    
    # Java异常模式
    JAVA_EXCEPTION_PATTERNS = [
        (r'(?:java\.(?:lang|io|net|sql|util|security)\.)+([A-Z][a-zA-Z0-9]*(?:Exception|Error))', AnomalyType.EXCEPTION),
        (r'(?:javax?\.(?:servlet|ejb|persistence|ws)\.)+([A-Z][a-zA-Z0-9]*(?:Exception|Error))', AnomalyType.EXCEPTION),
        (r'(?:org\.(?:springframework|apache|hibernate)\.)+([A-Z][a-zA-Z0-9]*(?:Exception|Error))', AnomalyType.EXCEPTION),
    ]
    
    # Python异常模式
    PYTHON_EXCEPTION_PATTERNS = [
        (r'Traceback\s*\(most\s+recent\s+call\s+last\):', AnomalyType.STACK_TRACE),
        (r'([A-Z][a-zA-Z0-9]*Error):', AnomalyType.EXCEPTION),
        (r'([A-Z][a-zA-Z0-9]*Exception):', AnomalyType.EXCEPTION),
    ]
    
    # .NET异常模式
    DOTNET_EXCEPTION_PATTERNS = [
        (r'(?:System\.)+([A-Z][a-zA-Z0-9]*(?:Exception|Error))', AnomalyType.EXCEPTION),
        (r'---\s+End\s+of\s+stack\s+trace\s+from\s+previous\s+location\s+---', AnomalyType.STACK_TRACE),
    ]
    
    # 通用异常模式
    GENERAL_EXCEPTION_PATTERNS = [
        (r'\b(?:Exception|Error|Failure|Failed)\b', AnomalyType.ERROR),
        (r'\b(?:Fatal|Critical)\b', AnomalyType.ERROR),
    ]
    
    # 堆栈跟踪模式
    STACK_TRACE_PATTERNS = [
        # Java堆栈帧
        (r'\s*at\s+([a-zA-Z0-9_.$]+)\.([a-zA-Z0-9_$<>]+)\(([^:]*):?(\d*)\)', 'java'),
        # Python堆栈帧
        (r'\s*File\s+"([^"]+)",\s+line\s+(\d+),?\s+in\s+([a-zA-Z0-9_]+)', 'python'),
        # .NET堆栈帧
        (r'\s*at\s+([a-zA-Z0-9_.]+)\.([a-zA-Z0-9_]+)\(([^)]*)\)', 'dotnet'),
        # C/C++堆栈帧
        (r'\s*#\d+\s+0x[0-9a-fA-F]+\s+in\s+([a-zA-Z0-9_]+)', 'cpp'),
    ]
    
    # 连接错误模式
    CONNECTION_ERROR_PATTERNS = [
        (r'Connection\s+(?:refused|reset|timed\s*out|failed|lost)', AnomalyType.CONNECTION_ERROR),
        (r'(?:refused|reset).*connection', AnomalyType.CONNECTION_ERROR),
        (r'Could\s+not\s+connect', AnomalyType.CONNECTION_ERROR),
        (r'Network\s+(?:error|failure|unreachable)', AnomalyType.CONNECTION_ERROR),
        (r'(?:Socket|Bind|Listen).*(?:error|exception|failed)', AnomalyType.CONNECTION_ERROR),
    ]
    
    # 超时模式
    TIMEOUT_PATTERNS = [
        (r'\b(?:Timeout|Timed[_\s-]?out)\b', AnomalyType.TIMEOUT),
        (r'(?:Read|Write|Connection|Request).*(?:timeout|timed\s*out)', AnomalyType.TIMEOUT),
        (r'Operation\s+(?:timed\s*out|expired)', AnomalyType.TIMEOUT),
    ]
    
    # 内存错误模式
    MEMORY_ERROR_PATTERNS = [
        (r'(?:OutOfMemory|Memory\s+Leak|Heap\s+Space)', AnomalyType.MEMORY_ERROR),
        (r'Java heap space', AnomalyType.MEMORY_ERROR),
        (r'GC\s+(?:overhead\s+limit\s+exceeded|allocation\s+failure)', AnomalyType.MEMORY_ERROR),
        (r'(?:Stack\s+Overflow|StackOverflowError)', AnomalyType.MEMORY_ERROR),
        (r'Cannot\s+allocate\s+memory', AnomalyType.MEMORY_ERROR),
    ]
    
    # 安全违规模式
    SECURITY_PATTERNS = [
        (r'(?:Security|Permission|Access).*(?:Exception|Error|Denied|Violation)', AnomalyType.SECURITY_VIOLATION),
        (r'(?:Unauthorized|Forbidden|Authentication\s+Failed)', AnomalyType.SECURITY_VIOLATION),
        (r'(?:Invalid|Expired).*(?:Token|Credential|Certificate)', AnomalyType.SECURITY_VIOLATION),
        (r'(?:SQL\s+Injection|XSS|CSRF|Attack)', AnomalyType.SECURITY_VIOLATION),
    ]
    
    # 性能问题模式
    PERFORMANCE_PATTERNS = [
        (r'(?:Slow|Long).*(?:query|request|response)', AnomalyType.PERFORMANCE_ISSUE),
        (r'(?:High|Excessive).*(?:CPU|Memory|Latency)', AnomalyType.PERFORMANCE_ISSUE),
        (r'(?:Performance|Degradation|Bottleneck)', AnomalyType.PERFORMANCE_ISSUE),
        (r'(?:Deadlock|Lock\s+contention|Thread\s+blocked)', AnomalyType.PERFORMANCE_ISSUE),
    ]
    
    # 数据损坏模式
    DATA_PATTERNS = [
        (r'(?:Data|Database).*(?:Corrupt|Corruption|Invalid)', AnomalyType.DATA_CORRUPTION),
        (r'(?:Integrity|Constraint).*(?:violation|error|failed)', AnomalyType.DATA_CORRUPTION),
        (r'(?:Duplicate\s+key|Primary\s+key|Unique\s+constraint)', AnomalyType.DATA_CORRUPTION),
    ]
    
    # 配置错误模式
    CONFIG_PATTERNS = [
        (r'(?:Config|Configuration).*(?:error|exception|invalid|missing)', AnomalyType.CONFIGURATION_ERROR),
        (r'(?:Missing|Invalid).*(?:property|setting|parameter|environment)', AnomalyType.CONFIGURATION_ERROR),
        (r'ClassNotFound|NoClassDefFound|ModuleNotFound', AnomalyType.CONFIGURATION_ERROR),
    ]
    
    # 错误码模式
    ERROR_CODE_PATTERNS = [
        r'\b(?:ERR|ERROR|E)_\w+\b',
        r'\b[A-Z]{2,5}-?\d{3,5}\b',
        r'\bHTTP/\d\.\d\s+(\d{3})\b',
        r'\bExit\s+code\s+(\d+)\b',
    ]
    
    def __init__(self):
        """
        初始化异常检测器
        """
        self.logger = logging.getLogger(__name__)
        
        # 编译所有正则表达式模式
        self._compile_all_patterns()
        
        # 堆栈跟踪上下文（用于跨行的堆栈跟踪识别）
        self._stack_trace_context: Dict[str, List[str]] = defaultdict(list)
    
    def _compile_all_patterns(self):
        """
        编译所有正则表达式模式
        """
        # 编译异常模式
        self._java_exception_patterns = [
            (re.compile(pattern, re.IGNORECASE), anomaly_type)
            for pattern, anomaly_type in self.JAVA_EXCEPTION_PATTERNS
        ]
        
        self._python_exception_patterns = [
            (re.compile(pattern, re.IGNORECASE), anomaly_type)
            for pattern, anomaly_type in self.PYTHON_EXCEPTION_PATTERNS
        ]
        
        self._dotnet_exception_patterns = [
            (re.compile(pattern, re.IGNORECASE), anomaly_type)
            for pattern, anomaly_type in self.DOTNET_EXCEPTION_PATTERNS
        ]
        
        self._general_exception_patterns = [
            (re.compile(pattern, re.IGNORECASE), anomaly_type)
            for pattern, anomaly_type in self.GENERAL_EXCEPTION_PATTERNS
        ]
        
        # 编译堆栈跟踪模式
        self._stack_trace_patterns = [
            (re.compile(pattern), lang)
            for pattern, lang in self.STACK_TRACE_PATTERNS
        ]
        
        # 编译其他模式
        self._connection_error_patterns = [
            (re.compile(pattern, re.IGNORECASE), anomaly_type)
            for pattern, anomaly_type in self.CONNECTION_ERROR_PATTERNS
        ]
        
        self._timeout_patterns = [
            (re.compile(pattern, re.IGNORECASE), anomaly_type)
            for pattern, anomaly_type in self.TIMEOUT_PATTERNS
        ]
        
        self._memory_error_patterns = [
            (re.compile(pattern, re.IGNORECASE), anomaly_type)
            for pattern, anomaly_type in self.MEMORY_ERROR_PATTERNS
        ]
        
        self._security_patterns = [
            (re.compile(pattern, re.IGNORECASE), anomaly_type)
            for pattern, anomaly_type in self.SECURITY_PATTERNS
        ]
        
        self._performance_patterns = [
            (re.compile(pattern, re.IGNORECASE), anomaly_type)
            for pattern, anomaly_type in self.PERFORMANCE_PATTERNS
        ]
        
        self._data_patterns = [
            (re.compile(pattern, re.IGNORECASE), anomaly_type)
            for pattern, anomaly_type in self.DATA_PATTERNS
        ]
        
        self._config_patterns = [
            (re.compile(pattern, re.IGNORECASE), anomaly_type)
            for pattern, anomaly_type in self.CONFIG_PATTERNS
        ]
        
        # 编译错误码模式
        self._error_code_patterns = [
            re.compile(pattern, re.IGNORECASE)
            for pattern in self.ERROR_CODE_PATTERNS
        ]
    
    def _detect_exception_type(self, text: str) -> List[Tuple[AnomalyType, str, float]]:
        """
        检测异常类型
        
        Args:
            text: 日志文本
            
        Returns:
            List[Tuple[AnomalyType, str, float]]: 检测到的异常类型列表（类型、匹配文本、置信度）
        """
        results = []
        text_lower = text.lower()
        
        # 按优先级检测：特定语言异常 > 特定类型异常 > 通用异常
        
        # 1. 检测Java异常
        for pattern, anomaly_type in self._java_exception_patterns:
            match = pattern.search(text)
            if match:
                exception_name = match.group(1) if match.lastindex else match.group(0)
                results.append((anomaly_type, exception_name, 0.9))
        
        # 2. 检测Python异常
        for pattern, anomaly_type in self._python_exception_patterns:
            match = pattern.search(text)
            if match:
                if match.lastindex:
                    exception_name = match.group(1)
                else:
                    exception_name = match.group(0)
                results.append((anomaly_type, exception_name, 0.85))
        
        # 3. 检测.NET异常
        for pattern, anomaly_type in self._dotnet_exception_patterns:
            match = pattern.search(text)
            if match:
                exception_name = match.group(1) if match.lastindex else match.group(0)
                results.append((anomaly_type, exception_name, 0.85))
        
        # 4. 检测特定类型异常（连接、超时、内存等）
        # 连接错误
        for pattern, anomaly_type in self._connection_error_patterns:
            match = pattern.search(text)
            if match:
                results.append((anomaly_type, match.group(0), 0.8))
        
        # 超时
        for pattern, anomaly_type in self._timeout_patterns:
            match = pattern.search(text)
            if match:
                results.append((anomaly_type, match.group(0), 0.8))
        
        # 内存错误
        for pattern, anomaly_type in self._memory_error_patterns:
            match = pattern.search(text)
            if match:
                results.append((anomaly_type, match.group(0), 0.9))
        
        # 安全违规
        for pattern, anomaly_type in self._security_patterns:
            match = pattern.search(text)
            if match:
                results.append((anomaly_type, match.group(0), 0.85))
        
        # 性能问题
        for pattern, anomaly_type in self._performance_patterns:
            match = pattern.search(text)
            if match:
                results.append((anomaly_type, match.group(0), 0.7))
        
        # 数据损坏
        for pattern, anomaly_type in self._data_patterns:
            match = pattern.search(text)
            if match:
                results.append((anomaly_type, match.group(0), 0.8))
        
        # 配置错误
        for pattern, anomaly_type in self._config_patterns:
            match = pattern.search(text)
            if match:
                results.append((anomaly_type, match.group(0), 0.75))
        
        # 5. 检测通用异常（作为后备）
        if not results:
            for pattern, anomaly_type in self._general_exception_patterns:
                match = pattern.search(text)
                if match:
                    results.append((anomaly_type, match.group(0), 0.5))
        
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
        
        # 检查是否是堆栈跟踪的开始
        is_stack_trace_start = False
        
        # Python堆栈跟踪开始
        if re.search(r'Traceback\s*\(most\s+recent\s+call\s+last\):', text, re.IGNORECASE):
            is_stack_trace_start = True
        
        # Java/.NET堆栈帧
        for pattern, lang in self._stack_trace_patterns:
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
        
        Args:
            text: 日志文本
            
        Returns:
            str: 检测到的错误码，未检测到返回空字符串
        """
        for pattern in self._error_code_patterns:
            match = pattern.search(text)
            if match:
                if match.lastindex:
                    return match.group(1)
                else:
                    return match.group(0)
        return ""
    
    def _assess_severity(self, anomaly_type: AnomalyType, log_level: str, text: str) -> AnomalySeverity:
        """
        评估异常的严重程度
        
        Args:
            anomaly_type: 异常类型
            log_level: 日志级别
            text: 日志文本
            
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
        
        # 根据日志级别调整
        log_level = log_level.upper() if log_level else ""
        if log_level in ['CRITICAL', 'FATAL']:
            severity_value = min(5, severity_value + 1)
        elif log_level == 'ERROR':
            severity_value = min(5, severity_value + 0)
        elif log_level in ['WARNING', 'WARN']:
            severity_value = max(1, severity_value - 1)
        elif log_level in ['INFO', 'DEBUG']:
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
        
        if not anomalies:
            # 检查日志级别
            log_level = log_entry.level.upper() if log_entry.level else ""
            if log_level in ['ERROR', 'CRITICAL', 'FATAL']:
                # 即使没有匹配到特定模式，高严重级别的日志也标记为异常
                anomalies = [(AnomalyType.ERROR, log_level, 0.6)]
            else:
                return None
        
        # 选择置信度最高的异常类型
        best_anomaly = max(anomalies, key=lambda x: x[2])
        anomaly_type, matched_text, confidence = best_anomaly
        
        # 检测堆栈跟踪
        stack_frames, raw_stack_trace = self._detect_stack_trace(text, log_entry)
        
        # 检测错误码
        error_code = self._detect_error_code(text)
        
        # 评估严重程度
        log_level = classification.level if classification else log_entry.level
        severity = self._assess_severity(anomaly_type, log_level, text)
        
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
            confidence=confidence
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
        stats['top_exceptions'] = [{'name': k, 'count': v} for k, v in sorted_exceptions[:10]]
        
        # 获取受影响的文件
        sorted_files = sorted(
            stats['file_counts'].items(),
            key=lambda x: x[1],
            reverse=True
        )
        stats['affected_files'] = [{'file': k, 'count': v} for k, v in sorted_files[:10]]
        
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
