"""
日志读取模块
Log Reader Module

功能：
- 批量读取多格式日志文件
- 支持自动识别日志格式
- 支持自定义日志格式解析
- 支持增量读取（只读取新增内容）

重构说明：
- 为 LogEntry 添加 entry_id 字段，支持流式日志场景
- 使用 constants.LOG_LEVEL_VALUES 统一日志级别定义
"""

import os
import re
import json
import glob
import uuid
import logging
from typing import Dict, Any, List, Optional, Iterator
from dataclasses import dataclass, field, asdict
from enum import Enum
from datetime import datetime
from pathlib import Path

from ..constants import LOG_LEVEL_VALUES


class LogFormat(Enum):
    """日志格式枚举"""
    AUTO = "auto"           # 自动识别
    STANDARD = "standard"   # 标准日志格式（如：[时间] [级别] 消息）
    JSON = "json"           # JSON格式
    NGINX = "nginx"         # Nginx访问日志格式
    APACHE = "apache"       # Apache访问日志格式
    CUSTOM = "custom"       # 自定义格式


@dataclass
class LogEntry:
    """
    日志条目数据类
    
    表示解析后的单条日志记录，包含所有解析出的字段
    
    重构说明：
    - 添加 entry_id 字段：唯一标识符，支持流式日志场景
    - 流式日志可能没有 source_file 和 line_number，但有 entry_id
    """
    # 唯一标识符（用于流式日志场景）
    entry_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    
    # 基础字段
    raw_line: str = ""               # 原始日志行
    source_file: str = ""            # 来源文件路径（流式日志可能为空）
    line_number: int = 0             # 行号（流式日志可能为0）
    
    # 解析字段
    timestamp: Optional[datetime] = None    # 时间戳
    level: str = "UNKNOWN"           # 日志级别（DEBUG/INFO/WARNING/ERROR/CRITICAL）
    message: str = ""                # 日志消息内容
    module: str = ""                 # 模块名
    thread: str = ""                 # 线程名
    process_id: str = ""             # 进程ID
    
    # 额外字段（用于自定义格式）
    extra_fields: Dict[str, Any] = field(default_factory=dict)
    
    # 元数据
    parsed_successfully: bool = False  # 是否解析成功
    parse_error: str = ""              # 解析错误信息
    
    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典格式
        
        Returns:
            Dict[str, Any]: 日志条目的字典表示
        """
        result = asdict(self)
        
        # 转换datetime为字符串
        if self.timestamp:
            result["timestamp"] = self.timestamp.isoformat()
        else:
            result["timestamp"] = None
        
        return result
    
    def get_severity_level(self) -> int:
        """
        获取日志级别的数值表示
        
        Returns:
            int: 级别数值，越大越严重
            
        重构说明：
        - 使用 constants.LOG_LEVEL_VALUES 统一日志级别定义
        - 避免重复定义，便于统一维护
        """
        return LOG_LEVEL_VALUES.get(self.level.upper(), -1)
    
    def get_identifier(self) -> str:
        """
        获取日志条目的唯一标识符
        
        优先使用 entry_id，如果没有则使用 source_file:line_number
        
        Returns:
            str: 唯一标识符
            
        重构说明：
        - 支持流式日志场景：流式日志有 entry_id 但可能没有 source_file/line_number
        - 保持向后兼容：传统文件日志可以使用 source_file:line_number
        """
        if self.entry_id:
            return self.entry_id
        
        if self.source_file:
            return f"{self.source_file}:{self.line_number}"
        
        # 如果都没有，使用 raw_line 的哈希
        return str(hash(self.raw_line)) & 0xffffffff


class LogReader:
    """
    日志读取器
    
    负责读取和解析多种格式的日志文件，
    支持批量读取、增量读取和格式自动识别。
    """
    
    # 标准日志格式的正则表达式模式
    STANDARD_PATTERNS = [
        # 格式1: [2023-01-01 12:00:00] [INFO] Module: Message
        re.compile(
            r'\[?(?P<timestamp>\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:\d{2})?)\]?'
            r'\s*\[?(?P<level>DEBUG|INFO|NOTICE|WARNING|WARN|ERROR|CRITICAL|FATAL)\]?'
            r'(?:\s*\[(?P<module>[^\]]+)\])?'
            r'(?:\s*\[(?P<thread>[^\]]+)\])?'
            r'(?:\s*\[?(?P<process>\d+)\]?)?'
            r'\s*[:\-]?\s*(?P<message>.*)',
            re.IGNORECASE
        ),
        # 格式2: 2023-01-01 12:00:00,123 INFO [main] - Message
        re.compile(
            r'(?P<timestamp>\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}[.,]\d+)'
            r'\s+(?P<level>DEBUG|INFO|NOTICE|WARNING|WARN|ERROR|CRITICAL|FATAL)'
            r'(?:\s+\[(?P<thread>[^\]]+)\])?'
            r'(?:\s+\((?P<module>[^)]+)\))?'
            r'\s*[-:]\s*(?P<message>.*)',
            re.IGNORECASE
        ),
        # 格式3: 简单格式：INFO: Message 或 [INFO] Message
        re.compile(
            r'^[ \t]*\[?(?P<level>DEBUG|INFO|NOTICE|WARNING|WARN|ERROR|CRITICAL|FATAL)\]?'
            r'[\s:]+(?P<message>.*)',
            re.IGNORECASE
        )
    ]
    
    # Nginx日志格式（默认combined格式）
    NGINX_PATTERN = re.compile(
        r'(?P<remote_addr>\S+)\s+'
        r'(?P<remote_user>\S+)\s+'
        r'(?P<time_local>\[[^\]]+\])\s+'
        r'"(?P<request>[^"]+)"\s+'
        r'(?P<status>\d+)\s+'
        r'(?P<body_bytes_sent>\d+)\s+'
        r'"(?P<http_referer>[^"]*)"\s+'
        r'"(?P<http_user_agent>[^"]*)"'
    )
    
    # Apache日志格式（默认combined格式）
    APACHE_PATTERN = re.compile(
        r'(?P<remote_addr>\S+)\s+'
        r'(?P<remote_logname>\S+)\s+'
        r'(?P<remote_user>\S+)\s+'
        r'(?P<time_local>\[[^\]]+\])\s+'
        r'"(?P<request>[^"]+)"\s+'
        r'(?P<status>\d+)\s+'
        r'(?P<body_bytes_sent>\d+)\s+'
        r'"(?P<http_referer>[^"]*)"\s+'
        r'"(?P<http_user_agent>[^"]*)"'
    )
    
    # 日志级别映射
    LEVEL_MAPPING = {
        'DEBUG': 'DEBUG',
        'INFO': 'INFO',
        'NOTICE': 'NOTICE',
        'WARNING': 'WARNING',
        'WARN': 'WARNING',
        'ERROR': 'ERROR',
        'CRITICAL': 'CRITICAL',
        'FATAL': 'CRITICAL'
    }
    
    def __init__(self):
        """
        初始化日志读取器
        """
        self.logger = logging.getLogger(__name__)
        self.file_positions: Dict[str, int] = {}  # 记录每个文件的读取位置（用于增量读取）
    
    def detect_format(self, sample_lines: List[str]) -> LogFormat:
        """
        自动识别日志格式
        
        Args:
            sample_lines: 样本日志行列表
            
        Returns:
            LogFormat: 识别出的日志格式
        """
        if not sample_lines:
            return LogFormat.STANDARD
        
        # 检查是否为JSON格式
        json_count = 0
        for line in sample_lines:
            line = line.strip()
            if line.startswith('{') and line.endswith('}'):
                try:
                    json.loads(line)
                    json_count += 1
                except json.JSONDecodeError:
                    pass
        
        # 如果超过50%是JSON格式
        if json_count >= len(sample_lines) * 0.5:
            return LogFormat.JSON
        
        # 检查是否为Nginx/Apache格式
        for line in sample_lines:
            if self.NGINX_PATTERN.match(line):
                return LogFormat.NGINX
            if self.APACHE_PATTERN.match(line):
                return LogFormat.APACHE
        
        # 默认使用标准格式
        return LogFormat.STANDARD
    
    def parse_timestamp(self, timestamp_str: str) -> Optional[datetime]:
        """
        解析时间戳字符串
        
        Args:
            timestamp_str: 时间戳字符串
            
        Returns:
            Optional[datetime]: 解析后的datetime对象，解析失败返回None
        """
        if not timestamp_str:
            return None
        
        # 移除可能的方括号
        timestamp_str = timestamp_str.strip('[]')
        
        # 尝试多种日期格式
        formats = [
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%d %H:%M:%S,%f",
            "%Y/%m/%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%dT%H:%M:%S.%f",
            "%Y-%m-%dT%H:%M:%S%z",
            "%d/%b/%Y:%H:%M:%S",  # Nginx/Apache格式
            "%d/%b/%Y:%H:%M:%S %z",
        ]
        
        for fmt in formats:
            try:
                # 处理带时区的格式
                if '%z' in fmt and '+' not in timestamp_str and '-' not in timestamp_str[-6:]:
                    # 如果没有时区信息，尝试不带%z的格式
                    fmt_without_tz = fmt.replace(' %z', '').replace('%z', '')
                    dt = datetime.strptime(timestamp_str, fmt_without_tz)
                    return dt
                
                dt = datetime.strptime(timestamp_str, fmt)
                return dt
            except ValueError:
                continue
        
        return None
    
    def parse_standard_line(self, line: str, file_path: str, line_num: int) -> LogEntry:
        """
        解析标准格式的日志行
        
        Args:
            line: 日志行内容
            file_path: 来源文件路径
            line_num: 行号
            
        Returns:
            LogEntry: 解析后的日志条目
        """
        entry = LogEntry(
            raw_line=line,
            source_file=file_path,
            line_number=line_num,
            message=line  # 默认使用整行作为消息
        )
        
        # 尝试多种标准格式模式
        for pattern in self.STANDARD_PATTERNS:
            match = pattern.match(line)
            if match:
                groups = match.groupdict()
                
                # 解析时间戳
                if 'timestamp' in groups and groups['timestamp']:
                    entry.timestamp = self.parse_timestamp(groups['timestamp'])
                
                # 解析日志级别
                if 'level' in groups and groups['level']:
                    level_upper = groups['level'].upper()
                    entry.level = self.LEVEL_MAPPING.get(level_upper, level_upper)
                
                # 解析模块
                if 'module' in groups and groups['module']:
                    entry.module = groups['module']
                
                # 解析线程
                if 'thread' in groups and groups['thread']:
                    entry.thread = groups['thread']
                
                # 解析进程ID
                if 'process' in groups and groups['process']:
                    entry.process_id = groups['process']
                
                # 解析消息
                if 'message' in groups and groups['message']:
                    entry.message = groups['message']
                
                entry.parsed_successfully = True
                break
        
        return entry
    
    def parse_json_line(self, line: str, file_path: str, line_num: int) -> LogEntry:
        """
        解析JSON格式的日志行
        
        Args:
            line: 日志行内容
            file_path: 来源文件路径
            line_num: 行号
            
        Returns:
            LogEntry: 解析后的日志条目
        """
        entry = LogEntry(
            raw_line=line,
            source_file=file_path,
            line_number=line_num,
            message=line
        )
        
        try:
            data = json.loads(line.strip())
            
            # 尝试从常见字段提取信息
            # 时间戳
            for ts_field in ['timestamp', 'time', '@timestamp', 'datetime', 'date']:
                if ts_field in data:
                    ts_value = data[ts_field]
                    if isinstance(ts_value, str):
                        entry.timestamp = self.parse_timestamp(ts_value)
                    elif isinstance(ts_value, (int, float)):
                        # 尝试作为Unix时间戳
                        try:
                            entry.timestamp = datetime.fromtimestamp(ts_value)
                        except (ValueError, OSError):
                            pass
                    break
            
            # 日志级别
            for level_field in ['level', 'severity', 'log_level', 'priority']:
                if level_field in data:
                    level_str = str(data[level_field]).upper()
                    entry.level = self.LEVEL_MAPPING.get(level_str, level_str)
                    break
            
            # 消息内容
            for msg_field in ['message', 'msg', 'log', 'content', 'text']:
                if msg_field in data:
                    entry.message = str(data[msg_field])
                    break
            
            # 模块
            for module_field in ['module', 'logger', 'logger_name', 'source']:
                if module_field in data:
                    entry.module = str(data[module_field])
                    break
            
            # 线程
            for thread_field in ['thread', 'thread_name', 'thread_id']:
                if thread_field in data:
                    entry.thread = str(data[thread_field])
                    break
            
            # 进程ID
            for pid_field in ['pid', 'process_id', 'process']:
                if pid_field in data:
                    entry.process_id = str(data[pid_field])
                    break
            
            # 存储所有额外字段
            entry.extra_fields = data.copy()
            entry.parsed_successfully = True
            
        except json.JSONDecodeError as e:
            entry.parse_error = f"JSON解析失败: {str(e)}"
            self.logger.debug(f"JSON解析失败: {file_path}:{line_num} - {e}")
        
        return entry
    
    def parse_nginx_line(self, line: str, file_path: str, line_num: int) -> LogEntry:
        """
        解析Nginx格式的日志行
        
        Args:
            line: 日志行内容
            file_path: 来源文件路径
            line_num: 行号
            
        Returns:
            LogEntry: 解析后的日志条目
        """
        entry = LogEntry(
            raw_line=line,
            source_file=file_path,
            line_number=line_num,
            message=line
        )
        
        match = self.NGINX_PATTERN.match(line)
        if match:
            groups = match.groupdict()
            
            # 解析时间戳
            if 'time_local' in groups and groups['time_local']:
                entry.timestamp = self.parse_timestamp(groups['time_local'])
            
            # 根据HTTP状态码设置日志级别
            status = groups.get('status', '')
            if status.startswith('5'):
                entry.level = 'ERROR'
            elif status.startswith('4'):
                entry.level = 'WARNING'
            else:
                entry.level = 'INFO'
            
            # 消息内容
            entry.message = f"{groups.get('request', '')} - Status: {status}"
            
            # 存储额外字段
            entry.extra_fields = groups.copy()
            entry.parsed_successfully = True
        
        return entry
    
    def parse_apache_line(self, line: str, file_path: str, line_num: int) -> LogEntry:
        """
        解析Apache格式的日志行
        
        Args:
            line: 日志行内容
            file_path: 来源文件路径
            line_num: 行号
            
        Returns:
            LogEntry: 解析后的日志条目
        """
        entry = LogEntry(
            raw_line=line,
            source_file=file_path,
            line_number=line_num,
            message=line
        )
        
        match = self.APACHE_PATTERN.match(line)
        if match:
            groups = match.groupdict()
            
            # 解析时间戳
            if 'time_local' in groups and groups['time_local']:
                entry.timestamp = self.parse_timestamp(groups['time_local'])
            
            # 根据HTTP状态码设置日志级别
            status = groups.get('status', '')
            if status.startswith('5'):
                entry.level = 'ERROR'
            elif status.startswith('4'):
                entry.level = 'WARNING'
            else:
                entry.level = 'INFO'
            
            # 消息内容
            entry.message = f"{groups.get('request', '')} - Status: {status}"
            
            # 存储额外字段
            entry.extra_fields = groups.copy()
            entry.parsed_successfully = True
        
        return entry
    
    def parse_line(self, line: str, file_path: str, line_num: int, 
                   log_format: LogFormat = LogFormat.AUTO) -> LogEntry:
        """
        解析单条日志行
        
        Args:
            line: 日志行内容
            file_path: 来源文件路径
            line_num: 行号
            log_format: 日志格式
            
        Returns:
            LogEntry: 解析后的日志条目
        """
        # 自动识别格式的情况下，使用标准格式尝试解析
        # （完整的格式识别应该在文件级别进行）
        if log_format == LogFormat.JSON:
            return self.parse_json_line(line, file_path, line_num)
        elif log_format == LogFormat.NGINX:
            return self.parse_nginx_line(line, file_path, line_num)
        elif log_format == LogFormat.APACHE:
            return self.parse_apache_line(line, file_path, line_num)
        else:
            return self.parse_standard_line(line, file_path, line_num)
    
    def read_file(self, file_path: str, log_format: LogFormat = LogFormat.AUTO,
                  encoding: str = 'utf-8', incremental: bool = False,
                  start_line: int = 0) -> Iterator[LogEntry]:
        """
        读取并解析单个日志文件
        
        Args:
            file_path: 日志文件路径
            log_format: 日志格式
            encoding: 文件编码
            incremental: 是否增量读取（只读取上次之后的内容）
            start_line: 起始行号（从0开始）
            
        Yields:
            LogEntry: 解析后的日志条目
        """
        if not os.path.exists(file_path):
            self.logger.error(f"文件不存在: {file_path}")
            return
        
        if not os.path.isfile(file_path):
            self.logger.error(f"不是文件: {file_path}")
            return
        
        # 自动识别格式
        actual_format = log_format
        if actual_format == LogFormat.AUTO:
            try:
                with open(file_path, 'r', encoding=encoding, errors='ignore') as f:
                    sample_lines = []
                    for i, line in enumerate(f):
                        if i >= 20:  # 取前20行作为样本
                            break
                        if line.strip():
                            sample_lines.append(line)
                    
                    actual_format = self.detect_format(sample_lines)
                    self.logger.info(f"自动识别文件格式: {file_path} -> {actual_format.value}")
            except Exception as e:
                self.logger.error(f"无法识别文件格式: {file_path}，错误: {e}")
                actual_format = LogFormat.STANDARD
        
        # 确定起始位置
        start_position = 0
        if incremental and file_path in self.file_positions:
            start_position = self.file_positions[file_path]
        
        try:
            with open(file_path, 'r', encoding=encoding, errors='ignore') as f:
                # 跳转到起始位置
                if start_position > 0:
                    f.seek(start_position)
                
                line_num = start_line
                
                while True:
                    line = f.readline()
                    if not line:
                        # 到达文件末尾，记录当前位置
                        self.file_positions[file_path] = f.tell()
                        break
                    
                    # 跳过空行
                    if not line.strip():
                        line_num += 1
                        continue
                    
                    # 解析日志行
                    entry = self.parse_line(line.rstrip('\n\r'), file_path, line_num, actual_format)
                    yield entry
                    
                    line_num += 1
                    
        except Exception as e:
            self.logger.error(f"读取文件失败: {file_path}，错误: {e}")
    
    def find_log_files(self, directory: str, recursive: bool = True,
                       file_patterns: List[str] = None) -> List[str]:
        """
        在目录中查找日志文件
        
        Args:
            directory: 目录路径
            recursive: 是否递归查找子目录
            file_patterns: 文件匹配模式列表（如 ["*.log", "*.txt"]）
            
        Returns:
            List[str]: 找到的日志文件路径列表
        """
        if file_patterns is None:
            file_patterns = ["*.log", "*.txt"]
        
        log_files = []
        
        if not os.path.exists(directory):
            self.logger.warning(f"目录不存在: {directory}")
            return log_files
        
        # 构建查找模式
        search_patterns = []
        for pattern in file_patterns:
            if recursive:
                search_patterns.append(os.path.join(directory, "**", pattern))
            else:
                search_patterns.append(os.path.join(directory, pattern))
        
        # 使用glob查找文件
        for pattern in search_patterns:
            files = glob.glob(pattern, recursive=recursive)
            log_files.extend(files)
        
        # 去重并排序
        log_files = sorted(list(set(log_files)))
        
        self.logger.info(f"在 {directory} 中找到 {len(log_files)} 个日志文件")
        return log_files
    
    def read_directory(self, directory: str, log_format: LogFormat = LogFormat.AUTO,
                       encoding: str = 'utf-8', recursive: bool = True,
                       file_patterns: List[str] = None,
                       incremental: bool = False) -> Iterator[LogEntry]:
        """
        读取目录中的所有日志文件
        
        Args:
            directory: 目录路径
            log_format: 日志格式
            encoding: 文件编码
            recursive: 是否递归查找子目录
            file_patterns: 文件匹配模式列表
            incremental: 是否增量读取
            
        Yields:
            LogEntry: 解析后的日志条目
        """
        log_files = self.find_log_files(directory, recursive, file_patterns)
        
        for file_path in log_files:
            self.logger.info(f"开始读取文件: {file_path}")
            yield from self.read_file(file_path, log_format, encoding, incremental)
    
    def read_multiple_sources(self, sources: List[Dict[str, Any]]) -> Iterator[LogEntry]:
        """
        从多个源读取日志
        
        Args:
            sources: 源配置列表，每个配置包含：
                - path: 路径（文件或目录）
                - format: 日志格式（可选）
                - encoding: 编码（可选）
                - recursive: 是否递归（可选）
                - file_patterns: 文件模式（可选）
                
        Yields:
            LogEntry: 解析后的日志条目
        """
        for source in sources:
            path = source.get('path', '')
            if not path:
                self.logger.warning("源配置缺少path字段，跳过")
                continue
            
            log_format_str = source.get('format', 'auto').upper()
            try:
                log_format = LogFormat(log_format_str.lower())
            except ValueError:
                log_format = LogFormat.AUTO
            
            encoding = source.get('encoding', 'utf-8')
            recursive = source.get('recursive', True)
            file_patterns = source.get('file_patterns', ["*.log", "*.txt"])
            
            if os.path.isfile(path):
                yield from self.read_file(path, log_format, encoding)
            elif os.path.isdir(path):
                yield from self.read_directory(path, log_format, encoding, recursive, file_patterns)
            else:
                self.logger.warning(f"路径不存在或无法访问: {path}")
    
    def reset_incremental_position(self, file_path: str = None) -> None:
        """
        重置增量读取位置
        
        Args:
            file_path: 文件路径，如果为None则重置所有文件的位置
        """
        if file_path:
            if file_path in self.file_positions:
                del self.file_positions[file_path]
                self.logger.info(f"已重置文件的增量读取位置: {file_path}")
        else:
            self.file_positions.clear()
            self.logger.info("已重置所有文件的增量读取位置")
