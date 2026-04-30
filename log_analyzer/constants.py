"""
系统常量定义模块
System Constants Module

统一管理系统中的常量定义，避免重复定义和不一致。
"""

from enum import Enum
from typing import Dict, List, Tuple, Any


class LogLevel(Enum):
    """
    日志级别枚举
    
    统一定义所有模块使用的日志级别
    """
    DEBUG = 0
    INFO = 1
    NOTICE = 2
    WARNING = 3
    WARN = 3
    ERROR = 4
    CRITICAL = 5
    FATAL = 5
    UNKNOWN = -1
    
    @classmethod
    def from_string(cls, level_str: str) -> 'LogLevel':
        """
        从字符串转换为日志级别
        
        Args:
            level_str: 日志级别字符串
            
        Returns:
            LogLevel: 日志级别枚举值
        """
        level_map = {
            'DEBUG': cls.DEBUG,
            'INFO': cls.INFO,
            'NOTICE': cls.NOTICE,
            'WARNING': cls.WARNING,
            'WARN': cls.WARNING,
            'ERROR': cls.ERROR,
            'CRITICAL': cls.CRITICAL,
            'FATAL': cls.FATAL,
        }
        return level_map.get(level_str.upper(), cls.UNKNOWN)
    
    @classmethod
    def to_string(cls, level: 'LogLevel') -> str:
        """
        将日志级别转换为字符串
        
        Args:
            level: 日志级别枚举值
            
        Returns:
            str: 日志级别字符串
        """
        reverse_map = {
            cls.DEBUG: 'DEBUG',
            cls.INFO: 'INFO',
            cls.NOTICE: 'NOTICE',
            cls.WARNING: 'WARNING',
            cls.ERROR: 'ERROR',
            cls.CRITICAL: 'CRITICAL',
            cls.FATAL: 'FATAL',
            cls.UNKNOWN: 'UNKNOWN',
        }
        return reverse_map.get(level, 'UNKNOWN')


# 日志级别数值映射（用于兼容性）
LOG_LEVEL_VALUES: Dict[str, int] = {
    'DEBUG': 0,
    'INFO': 1,
    'NOTICE': 2,
    'WARNING': 3,
    'WARN': 3,
    'ERROR': 4,
    'CRITICAL': 5,
    'FATAL': 5,
    'UNKNOWN': -1
}


class AnomalyType(Enum):
    """
    异常类型枚举
    
    统一定义所有模块使用的异常类型
    """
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
    """
    异常严重程度枚举
    
    统一定义所有模块使用的异常严重程度
    """
    CRITICAL = 5   # 严重：系统不可用，需要立即处理
    HIGH = 4       # 高：主要功能受影响
    MEDIUM = 3     # 中：次要功能受影响
    LOW = 2        # 低：轻微问题，不影响主要功能
    INFO = 1       # 信息：可能是潜在问题


class AnomalyPatternType(Enum):
    """
    异常模式类型枚举
    
    用于配置文件中的模式分类
    """
    JAVA_EXCEPTION = "java_exception"
    PYTHON_EXCEPTION = "python_exception"
    DOTNET_EXCEPTION = "dotnet_exception"
    GENERAL_EXCEPTION = "general_exception"
    STACK_TRACE = "stack_trace"
    CONNECTION_ERROR = "connection_error"
    TIMEOUT = "timeout"
    MEMORY_ERROR = "memory_error"
    SECURITY_VIOLATION = "security_violation"
    PERFORMANCE_ISSUE = "performance_issue"
    DATA_CORRUPTION = "data_corruption"
    CONFIGURATION_ERROR = "configuration_error"
    ERROR_CODE = "error_code"


# 默认异常模式配置（用于生成配置文件）
DEFAULT_ANOMALY_PATTERNS: Dict[str, List[Dict[str, Any]]] = {
    "java_exception": [
        {
            "name": "Java标准异常",
            "pattern": r'(?:java\.(?:lang|io|net|sql|util|security)\.)+([A-Z][a-zA-Z0-9]*(?:Exception|Error))',
            "anomaly_type": "exception",
            "confidence": 0.9
        },
        {
            "name": "Java EE异常",
            "pattern": r'(?:javax?\.(?:servlet|ejb|persistence|ws)\.)+([A-Z][a-zA-Z0-9]*(?:Exception|Error))',
            "anomaly_type": "exception",
            "confidence": 0.9
        },
        {
            "name": "第三方框架异常",
            "pattern": r'(?:org\.(?:springframework|apache|hibernate)\.)+([A-Z][a-zA-Z0-9]*(?:Exception|Error))',
            "anomaly_type": "exception",
            "confidence": 0.85
        }
    ],
    "python_exception": [
        {
            "name": "Python堆栈跟踪开始",
            "pattern": r'Traceback\s*\(most\s+recent\s+call\s+last\):',
            "anomaly_type": "stack_trace",
            "confidence": 0.95
        },
        {
            "name": "Python错误",
            "pattern": r'([A-Z][a-zA-Z0-9]*Error):',
            "anomaly_type": "exception",
            "confidence": 0.85
        },
        {
            "name": "Python异常",
            "pattern": r'([A-Z][a-zA-Z0-9]*Exception):',
            "anomaly_type": "exception",
            "confidence": 0.85
        }
    ],
    "dotnet_exception": [
        {
            "name": ".NET系统异常",
            "pattern": r'(?:System\.)+([A-Z][a-zA-Z0-9]*(?:Exception|Error))',
            "anomaly_type": "exception",
            "confidence": 0.9
        },
        {
            "name": ".NET异常链标记",
            "pattern": r'---\s+End\s+of\s+stack\s+trace\s+from\s+previous\s+location\s+---',
            "anomaly_type": "stack_trace",
            "confidence": 0.9
        }
    ],
    "general_exception": [
        {
            "name": "通用异常关键词",
            "pattern": r'\b(?:Exception|Error|Failure|Failed)\b',
            "anomaly_type": "error",
            "confidence": 0.5
        },
        {
            "name": "严重错误关键词",
            "pattern": r'\b(?:Fatal|Critical)\b',
            "anomaly_type": "error",
            "confidence": 0.6
        }
    ],
    "stack_trace": [
        {
            "name": "Java堆栈帧",
            "pattern": r'\s*at\s+([a-zA-Z0-9_.$]+)\.([a-zA-Z0-9_$<>]+)\(([^:]*):?(\d*)\)',
            "anomaly_type": "stack_trace",
            "language": "java",
            "confidence": 0.9
        },
        {
            "name": "Python堆栈帧",
            "pattern": r'\s*File\s+"([^"]+)",\s+line\s+(\d+),?\s+in\s+([a-zA-Z0-9_]+)',
            "anomaly_type": "stack_trace",
            "language": "python",
            "confidence": 0.9
        },
        {
            "name": ".NET堆栈帧",
            "pattern": r'\s*at\s+([a-zA-Z0-9_.]+)\.([a-zA-Z0-9_]+)\(([^)]*)\)',
            "anomaly_type": "stack_trace",
            "language": "dotnet",
            "confidence": 0.85
        },
        {
            "name": "C/C++堆栈帧",
            "pattern": r'\s*#\d+\s+0x[0-9a-fA-F]+\s+in\s+([a-zA-Z0-9_]+)',
            "anomaly_type": "stack_trace",
            "language": "cpp",
            "confidence": 0.8
        }
    ],
    "connection_error": [
        {
            "name": "连接被拒绝/重置",
            "pattern": r'Connection\s+(?:refused|reset|timed\s*out|failed|lost)',
            "anomaly_type": "connection_error",
            "confidence": 0.8
        },
        {
            "name": "被拒绝的连接",
            "pattern": r'(?:refused|reset).*connection',
            "anomaly_type": "connection_error",
            "confidence": 0.8
        },
        {
            "name": "无法连接",
            "pattern": r'Could\s+not\s+connect',
            "anomaly_type": "connection_error",
            "confidence": 0.8
        },
        {
            "name": "网络错误",
            "pattern": r'Network\s+(?:error|failure|unreachable)',
            "anomaly_type": "connection_error",
            "confidence": 0.8
        },
        {
            "name": "Socket错误",
            "pattern": r'(?:Socket|Bind|Listen).*(?:error|exception|failed)',
            "anomaly_type": "connection_error",
            "confidence": 0.8
        }
    ],
    "timeout": [
        {
            "name": "超时关键词",
            "pattern": r'\b(?:Timeout|Timed[_\s-]?out)\b',
            "anomaly_type": "timeout",
            "confidence": 0.8
        },
        {
            "name": "操作超时",
            "pattern": r'(?:Read|Write|Connection|Request).*(?:timeout|timed\s*out)',
            "anomaly_type": "timeout",
            "confidence": 0.85
        },
        {
            "name": "操作过期",
            "pattern": r'Operation\s+(?:timed\s*out|expired)',
            "anomaly_type": "timeout",
            "confidence": 0.8
        }
    ],
    "memory_error": [
        {
            "name": "内存不足",
            "pattern": r'(?:OutOfMemory|Memory\s+Leak|Heap\s+Space)',
            "anomaly_type": "memory_error",
            "confidence": 0.95
        },
        {
            "name": "Java堆空间",
            "pattern": r'Java heap space',
            "anomaly_type": "memory_error",
            "confidence": 0.95
        },
        {
            "name": "GC超限",
            "pattern": r'GC\s+(?:overhead\s+limit\s+exceeded|allocation\s+failure)',
            "anomaly_type": "memory_error",
            "confidence": 0.9
        },
        {
            "name": "栈溢出",
            "pattern": r'(?:Stack\s+Overflow|StackOverflowError)',
            "anomaly_type": "memory_error",
            "confidence": 0.95
        },
        {
            "name": "无法分配内存",
            "pattern": r'Cannot\s+allocate\s+memory',
            "anomaly_type": "memory_error",
            "confidence": 0.9
        }
    ],
    "security_violation": [
        {
            "name": "安全/权限错误",
            "pattern": r'(?:Security|Permission|Access).*(?:Exception|Error|Denied|Violation)',
            "anomaly_type": "security_violation",
            "confidence": 0.85
        },
        {
            "name": "认证失败",
            "pattern": r'(?:Unauthorized|Forbidden|Authentication\s+Failed)',
            "anomaly_type": "security_violation",
            "confidence": 0.85
        },
        {
            "name": "无效凭证",
            "pattern": r'(?:Invalid|Expired).*(?:Token|Credential|Certificate)',
            "anomaly_type": "security_violation",
            "confidence": 0.8
        },
        {
            "name": "攻击检测",
            "pattern": r'(?:SQL\s+Injection|XSS|CSRF|Attack)',
            "anomaly_type": "security_violation",
            "confidence": 0.9
        }
    ],
    "performance_issue": [
        {
            "name": "慢查询/请求",
            "pattern": r'(?:Slow|Long).*(?:query|request|response)',
            "anomaly_type": "performance_issue",
            "confidence": 0.7
        },
        {
            "name": "资源使用过高",
            "pattern": r'(?:High|Excessive).*(?:CPU|Memory|Latency)',
            "anomaly_type": "performance_issue",
            "confidence": 0.7
        },
        {
            "name": "性能关键词",
            "pattern": r'(?:Performance|Degradation|Bottleneck)',
            "anomaly_type": "performance_issue",
            "confidence": 0.7
        },
        {
            "name": "死锁/线程阻塞",
            "pattern": r'(?:Deadlock|Lock\s+contention|Thread\s+blocked)',
            "anomaly_type": "performance_issue",
            "confidence": 0.85
        }
    ],
    "data_corruption": [
        {
            "name": "数据损坏",
            "pattern": r'(?:Data|Database).*(?:Corrupt|Corruption|Invalid)',
            "anomaly_type": "data_corruption",
            "confidence": 0.8
        },
        {
            "name": "完整性约束",
            "pattern": r'(?:Integrity|Constraint).*(?:violation|error|failed)',
            "anomaly_type": "data_corruption",
            "confidence": 0.8
        },
        {
            "name": "主键/唯一约束",
            "pattern": r'(?:Duplicate\s+key|Primary\s+key|Unique\s+constraint)',
            "anomaly_type": "data_corruption",
            "confidence": 0.8
        }
    ],
    "configuration_error": [
        {
            "name": "配置错误",
            "pattern": r'(?:Config|Configuration).*(?:error|exception|invalid|missing)',
            "anomaly_type": "configuration_error",
            "confidence": 0.75
        },
        {
            "name": "属性缺失",
            "pattern": r'(?:Missing|Invalid).*(?:property|setting|parameter|environment)',
            "anomaly_type": "configuration_error",
            "confidence": 0.75
        },
        {
            "name": "类/模块未找到",
            "pattern": r'ClassNotFound|NoClassDefFound|ModuleNotFound',
            "anomaly_type": "configuration_error",
            "confidence": 0.8
        }
    ],
    "error_code": [
        {
            "name": "错误码格式1",
            "pattern": r'\b(?:ERR|ERROR|E)_\w+\b',
            "confidence": 0.7
        },
        {
            "name": "错误码格式2",
            "pattern": r'\b[A-Z]{2,5}-?\d{3,5}\b',
            "confidence": 0.7
        },
        {
            "name": "HTTP状态码",
            "pattern": r'\bHTTP/\d\.\d\s+(\d{3})\b',
            "confidence": 0.8
        },
        {
            "name": "退出码",
            "pattern": r'\bExit\s+code\s+(\d+)\b',
            "confidence": 0.7
        }
    ]
}
