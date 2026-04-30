"""
日志分级分类模块
Log Classification Module

功能：
- 日志级别分类（DEBUG/INFO/WARNING/ERROR/CRITICAL）
- 日志内容分类（系统、网络、数据库、应用等）
- 日志来源分类
- 提供分类统计功能

重构说明：
- 使用 constants.py 中统一的 LOG_LEVEL_VALUES 定义
- 避免重复定义，便于统一维护
"""

import re
import logging
import warnings
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, field
from enum import Enum
from collections import defaultdict

from .log_reader import LogEntry
from ..constants import LogLevel, LOG_LEVEL_VALUES


class LogCategory(Enum):
    """日志分类枚举"""
    SYSTEM = "system"           # 系统日志
    NETWORK = "network"         # 网络日志
    DATABASE = "database"       # 数据库日志
    APPLICATION = "application" # 应用日志
    SECURITY = "security"       # 安全日志
    PERFORMANCE = "performance" # 性能日志
    BUSINESS = "business"       # 业务日志
    UNKNOWN = "unknown"         # 未知分类


@dataclass
class ClassificationResult:
    """分类结果数据类"""
    log_entry: LogEntry
    level: str
    level_value: int
    category: LogCategory
    sub_category: str = ""
    tags: List[str] = field(default_factory=list)
    confidence: float = 0.0


class LogClassifier:
    """
    日志分类器
    
    负责对日志进行分级和分类，
    包括级别识别、内容分类、来源分类等。
    
    重构说明：
    - 使用 constants.LOG_LEVEL_VALUES 作为唯一的日志级别定义
    - 保持 LEVEL_VALUES 属性用于向后兼容（标记为弃用）
    """
    
    @property
    def LEVEL_VALUES(self) -> Dict[str, int]:
        """
        日志级别数值映射（向后兼容）
        
        注意：新代码应直接使用 constants.LOG_LEVEL_VALUES
        此属性保留用于向后兼容，将在未来版本中移除
        """
        warnings.warn(
            "LogClassifier.LEVEL_VALUES 已弃用，请直接使用 constants.LOG_LEVEL_VALUES",
            DeprecationWarning,
            stacklevel=2
        )
        return LOG_LEVEL_VALUES.copy()
    
    # 类变量（用于向后兼容，不推荐直接访问）
    # 新代码应使用 constants.LOG_LEVEL_VALUES
    _LEVEL_VALUES = LOG_LEVEL_VALUES
    
    # 分类关键词映射
    CATEGORY_KEYWORDS = {
        LogCategory.SYSTEM: [
            'system', 'os', 'kernel', 'boot', 'shutdown', 'service', 'daemon',
            'process', 'cpu', 'memory', 'disk', 'filesystem', 'driver', 'hardware',
            'registry', 'dll', 'exe', 'service', '进程', '系统', '内核', '驱动',
            '内存', '磁盘', 'CPU'
        ],
        LogCategory.NETWORK: [
            'network', 'socket', 'connection', 'connect', 'disconnect', 'timeout',
            'dns', 'tcp', 'udp', 'http', 'https', 'ftp', 'ssh', 'telnet', 'ping',
            'route', 'firewall', 'proxy', 'load balancer', '网卡', '网络', '连接',
            '超时', '端口', '防火墙', '代理'
        ],
        LogCategory.DATABASE: [
            'database', 'db', 'sql', 'mysql', 'postgres', 'oracle', 'mongo', 'mongodb',
            'redis', 'query', 'transaction', 'commit', 'rollback', 'connection pool',
            'deadlock', 'index', 'table', 'schema', '存储过程', '数据库', '查询',
            '事务', '死锁', '表', '索引'
        ],
        LogCategory.APPLICATION: [
            'application', 'app', 'webapp', 'api', 'rest', 'graphql', 'service',
            'controller', 'handler', 'middleware', 'filter', 'interceptor', 'servlet',
            'jsp', 'asp', 'php', 'node', 'nodejs', 'python', 'java', 'c#', 'dotnet',
            '应用', '服务', '接口', '控制器', '中间件'
        ],
        LogCategory.SECURITY: [
            'security', 'auth', 'authentication', 'authorization', 'login', 'logout',
            'token', 'jwt', 'session', 'cookie', 'csrf', 'xss', 'sql injection',
            'attack', 'intrusion', 'vulnerability', 'hack', 'encrypt', 'decrypt',
            'ssl', 'tls', 'certificate', '安全', '认证', '授权', '登录', '加密',
            '解密', '证书', '漏洞', '攻击'
        ],
        LogCategory.PERFORMANCE: [
            'performance', 'latency', 'throughput', 'response time', 'slow', 'fast',
            'optimize', 'benchmark', 'profiling', 'gc', 'garbage collection',
            'memory leak', 'cpu usage', 'memory usage', '性能', '延迟', '吞吐量',
            '响应时间', '慢', '优化', '内存泄漏', 'CPU使用率', '内存使用率'
        ],
        LogCategory.BUSINESS: [
            'order', 'payment', 'transaction', 'user', 'customer', 'product', 'inventory',
            'shipping', 'delivery', 'invoice', 'receipt', 'subscription', '会员', '订单',
            '支付', '交易', '用户', '客户', '产品', '库存', '发货', '物流', '发票'
        ]
    }
    
    # 子分类关键词
    SUB_CATEGORY_KEYWORDS = {
        'connection_error': ['connection refused', 'connection reset', 'connection failed',
                             '连接被拒绝', '连接重置', '连接失败'],
        'timeout_error': ['timeout', 'timed out', '超时'],
        'authentication_error': ['authentication failed', 'auth failed', 'invalid credentials',
                                 '认证失败', '凭证无效', '用户名或密码错误'],
        'permission_error': ['permission denied', 'access denied', 'forbidden',
                             '权限不足', '访问被拒绝', '禁止访问'],
        'resource_not_found': ['not found', '404', '不存在', '找不到'],
        'data_error': ['data error', 'invalid data', 'corrupted data',
                       '数据错误', '无效数据', '数据损坏'],
        'configuration_error': ['config error', 'configuration error', 'invalid config',
                                '配置错误', '无效配置'],
    }
    
    def __init__(self):
        """
        初始化日志分类器
        """
        self.logger = logging.getLogger(__name__)
        
        # 编译正则表达式以提高性能
        self._compile_category_patterns()
    
    def _compile_category_patterns(self):
        """
        编译分类正则表达式
        """
        self.category_patterns = {}
        
        for category, keywords in self.CATEGORY_KEYWORDS.items():
            # 创建关键词的正则表达式模式（不区分大小写）
            pattern = re.compile(
                r'\b(' + '|'.join(re.escape(kw) for kw in keywords) + r')\b',
                re.IGNORECASE
            )
            self.category_patterns[category] = pattern
        
        # 编译子分类模式
        self.sub_category_patterns = {}
        for sub_category, keywords in self.SUB_CATEGORY_KEYWORDS.items():
            pattern = re.compile(
                r'(' + '|'.join(re.escape(kw) for kw in keywords) + r')',
                re.IGNORECASE
            )
            self.sub_category_patterns[sub_category] = pattern
    
    def classify_level(self, log_entry: LogEntry) -> tuple:
        """
        对日志进行级别分类
        
        Args:
            log_entry: 日志条目
            
        Returns:
            tuple: (级别名称, 级别数值)
        """
        level = log_entry.level.upper() if log_entry.level else 'UNKNOWN'
        
        # 如果解析出的级别是已知的，直接使用
        if level in LOG_LEVEL_VALUES:
            return level, LOG_LEVEL_VALUES[level]
        
        # 尝试从消息中识别级别
        message = log_entry.message.upper()
        raw_line = log_entry.raw_line.upper()
        
        # 检查常见的级别关键词
        level_keywords = [
            ('CRITICAL', ['CRITICAL', 'FATAL', 'EMERGENCY']),
            ('ERROR', ['ERROR', 'FAILED', 'FAILURE', 'EXCEPTION']),
            ('WARNING', ['WARNING', 'WARN', 'ALERT', 'NOTICE']),
            ('INFO', ['INFO', 'INFORMATION', 'LOG']),
            ('DEBUG', ['DEBUG', 'TRACE', 'VERBOSE'])
        ]
        
        for level_name, keywords in level_keywords:
            for keyword in keywords:
                if keyword in message or keyword in raw_line:
                    return level_name, LOG_LEVEL_VALUES[level_name]
        
        # 默认级别
        return 'UNKNOWN', LOG_LEVEL_VALUES['UNKNOWN']
    
    def classify_category(self, log_entry: LogEntry) -> tuple:
        """
        对日志进行内容分类
        
        Args:
            log_entry: 日志条目
            
        Returns:
            tuple: (主分类, 子分类, 标签列表, 置信度)
        """
        text = f"{log_entry.message} {log_entry.raw_line} {log_entry.module}"
        text_lower = text.lower()
        
        category_scores = defaultdict(float)
        
        # 检查每个分类的关键词匹配
        for category, pattern in self.category_patterns.items():
            matches = pattern.findall(text_lower)
            if matches:
                # 根据匹配数量和关键词重要性计算得分
                score = len(matches) * 0.2
                # 部分关键词权重更高
                high_weight_keywords = {
                    LogCategory.SYSTEM: ['kernel', 'crash', 'panic'],
                    LogCategory.NETWORK: ['connection refused', 'timeout'],
                    LogCategory.DATABASE: ['deadlock', 'sql exception'],
                    LogCategory.SECURITY: ['attack', 'vulnerability', 'unauthorized'],
                    LogCategory.PERFORMANCE: ['memory leak', 'slow query']
                }
                if category in high_weight_keywords:
                    for hw_kw in high_weight_keywords[category]:
                        if hw_kw in text_lower:
                            score += 0.3
                
                category_scores[category] = score
        
        # 确定最佳分类
        if category_scores:
            best_category = max(category_scores.keys(), key=lambda k: category_scores[k])
            confidence = min(1.0, category_scores[best_category])
            
            # 识别子分类
            sub_category = self._identify_sub_category(text_lower)
            
            # 生成标签
            tags = self._generate_tags(log_entry, best_category, sub_category)
            
            return best_category, sub_category, tags, confidence
        else:
            # 没有匹配的分类
            return LogCategory.UNKNOWN, "", [], 0.0
    
    def _identify_sub_category(self, text_lower: str) -> str:
        """
        识别子分类
        
        Args:
            text_lower: 小写的日志文本
            
        Returns:
            str: 子分类名称
        """
        for sub_category, pattern in self.sub_category_patterns.items():
            if pattern.search(text_lower):
                return sub_category
        return ""
    
    def _generate_tags(self, log_entry: LogEntry, category: LogCategory, 
                       sub_category: str) -> List[str]:
        """
        生成标签
        
        Args:
            log_entry: 日志条目
            category: 主分类
            sub_category: 子分类
            
        Returns:
            List[str]: 标签列表
        """
        tags = [category.value]
        
        if sub_category:
            tags.append(sub_category)
        
        # 添加级别标签
        level = log_entry.level.lower()
        if level and level != 'unknown':
            tags.append(f"level:{level}")
        
        # 添加模块标签
        if log_entry.module:
            tags.append(f"module:{log_entry.module.lower()}")
        
        return tags
    
    def classify(self, log_entry: LogEntry) -> ClassificationResult:
        """
        对日志进行完整分类（级别 + 内容）
        
        Args:
            log_entry: 日志条目
            
        Returns:
            ClassificationResult: 分类结果
        """
        # 级别分类
        level, level_value = self.classify_level(log_entry)
        
        # 内容分类
        category, sub_category, tags, confidence = self.classify_category(log_entry)
        
        # 如果日志条目中已经有解析出的级别，优先使用
        if log_entry.level and log_entry.level.upper() != 'UNKNOWN':
            level = log_entry.level.upper()
            level_value = LOG_LEVEL_VALUES.get(level, -1)
        
        return ClassificationResult(
            log_entry=log_entry,
            level=level,
            level_value=level_value,
            category=category,
            sub_category=sub_category,
            tags=tags,
            confidence=confidence
        )
    
    def classify_batch(self, log_entries: List[LogEntry]) -> List[ClassificationResult]:
        """
        批量分类日志
        
        Args:
            log_entries: 日志条目列表
            
        Returns:
            List[ClassificationResult]: 分类结果列表
        """
        results = []
        for entry in log_entries:
            result = self.classify(entry)
            results.append(result)
        
        return results
    
    def get_statistics(self, classification_results: List[ClassificationResult]) -> Dict[str, Any]:
        """
        获取分类统计信息
        
        Args:
            classification_results: 分类结果列表
            
        Returns:
            Dict[str, Any]: 统计信息
        """
        stats = {
            'total': len(classification_results),
            'by_level': defaultdict(int),
            'by_category': defaultdict(int),
            'by_sub_category': defaultdict(int),
            'top_tags': defaultdict(int)
        }
        
        for result in classification_results:
            # 按级别统计
            stats['by_level'][result.level] += 1
            
            # 按分类统计
            stats['by_category'][result.category.value] += 1
            
            # 按子分类统计
            if result.sub_category:
                stats['by_sub_category'][result.sub_category] += 1
            
            # 标签统计
            for tag in result.tags:
                stats['top_tags'][tag] += 1
        
        # 转换为普通字典
        stats['by_level'] = dict(stats['by_level'])
        stats['by_category'] = dict(stats['by_category'])
        stats['by_sub_category'] = dict(stats['by_sub_category'])
        
        # 获取前10个标签
        sorted_tags = sorted(stats['top_tags'].items(), key=lambda x: x[1], reverse=True)
        stats['top_tags'] = dict(sorted_tags[:10])
        
        return stats
    
    def filter_by_level(self, classification_results: List[ClassificationResult], 
                        min_level: str) -> List[ClassificationResult]:
        """
        按级别过滤分类结果
        
        Args:
            classification_results: 分类结果列表
            min_level: 最低级别（包含）
            
        Returns:
            List[ClassificationResult]: 过滤后的结果
        """
        min_value = LOG_LEVEL_VALUES.get(min_level.upper(), -1)
        
        return [
            result for result in classification_results
            if result.level_value >= min_value
        ]
    
    def filter_by_category(self, classification_results: List[ClassificationResult],
                           categories: List[LogCategory]) -> List[ClassificationResult]:
        """
        按分类过滤分类结果
        
        Args:
            classification_results: 分类结果列表
            categories: 要保留的分类列表
            
        Returns:
            List[ClassificationResult]: 过滤后的结果
        """
        return [
            result for result in classification_results
            if result.category in categories
        ]
