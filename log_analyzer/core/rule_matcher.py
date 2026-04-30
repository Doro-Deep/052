"""
关键词规则匹配模块
Rule Matcher Module

功能：
- 关键词匹配
- 正则表达式匹配
- 日志级别匹配
- 组合规则匹配
- 提供匹配结果和高亮标记
"""

import re
import logging
from typing import Dict, Any, List, Optional, Pattern
from dataclasses import dataclass, field
from datetime import datetime

from .log_reader import LogEntry
from .log_classifier import ClassificationResult
from ..config.rule_manager import Rule, RuleType, AlertLevel


@dataclass
class MatchResult:
    """
    规则匹配结果数据类
    """
    rule: Rule
    log_entry: LogEntry
    matched: bool
    match_position: tuple = None  # (start_index, end_index)
    matched_text: str = ""
    capture_groups: List[str] = field(default_factory=list)
    match_time: datetime = None
    
    def __post_init__(self):
        if self.match_time is None:
            self.match_time = datetime.now()


class RuleMatcher:
    """
    规则匹配器
    
    负责根据配置的规则对日志进行匹配，
    支持关键词、正则表达式、日志级别等多种匹配方式。
    """
    
    def __init__(self):
        """
        初始化规则匹配器
        """
        self.logger = logging.getLogger(__name__)
        self._compiled_patterns: Dict[str, Pattern] = {}  # 缓存编译后的正则表达式
    
    def _compile_pattern(self, rule: Rule) -> Optional[Pattern]:
        """
        编译规则的匹配模式
        
        Args:
            rule: 规则对象
            
        Returns:
            Optional[Pattern]: 编译后的正则表达式对象，编译失败返回None
        """
        # 检查缓存
        if rule.id in self._compiled_patterns:
            return self._compiled_patterns[rule.id]
        
        try:
            if rule.type == RuleType.KEYWORD:
                # 关键词匹配：转换为正则表达式（支持单词边界）
                pattern = re.compile(
                    r'\b' + re.escape(rule.pattern) + r'\b',
                    re.IGNORECASE
                )
            elif rule.type == RuleType.REGEX:
                # 正则表达式匹配：直接编译
                pattern = re.compile(rule.pattern, re.IGNORECASE)
            else:
                # 其他类型不需要正则表达式
                pattern = None
            
            # 缓存编译结果
            if pattern:
                self._compiled_patterns[rule.id] = pattern
            
            return pattern
        except re.error as e:
            self.logger.error(f"规则 {rule.id} 的正则表达式编译失败: {e}")
            return None
    
    def match_keyword(self, rule: Rule, log_entry: LogEntry,
                      pattern: Pattern = None) -> MatchResult:
        """
        关键词匹配
        
        Args:
            rule: 规则对象
            log_entry: 日志条目
            pattern: 预编译的正则表达式模式
            
        Returns:
            MatchResult: 匹配结果
        """
        if pattern is None:
            pattern = self._compile_pattern(rule)
        
        if pattern is None:
            return MatchResult(
                rule=rule,
                log_entry=log_entry,
                matched=False
            )
        
        # 在日志消息和原始行中搜索
        search_text = f"{log_entry.message} {log_entry.raw_line}"
        match = pattern.search(search_text)
        
        if match:
            return MatchResult(
                rule=rule,
                log_entry=log_entry,
                matched=True,
                match_position=(match.start(), match.end()),
                matched_text=match.group(0),
                capture_groups=list(match.groups()) if match.groups() else []
            )
        
        return MatchResult(
            rule=rule,
            log_entry=log_entry,
            matched=False
        )
    
    def match_regex(self, rule: Rule, log_entry: LogEntry,
                    pattern: Pattern = None) -> MatchResult:
        """
        正则表达式匹配
        
        Args:
            rule: 规则对象
            log_entry: 日志条目
            pattern: 预编译的正则表达式模式
            
        Returns:
            MatchResult: 匹配结果
        """
        if pattern is None:
            pattern = self._compile_pattern(rule)
        
        if pattern is None:
            return MatchResult(
                rule=rule,
                log_entry=log_entry,
                matched=False
            )
        
        # 在日志消息和原始行中搜索
        search_text = f"{log_entry.message} {log_entry.raw_line}"
        match = pattern.search(search_text)
        
        if match:
            return MatchResult(
                rule=rule,
                log_entry=log_entry,
                matched=True,
                match_position=(match.start(), match.end()),
                matched_text=match.group(0),
                capture_groups=list(match.groups()) if match.groups() else []
            )
        
        return MatchResult(
            rule=rule,
            log_entry=log_entry,
            matched=False
        )
    
    def match_level(self, rule: Rule, log_entry: LogEntry,
                    classification: ClassificationResult = None) -> MatchResult:
        """
        日志级别匹配
        
        Args:
            rule: 规则对象
            log_entry: 日志条目
            classification: 分类结果（可选）
            
        Returns:
            MatchResult: 匹配结果
        """
        # 获取日志级别值
        if classification:
            log_level_value = classification.level_value
        else:
            # 从日志条目获取级别
            level_map = {
                'DEBUG': 0,
                'INFO': 1,
                'NOTICE': 2,
                'WARNING': 3,
                'WARN': 3,
                'ERROR': 4,
                'CRITICAL': 5,
                'FATAL': 5
            }
            log_level_value = level_map.get(log_entry.level.upper(), -1)
        
        # 规则的严重级别
        rule_level_value = rule.severity.value
        
        # 如果日志级别大于等于规则级别，则匹配
        if log_level_value >= rule_level_value:
            return MatchResult(
                rule=rule,
                log_entry=log_entry,
                matched=True,
                matched_text=f"级别匹配: {log_entry.level} >= {rule.severity.name}"
            )
        
        return MatchResult(
            rule=rule,
            log_entry=log_entry,
            matched=False
        )
    
    def match_anomaly(self, rule: Rule, log_entry: LogEntry) -> MatchResult:
        """
        异常模式匹配
        
        这是一种特殊的匹配类型，用于识别常见的异常模式，
        如堆栈跟踪、错误码等。
        
        Args:
            rule: 规则对象
            log_entry: 日志条目
            
        Returns:
            MatchResult: 匹配结果
        """
        # 预定义的异常模式
        anomaly_patterns = [
            # Java异常堆栈
            (r'(?:java\.[a-zA-Z_][a-zA-Z0-9_]*\.)+(?:Exception|Error)', 'Java异常'),
            # Python异常
            (r'(?:[a-zA-Z_][a-zA-Z0-9_]*\.)*[A-Z][a-zA-Z0-9]*Error', 'Python错误'),
            (r'(?:[a-zA-Z_][a-zA-Z0-9_]*\.)*[A-Z][a-zA-Z0-9]*Exception', 'Python异常'),
            # 堆栈跟踪标记
            (r'at\s+[a-zA-Z_][a-zA-Z0-9_$]*\.[a-zA-Z_][a-zA-Z0-9_$]*', '堆栈跟踪'),
            (r'Caused by:', '异常链'),
            # 错误码
            (r'\b(?:50[0-9]|4[0-9]{2})\b', 'HTTP错误码'),
            (r'\b(?:ERR|ERROR)_\w+\b', '错误代码'),
            # 连接错误
            (r'(?:connection|connect).*(?:refused|reset|timed?\s*out|failed)', '连接错误'),
            (r'(?:timeout|timed?\s*out)', '超时错误'),
        ]
        
        search_text = f"{log_entry.message} {log_entry.raw_line}"
        
        for pattern, description in anomaly_patterns:
            match = re.search(pattern, search_text, re.IGNORECASE)
            if match:
                return MatchResult(
                    rule=rule,
                    log_entry=log_entry,
                    matched=True,
                    match_position=(match.start(), match.end()),
                    matched_text=f"{description}: {match.group(0)}",
                    capture_groups=list(match.groups()) if match.groups() else []
                )
        
        return MatchResult(
            rule=rule,
            log_entry=log_entry,
            matched=False
        )
    
    def match_single_rule(self, rule: Rule, log_entry: LogEntry,
                          classification: ClassificationResult = None) -> MatchResult:
        """
        使用单个规则匹配日志
        
        Args:
            rule: 规则对象
            log_entry: 日志条目
            classification: 分类结果（可选）
            
        Returns:
            MatchResult: 匹配结果
        """
        # 检查规则是否启用
        if not rule.enabled:
            return MatchResult(
                rule=rule,
                log_entry=log_entry,
                matched=False
            )
        
        # 根据规则类型选择匹配方式
        if rule.type == RuleType.KEYWORD:
            pattern = self._compile_pattern(rule)
            return self.match_keyword(rule, log_entry, pattern)
        elif rule.type == RuleType.REGEX:
            pattern = self._compile_pattern(rule)
            return self.match_regex(rule, log_entry, pattern)
        elif rule.type == RuleType.LEVEL:
            return self.match_level(rule, log_entry, classification)
        elif rule.type == RuleType.ANOMALY:
            return self.match_anomaly(rule, log_entry)
        else:
            # 未知类型，默认使用关键词匹配
            return self.match_keyword(rule, log_entry)
    
    def match_all_rules(self, rules: List[Rule], log_entry: LogEntry,
                        classification: ClassificationResult = None) -> List[MatchResult]:
        """
        使用所有规则匹配日志
        
        Args:
            rules: 规则列表
            log_entry: 日志条目
            classification: 分类结果（可选）
            
        Returns:
            List[MatchResult]: 匹配结果列表（只包含匹配成功的）
        """
        matched_results = []
        
        for rule in rules:
            result = self.match_single_rule(rule, log_entry, classification)
            if result.matched:
                matched_results.append(result)
        
        return matched_results
    
    def match_batch(self, rules: List[Rule], log_entries: List[LogEntry],
                    classifications: List[ClassificationResult] = None) -> Dict[str, List[MatchResult]]:
        """
        批量匹配日志（保持向后兼容）
        
        重构说明：
        - 原实现：使用 source_file:line_number 作为键
        - 问题：流式日志没有固定文件路径和行号
        - 修复：使用 log_entry.get_identifier() 作为键
        - 新代码建议使用 match_batch_stream() 方法
        
        Args:
            rules: 规则列表
            log_entries: 日志条目列表
            classifications: 分类结果列表（可选，需与log_entries一一对应）
            
        Returns:
            Dict[str, List[MatchResult]]: 以日志条目标识为键的匹配结果字典
        """
        import warnings
        warnings.warn(
            "match_batch() 已弃用，建议使用 match_batch_stream()",
            DeprecationWarning,
            stacklevel=2
        )
        
        results = {}
        
        for i, log_entry in enumerate(log_entries):
            classification = None
            if classifications and i < len(classifications):
                classification = classifications[i]
            
            matched = self.match_all_rules(rules, log_entry, classification)
            if matched:
                # 使用日志条目的唯一标识符作为键
                # 支持流式日志：优先使用 entry_id，其次使用 source_file:line_number
                key = log_entry.get_identifier()
                results[key] = matched
        
        return results
    
    def match_batch_stream(self, rules: List[Rule], log_entries: List[LogEntry],
                           classifications: List[ClassificationResult] = None) -> List[tuple]:
        """
        批量匹配日志（流式友好版本）
        
        重构说明：
        - 新的流式接口，返回列表而非字典
        - 每个元素是 (log_entry, match_results) 元组
        - 不需要使用文件路径和行号作为键
        - 适合流式日志场景（没有固定文件路径和行号）
        
        Args:
            rules: 规则列表
            log_entries: 日志条目列表
            classifications: 分类结果列表（可选，需与log_entries一一对应）
            
        Returns:
            List[Tuple[LogEntry, List[MatchResult]]]: 
                每个匹配成功的日志条目及其匹配结果的列表
                只包含匹配成功的条目
        """
        results = []
        
        for i, log_entry in enumerate(log_entries):
            classification = None
            if classifications and i < len(classifications):
                classification = classifications[i]
            
            matched = self.match_all_rules(rules, log_entry, classification)
            if matched:
                # 返回 (日志条目, 匹配结果) 元组
                # 不依赖文件路径和行号，适合流式日志
                results.append((log_entry, matched))
        
        return results
    
    def highlight_matches(self, text: str, match_results: List[MatchResult]) -> str:
        """
        高亮显示匹配的文本（重构版）
        
        问题分析：
        - 原始实现：从后往前替换，但匹配位置基于原始文本
        - 问题：如果替换后的字符串长度变化（如添加ANSI颜色码），
          重叠匹配会导致位置错乱
        - 例如：文本 "ABCDE" 中匹配 (0,3) 和 (2,5)，即使从后往前替换也会出错
        
        重构方案：
        1. 收集所有有效的替换区间
        2. 合并重叠区间，避免位置冲突
        3. 使用片段构建法：按顺序构建结果字符串，无需偏移量计算
        
        Args:
            text: 原始文本
            match_results: 匹配结果列表
            
        Returns:
            str: 带高亮标记的文本（使用ANSI颜色码）
        """
        try:
            from colorama import Fore, Style
            has_colorama = True
        except ImportError:
            has_colorama = False
        
        if not match_results:
            return text
        
        # 1. 收集所有有效的匹配区间
        intervals = []  # List[Tuple[int, int]] - (start, end)
        for match_result in match_results:
            if not match_result.match_position:
                continue
            
            start, end = match_result.match_position
            # 验证位置有效性
            if start < 0 or end > len(text) or start >= end:
                continue
            
            intervals.append((start, end))
        
        if not intervals:
            return text
        
        # 2. 合并重叠的区间（相邻区间不合并）
        # 按起始位置排序
        intervals.sort(key=lambda x: x[0])
        
        merged = []
        for start, end in intervals:
            if not merged:
                merged.append([start, end])
                continue
            
            last_start, last_end = merged[-1]
            
            # 检查是否重叠（注意：使用 < 而不是 <=）
            # 重叠：start < last_end（共享字符，如 (0,3) 和 (2,5)）
            # 相邻：start == last_end（不共享字符，如 (0,2) 和 (2,4)）
            if start < last_end:
                # 合并：更新结束位置为两者的最大值
                merged[-1][1] = max(last_end, end)
            else:
                # 不重叠或相邻，添加新区间
                merged.append([start, end])
        
        # 转换为tuple
        merged_intervals = [(s, e) for s, e in merged]
        
        # 3. 使用片段构建法构建结果
        # 按顺序遍历文本，在需要高亮的地方插入高亮标记
        result_parts = []
        current_pos = 0
        
        for start, end in merged_intervals:
            # 添加当前位置到start的普通文本
            if start > current_pos:
                result_parts.append(text[current_pos:start])
            
            # 提取并高亮匹配的文本
            matched_text = text[start:end]
            if has_colorama:
                # 使用红色高亮显示匹配的文本
                highlighted = f"{Fore.RED}{Style.BRIGHT}{matched_text}{Style.RESET_ALL}"
            else:
                # 如果没有colorama，使用方括号标记
                highlighted = f"[{matched_text}]"
            
            result_parts.append(highlighted)
            current_pos = end
        
        # 添加剩余的普通文本
        if current_pos < len(text):
            result_parts.append(text[current_pos:])
        
        # 拼接所有部分
        return ''.join(result_parts)
    
    def get_match_statistics(self, match_results: List[MatchResult]) -> Dict[str, Any]:
        """
        获取匹配统计信息
        
        Args:
            match_results: 匹配结果列表
            
        Returns:
            Dict[str, Any]: 统计信息
        """
        stats = {
            'total_matches': len(match_results),
            'by_rule': {},
            'by_severity': {},
            'by_type': {},
            'unique_logs': set()
        }
        
        for result in match_results:
            # 按规则统计
            rule_name = result.rule.name
            if rule_name not in stats['by_rule']:
                stats['by_rule'][rule_name] = 0
            stats['by_rule'][rule_name] += 1
            
            # 按严重级别统计
            severity = result.rule.severity.name
            if severity not in stats['by_severity']:
                stats['by_severity'][severity] = 0
            stats['by_severity'][severity] += 1
            
            # 按类型统计
            rule_type = result.rule.type.value
            if rule_type not in stats['by_type']:
                stats['by_type'][rule_type] = 0
            stats['by_type'][rule_type] += 1
            
            # 统计唯一日志
            log_key = f"{result.log_entry.source_file}:{result.log_entry.line_number}"
            stats['unique_logs'].add(log_key)
        
        # 转换集合为数量
        stats['unique_logs_count'] = len(stats['unique_logs'])
        del stats['unique_logs']
        
        return stats
    
    def clear_pattern_cache(self) -> None:
        """
        清除正则表达式缓存
        """
        self._compiled_patterns.clear()
        self.logger.info("正则表达式缓存已清除")
