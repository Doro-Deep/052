"""
定时扫描监控模块
Scheduler Module

功能：
- 定时扫描日志文件
- 支持定时任务调度
- 支持实时文件监控
- 扫描结果回调处理
"""

import os
import time
import threading
import logging
from typing import Dict, Any, List, Optional, Callable
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime
from collections import defaultdict

try:
    import schedule
    HAS_SCHEDULE = True
except ImportError:
    HAS_SCHEDULE = False
    logging.warning("schedule库未安装，定时任务功能将不可用")

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler, FileSystemEvent
    HAS_WATCHDOG = True
except ImportError:
    HAS_WATCHDOG = False
    logging.warning("watchdog库未安装，实时文件监控功能将不可用")

from .log_reader import LogReader, LogEntry
from .log_classifier import LogClassifier, ClassificationResult
from .rule_matcher import RuleMatcher, MatchResult
from .anomaly_detector import AnomalyDetector, AnomalyInfo
from ..config.rule_manager import Rule, RuleManager


class ScanMode(Enum):
    """扫描模式枚举"""
    ONCE = "once"           # 单次扫描
    SCHEDULED = "scheduled" # 定时扫描
    REAL_TIME = "realtime"  # 实时监控


@dataclass
class ScanResult:
    """扫描结果数据类"""
    scan_id: str
    scan_mode: ScanMode
    start_time: datetime
    end_time: datetime = None
    files_scanned: int = 0
    logs_processed: int = 0
    anomalies_found: int = 0
    rules_matched: int = 0
    log_entries: List[LogEntry] = field(default_factory=list)
    classifications: List[ClassificationResult] = field(default_factory=list)
    match_results: List[MatchResult] = field(default_factory=list)
    anomalies: List[AnomalyInfo] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        return {
            'scan_id': self.scan_id,
            'scan_mode': self.scan_mode.value,
            'start_time': self.start_time.isoformat() if self.start_time else None,
            'end_time': self.end_time.isoformat() if self.end_time else None,
            'duration_seconds': (self.end_time - self.start_time).total_seconds() if self.end_time and self.start_time else 0,
            'files_scanned': self.files_scanned,
            'logs_processed': self.logs_processed,
            'anomalies_found': self.anomalies_found,
            'rules_matched': self.rules_matched,
            'errors': self.errors
        }


class LogFileHandler(FileSystemEventHandler):
    """
    日志文件事件处理器
    
    用于watchdog实时监控文件变化
    """
    
    def __init__(self, scheduler: 'Scheduler', callback: Callable = None):
        """
        初始化文件事件处理器
        
        Args:
            scheduler: 调度器实例
            callback: 文件变化时的回调函数
        """
        self.scheduler = scheduler
        self.callback = callback
        self.logger = logging.getLogger(__name__)
        self._pending_files: Dict[str, float] = {}  # 文件路径 -> 最后修改时间
        self._debounce_seconds = 2.0  # 防抖时间（秒）
    
    def on_modified(self, event: FileSystemEvent):
        """
        文件修改事件处理
        
        Args:
            event: 文件系统事件
        """
        if event.is_directory:
            return
        
        # 记录文件修改时间
        self._pending_files[event.src_path] = time.time()
        self.logger.debug(f"检测到文件修改: {event.src_path}")
    
    def on_created(self, event: FileSystemEvent):
        """
        文件创建事件处理
        
        Args:
            event: 文件系统事件
        """
        if event.is_directory:
            return
        
        self._pending_files[event.src_path] = time.time()
        self.logger.debug(f"检测到新文件: {event.src_path}")
    
    def process_pending(self):
        """
        处理待处理的文件（防抖处理）
        """
        current_time = time.time()
        files_to_process = []
        
        for file_path, last_modified in list(self._pending_files.items()):
            if current_time - last_modified >= self._debounce_seconds:
                files_to_process.append(file_path)
                del self._pending_files[file_path]
        
        if files_to_process and self.callback:
            self.callback(files_to_process)


class Scheduler:
    """
    定时扫描调度器
    
    负责定时扫描日志文件、实时监控文件变化，
    并将扫描结果传递给后续处理模块。
    """
    
    def __init__(self, log_reader: LogReader = None, 
                 log_classifier: LogClassifier = None,
                 rule_matcher: RuleMatcher = None,
                 anomaly_detector: AnomalyDetector = None,
                 rule_manager: RuleManager = None):
        """
        初始化调度器
        
        Args:
            log_reader: 日志读取器
            log_classifier: 日志分类器
            rule_matcher: 规则匹配器
            anomaly_detector: 异常检测器
            rule_manager: 规则管理器
        """
        self.logger = logging.getLogger(__name__)
        
        # 初始化组件
        self.log_reader = log_reader or LogReader()
        self.log_classifier = log_classifier or LogClassifier()
        self.rule_matcher = rule_matcher or RuleMatcher()
        self.anomaly_detector = anomaly_detector or AnomalyDetector()
        self.rule_manager = rule_manager
        
        # 调度状态
        self._running = False
        self._schedule_thread: Optional[threading.Thread] = None
        self._watchdog_observers: List[Observer] = []
        self._file_handler: Optional[LogFileHandler] = None
        
        # 回调函数
        self._on_scan_start: List[Callable] = []
        self._on_scan_complete: List[Callable] = []
        self._on_anomaly_found: List[Callable] = []
        self._on_rule_matched: List[Callable] = []
        self._on_error: List[Callable] = []
        
        # 扫描历史
        self._scan_history: List[ScanResult] = []
        self._max_history_size = 100
        
        # 日志源配置
        self._log_sources: List[Dict[str, Any]] = []
    
    def add_log_source(self, path: str, format: str = "auto", 
                       encoding: str = "utf-8", recursive: bool = True,
                       file_patterns: List[str] = None):
        """
        添加日志源
        
        Args:
            path: 路径（文件或目录）
            format: 日志格式
            encoding: 文件编码
            recursive: 是否递归扫描子目录
            file_patterns: 文件匹配模式
        """
        source = {
            'path': path,
            'format': format,
            'encoding': encoding,
            'recursive': recursive,
            'file_patterns': file_patterns or ["*.log", "*.txt"]
        }
        self._log_sources.append(source)
        self.logger.info(f"已添加日志源: {path}")
    
    def set_log_sources(self, sources: List[Dict[str, Any]]):
        """
        设置日志源列表
        
        Args:
            sources: 日志源配置列表
        """
        self._log_sources = sources
        self.logger.info(f"已设置 {len(sources)} 个日志源")
    
    def register_callback(self, event: str, callback: Callable):
        """
        注册回调函数
        
        Args:
            event: 事件类型（scan_start, scan_complete, anomaly_found, rule_matched, error）
            callback: 回调函数
        """
        callback_map = {
            'scan_start': self._on_scan_start,
            'scan_complete': self._on_scan_complete,
            'anomaly_found': self._on_anomaly_found,
            'rule_matched': self._on_rule_matched,
            'error': self._on_error
        }
        
        if event in callback_map:
            callback_map[event].append(callback)
            self.logger.debug(f"已注册回调函数: {event}")
        else:
            self.logger.warning(f"未知的回调事件类型: {event}")
    
    def _notify_callbacks(self, callbacks: List[Callable], *args, **kwargs):
        """
        通知回调函数
        
        Args:
            callbacks: 回调函数列表
            *args: 位置参数
            **kwargs: 关键字参数
        """
        for callback in callbacks:
            try:
                callback(*args, **kwargs)
            except Exception as e:
                self.logger.error(f"回调函数执行失败: {e}")
    
    def scan(self, incremental: bool = False) -> ScanResult:
        """
        执行单次扫描
        
        Args:
            incremental: 是否增量扫描（只读取新增内容）
            
        Returns:
            ScanResult: 扫描结果
        """
        scan_id = f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        result = ScanResult(
            scan_id=scan_id,
            scan_mode=ScanMode.ONCE,
            start_time=datetime.now()
        )
        
        self.logger.info(f"开始扫描: {scan_id}")
        self._notify_callbacks(self._on_scan_start, result)
        
        try:
            # 获取启用的规则
            rules = []
            if self.rule_manager:
                rules = self.rule_manager.get_enabled_rules()
            
            # 遍历所有日志源
            all_log_entries = []
            
            for source in self._log_sources:
                path = source.get('path', '')
                if not path:
                    continue
                
                try:
                    # 读取日志
                    if os.path.isfile(path):
                        log_entries = list(self.log_reader.read_file(
                            path,
                            log_format=source.get('format', 'auto'),
                            encoding=source.get('encoding', 'utf-8'),
                            incremental=incremental
                        ))
                    elif os.path.isdir(path):
                        log_entries = list(self.log_reader.read_directory(
                            path,
                            log_format=source.get('format', 'auto'),
                            encoding=source.get('encoding', 'utf-8'),
                            recursive=source.get('recursive', True),
                            file_patterns=source.get('file_patterns', ["*.log", "*.txt"]),
                            incremental=incremental
                        ))
                    else:
                        self.logger.warning(f"路径不存在或无法访问: {path}")
                        continue
                    
                    result.files_scanned += 1
                    result.logs_processed += len(log_entries)
                    all_log_entries.extend(log_entries)
                    
                except Exception as e:
                    error_msg = f"扫描日志源失败: {path}，错误: {e}"
                    self.logger.error(error_msg)
                    result.errors.append(error_msg)
                    self._notify_callbacks(self._on_error, error_msg)
            
            # 处理所有日志条目
            if all_log_entries:
                result.log_entries = all_log_entries
                
                # 分类
                classifications = self.log_classifier.classify_batch(all_log_entries)
                result.classifications = classifications
                
                # 规则匹配（使用新的流式接口）
                # match_batch_stream 返回 List[Tuple[LogEntry, List[MatchResult]]]
                # 不依赖文件路径和行号，适合流式日志场景
                if rules:
                    match_list = self.rule_matcher.match_batch_stream(rules, all_log_entries, classifications)
                    for log_entry, matches in match_list:
                        result.match_results.extend(matches)
                        result.rules_matched += len(matches)
                        
                        for match in matches:
                            self._notify_callbacks(self._on_rule_matched, match)
                
                # 异常检测
                anomalies = self.anomaly_detector.detect_batch(all_log_entries, classifications)
                result.anomalies = anomalies
                result.anomalies_found = len(anomalies)
                
                for anomaly in anomalies:
                    self._notify_callbacks(self._on_anomaly_found, anomaly)
            
        except Exception as e:
            error_msg = f"扫描过程中发生错误: {e}"
            self.logger.error(error_msg)
            result.errors.append(error_msg)
            self._notify_callbacks(self._on_error, error_msg)
        
        # 完成扫描
        result.end_time = datetime.now()
        
        # 记录历史
        self._scan_history.append(result)
        if len(self._scan_history) > self._max_history_size:
            self._scan_history = self._scan_history[-self._max_history_size:]
        
        self.logger.info(f"扫描完成: {scan_id}，处理了 {result.logs_processed} 条日志，"
                        f"发现 {result.anomalies_found} 个异常，{result.rules_matched} 个规则匹配")
        
        self._notify_callbacks(self._on_scan_complete, result)
        
        return result
    
    def start_scheduled_scan(self, interval_seconds: int = 300, 
                              scan_on_startup: bool = True,
                              incremental: bool = True):
        """
        启动定时扫描
        
        Args:
            interval_seconds: 扫描间隔（秒）
            scan_on_startup: 启动时是否立即执行一次扫描
            incremental: 是否使用增量扫描
        """
        if not HAS_SCHEDULE:
            self.logger.error("schedule库未安装，无法启动定时扫描")
            return
        
        if self._running:
            self.logger.warning("调度器已在运行中")
            return
        
        self._running = True
        
        # 启动时扫描
        if scan_on_startup:
            self.scan(incremental=incremental)
        
        # 配置定时任务
        schedule.every(interval_seconds).seconds.do(
            self.scan,
            incremental=incremental
        )
        
        # 启动调度线程
        def schedule_loop():
            while self._running:
                schedule.run_pending()
                time.sleep(1)
        
        self._schedule_thread = threading.Thread(target=schedule_loop, daemon=True)
        self._schedule_thread.start()
        
        self.logger.info(f"定时扫描已启动，间隔: {interval_seconds} 秒")
    
    def start_realtime_monitor(self, callback: Callable = None):
        """
        启动实时文件监控
        
        Args:
            callback: 文件变化时的回调函数
        """
        if not HAS_WATCHDOG:
            self.logger.error("watchdog库未安装，无法启动实时监控")
            return
        
        if self._watchdog_observers:
            self.logger.warning("实时监控已在运行中")
            return
        
        # 创建文件处理器
        self._file_handler = LogFileHandler(self, callback=callback)
        
        # 为每个日志目录创建观察者
        for source in self._log_sources:
            path = source.get('path', '')
            if not path:
                continue
            
            # 对于文件，监控其父目录
            if os.path.isfile(path):
                watch_path = os.path.dirname(path) or '.'
            else:
                watch_path = path
            
            if not os.path.exists(watch_path):
                self.logger.warning(f"监控路径不存在: {watch_path}")
                continue
            
            observer = Observer()
            observer.schedule(self._file_handler, watch_path, recursive=source.get('recursive', True))
            observer.start()
            self._watchdog_observers.append(observer)
            
            self.logger.info(f"已启动实时监控: {watch_path}")
        
        # 启动防抖处理线程
        def process_pending_loop():
            while self._running and self._file_handler:
                try:
                    self._file_handler.process_pending()
                except Exception as e:
                    self.logger.error(f"处理待处理文件时出错: {e}")
                time.sleep(1)
        
        monitor_thread = threading.Thread(target=process_pending_loop, daemon=True)
        monitor_thread.start()
        
        self._running = True
    
    def stop(self):
        """
        停止所有调度和监控
        """
        self.logger.info("正在停止调度器...")
        
        self._running = False
        
        # 停止定时调度
        if HAS_SCHEDULE:
            schedule.clear()
        
        # 停止实时监控
        for observer in self._watchdog_observers:
            try:
                observer.stop()
                observer.join(timeout=5)
            except Exception as e:
                self.logger.error(f"停止观察者时出错: {e}")
        
        self._watchdog_observers = []
        self._file_handler = None
        
        self.logger.info("调度器已停止")
    
    def get_scan_history(self) -> List[ScanResult]:
        """
        获取扫描历史
        
        Returns:
            List[ScanResult]: 扫描历史列表
        """
        return self._scan_history.copy()
    
    def get_latest_scan(self) -> Optional[ScanResult]:
        """
        获取最近一次扫描结果
        
        Returns:
            Optional[ScanResult]: 最近一次扫描结果，如果没有则返回None
        """
        if self._scan_history:
            return self._scan_history[-1]
        return None
    
    def is_running(self) -> bool:
        """
        检查调度器是否正在运行
        
        Returns:
            bool: 是否正在运行
        """
        return self._running
