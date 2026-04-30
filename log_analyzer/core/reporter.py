"""
统计分析与报表导出模块
Reporter Module

功能：
- 日志分析统计
- 异常趋势分析
- 生成统计报表
- 支持多种格式导出（CSV、Excel、JSON、HTML）
"""

import os
import json
import csv
import logging
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, field, asdict
from enum import Enum
from datetime import datetime, timedelta
from collections import defaultdict, Counter

try:
    import pandas as pd
    HAS_PANDAS = True
except ImportError:
    HAS_PANDAS = False
    logging.warning("pandas库未安装，部分报表功能将不可用")

try:
    import openpyxl
    from openpyxl.styles import Font, Alignment, Border, Side, PatternFill
    from openpyxl.utils.dataframe import dataframe_to_rows
    HAS_OPENPYXL = True
except ImportError:
    HAS_OPENPYXL = False
    logging.warning("openpyxl库未安装，Excel导出功能将不可用")

from .log_reader import LogEntry
from .log_classifier import ClassificationResult, LogCategory
from .rule_matcher import MatchResult
from .anomaly_detector import AnomalyInfo, AnomalyType, AnomalySeverity
from .notifier import AlertMessage
from ..config.rule_manager import AlertLevel


class ReportFormat(Enum):
    """报表格式枚举"""
    CSV = "csv"
    EXCEL = "excel"
    JSON = "json"
    HTML = "html"
    MARKDOWN = "markdown"


@dataclass
class AnalysisReport:
    """
    分析报表数据类
    """
    report_id: str
    generated_at: datetime
    title: str = "日志分析报表"
    description: str = ""
    
    # 时间范围
    time_start: datetime = None
    time_end: datetime = None
    
    # 统计数据
    total_logs: int = 0
    total_errors: int = 0
    total_warnings: int = 0
    total_anomalies: int = 0
    total_rule_matches: int = 0
    
    # 详细统计
    logs_by_level: Dict[str, int] = field(default_factory=dict)
    logs_by_category: Dict[str, int] = field(default_factory=dict)
    anomalies_by_type: Dict[str, int] = field(default_factory=dict)
    anomalies_by_severity: Dict[str, int] = field(default_factory=dict)
    rules_by_matches: Dict[str, int] = field(default_factory=dict)
    
    # 时间序列数据
    logs_by_hour: Dict[str, int] = field(default_factory=dict)
    errors_by_hour: Dict[str, int] = field(default_factory=dict)
    
    # 详细数据
    top_errors: List[Dict[str, Any]] = field(default_factory=list)
    top_anomalies: List[Dict[str, Any]] = field(default_factory=list)
    recent_alerts: List[Dict[str, Any]] = field(default_factory=list)
    affected_files: List[Dict[str, Any]] = field(default_factory=list)
    
    # 原始数据引用
    log_entries: List[LogEntry] = field(default_factory=list)
    classifications: List[ClassificationResult] = field(default_factory=list)
    anomalies: List[AnomalyInfo] = field(default_factory=list)
    match_results: List[MatchResult] = field(default_factory=list)
    alerts: List[AlertMessage] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        return {
            'report_id': self.report_id,
            'generated_at': self.generated_at.isoformat(),
            'title': self.title,
            'description': self.description,
            'time_start': self.time_start.isoformat() if self.time_start else None,
            'time_end': self.time_end.isoformat() if self.time_end else None,
            'summary': {
                'total_logs': self.total_logs,
                'total_errors': self.total_errors,
                'total_warnings': self.total_warnings,
                'total_anomalies': self.total_anomalies,
                'total_rule_matches': self.total_rule_matches,
            },
            'statistics': {
                'logs_by_level': self.logs_by_level,
                'logs_by_category': self.logs_by_category,
                'anomalies_by_type': self.anomalies_by_type,
                'anomalies_by_severity': self.anomalies_by_severity,
                'rules_by_matches': self.rules_by_matches,
                'logs_by_hour': self.logs_by_hour,
                'errors_by_hour': self.errors_by_hour,
            },
            'top_errors': self.top_errors,
            'top_anomalies': self.top_anomalies,
            'recent_alerts': self.recent_alerts,
            'affected_files': self.affected_files,
        }


class Reporter:
    """
    报表生成器
    
    负责生成日志分析统计报表，
    支持多种格式导出。
    """
    
    def __init__(self):
        """
        初始化报表生成器
        """
        self.logger = logging.getLogger(__name__)
        
        # 样式定义（用于Excel）
        self._header_font = Font(bold=True, size=12)
        self._header_fill = PatternFill(start_color="4472C4", end_color="4472C4", fill_type="solid")
        self._header_font_white = Font(bold=True, size=12, color="FFFFFF")
        self._thin_border = Border(
            left=Side(style='thin'),
            right=Side(style='thin'),
            top=Side(style='thin'),
            bottom=Side(style='thin')
        )
    
    def generate_report(self, 
                       log_entries: List[LogEntry] = None,
                       classifications: List[ClassificationResult] = None,
                       anomalies: List[AnomalyInfo] = None,
                       match_results: List[MatchResult] = None,
                       alerts: List[AlertMessage] = None,
                       title: str = "日志分析报表",
                       description: str = "") -> AnalysisReport:
        """
        生成分析报表
        
        Args:
            log_entries: 日志条目列表
            classifications: 分类结果列表
            anomalies: 异常信息列表
            match_results: 规则匹配结果列表
            alerts: 告警消息列表
            title: 报表标题
            description: 报表描述
            
        Returns:
            AnalysisReport: 分析报表
        """
        report = AnalysisReport(
            report_id=f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}",
            generated_at=datetime.now(),
            title=title,
            description=description
        )
        
        # 保存原始数据引用
        if log_entries:
            report.log_entries = log_entries
        if classifications:
            report.classifications = classifications
        if anomalies:
            report.anomalies = anomalies
        if match_results:
            report.match_results = match_results
        if alerts:
            report.alerts = alerts
        
        # 统计日志
        if log_entries:
            report.total_logs = len(log_entries)
            report = self._analyze_logs(report, log_entries)
        
        # 统计分类
        if classifications:
            report = self._analyze_classifications(report, classifications)
        
        # 统计异常
        if anomalies:
            report.total_anomalies = len(anomalies)
            report = self._analyze_anomalies(report, anomalies)
        
        # 统计规则匹配
        if match_results:
            report.total_rule_matches = len(match_results)
            report = self._analyze_rule_matches(report, match_results)
        
        # 统计告警
        if alerts:
            report = self._analyze_alerts(report, alerts)
        
        self.logger.info(f"已生成报表: {report.report_id}，包含 {report.total_logs} 条日志，"
                        f"{report.total_anomalies} 个异常，{report.total_rule_matches} 个规则匹配")
        
        return report
    
    def _analyze_logs(self, report: AnalysisReport, 
                      log_entries: List[LogEntry]) -> AnalysisReport:
        """
        分析日志条目
        
        Args:
            report: 报表对象
            log_entries: 日志条目列表
            
        Returns:
            AnalysisReport: 更新后的报表
        """
        level_counter = Counter()
        hour_counter = defaultdict(int)
        error_hour_counter = defaultdict(int)
        file_counter = defaultdict(int)
        
        # 确定时间范围
        timestamps = [entry.timestamp for entry in log_entries if entry.timestamp]
        if timestamps:
            report.time_start = min(timestamps)
            report.time_end = max(timestamps)
        
        for entry in log_entries:
            # 按级别统计
            level = entry.level.upper() if entry.level else 'UNKNOWN'
            level_counter[level] += 1
            
            # 统计错误和警告数量
            if level in ['ERROR', 'CRITICAL', 'FATAL']:
                report.total_errors += 1
            elif level in ['WARNING', 'WARN']:
                report.total_warnings += 1
            
            # 按小时统计
            if entry.timestamp:
                hour_key = entry.timestamp.strftime('%Y-%m-%d %H:00')
                hour_counter[hour_key] += 1
                
                if level in ['ERROR', 'CRITICAL', 'FATAL']:
                    error_hour_counter[hour_key] += 1
            
            # 按文件统计
            file_counter[entry.source_file] += 1
        
        report.logs_by_level = dict(level_counter)
        report.logs_by_hour = dict(sorted(hour_counter.items()))
        report.errors_by_hour = dict(sorted(error_hour_counter.items()))
        
        # 受影响的文件（前10个）
        sorted_files = sorted(file_counter.items(), key=lambda x: x[1], reverse=True)
        report.affected_files = [
            {'file': f, 'count': c} for f, c in sorted_files[:10]
        ]
        
        return report
    
    def _analyze_classifications(self, report: AnalysisReport,
                                  classifications: List[ClassificationResult]) -> AnalysisReport:
        """
        分析分类结果
        
        Args:
            report: 报表对象
            classifications: 分类结果列表
            
        Returns:
            AnalysisReport: 更新后的报表
        """
        category_counter = Counter()
        
        for classification in classifications:
            category_counter[classification.category.value] += 1
        
        report.logs_by_category = dict(category_counter)
        
        return report
    
    def _analyze_anomalies(self, report: AnalysisReport,
                           anomalies: List[AnomalyInfo]) -> AnalysisReport:
        """
        分析异常信息
        
        Args:
            report: 报表对象
            anomalies: 异常信息列表
            
        Returns:
            AnalysisReport: 更新后的报表
        """
        type_counter = Counter()
        severity_counter = Counter()
        exception_counter = Counter()
        
        for anomaly in anomalies:
            # 按类型统计
            type_counter[anomaly.anomaly_type.value] += 1
            
            # 按严重程度统计
            severity_counter[anomaly.severity.name] += 1
            
            # 统计异常名称
            if anomaly.exception_name:
                exception_counter[anomaly.exception_name] += 1
        
        report.anomalies_by_type = dict(type_counter)
        report.anomalies_by_severity = dict(severity_counter)
        
        # 排名前10的异常
        sorted_exceptions = sorted(exception_counter.items(), key=lambda x: x[1], reverse=True)
        report.top_anomalies = [
            {'name': name, 'count': count} for name, count in sorted_exceptions[:10]
        ]
        
        return report
    
    def _analyze_rule_matches(self, report: AnalysisReport,
                              match_results: List[MatchResult]) -> AnalysisReport:
        """
        分析规则匹配结果
        
        Args:
            report: 报表对象
            match_results: 规则匹配结果列表
            
        Returns:
            AnalysisReport: 更新后的报表
        """
        rule_counter = Counter()
        
        for match in match_results:
            rule_counter[match.rule.name] += 1
        
        # 按匹配次数排序
        sorted_rules = sorted(rule_counter.items(), key=lambda x: x[1], reverse=True)
        report.rules_by_matches = dict(sorted_rules)
        
        return report
    
    def _analyze_alerts(self, report: AnalysisReport,
                        alerts: List[AlertMessage]) -> AnalysisReport:
        """
        分析告警消息
        
        Args:
            report: 报表对象
            alerts: 告警消息列表
            
        Returns:
            AnalysisReport: 更新后的报表
        """
        # 按时间倒序取最近的告警
        sorted_alerts = sorted(alerts, key=lambda x: x.created_at, reverse=True)
        report.recent_alerts = [
            {
                'title': alert.title,
                'severity': alert.severity.name,
                'created_at': alert.created_at.isoformat(),
                'source': alert.source
            }
            for alert in sorted_alerts[:20]
        ]
        
        return report
    
    def export_to_json(self, report: AnalysisReport, output_path: str) -> bool:
        """
        导出为JSON格式
        
        Args:
            report: 分析报表
            output_path: 输出文件路径
            
        Returns:
            bool: 是否成功
        """
        try:
            # 确保目录存在
            os.makedirs(os.path.dirname(output_path) or '.', exist_ok=True)
            
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(report.to_dict(), f, ensure_ascii=False, indent=2)
            
            self.logger.info(f"报表已导出为JSON: {output_path}")
            return True
        except Exception as e:
            self.logger.error(f"导出JSON失败: {e}")
            return False
    
    def export_to_csv(self, report: AnalysisReport, output_path: str,
                      data_type: str = "logs") -> bool:
        """
        导出为CSV格式
        
        Args:
            report: 分析报表
            output_path: 输出文件路径
            data_type: 数据类型（logs, anomalies, alerts, matches）
            
        Returns:
            bool: 是否成功
        """
        try:
            # 确保目录存在
            os.makedirs(os.path.dirname(output_path) or '.', exist_ok=True)
            
            rows = []
            
            if data_type == "logs" and report.log_entries:
                # 导出日志数据
                fieldnames = ['timestamp', 'level', 'message', 'source_file', 'line_number']
                rows = fieldnames
                
                with open(output_path, 'w', encoding='utf-8', newline='') as f:
                    writer = csv.writer(f)
                    writer.writerow(fieldnames)
                    
                    for entry in report.log_entries:
                        writer.writerow([
                            entry.timestamp.isoformat() if entry.timestamp else '',
                            entry.level,
                            entry.message,
                            entry.source_file,
                            entry.line_number
                        ])
            
            elif data_type == "anomalies" and report.anomalies:
                # 导出异常数据
                fieldnames = ['timestamp', 'anomaly_type', 'severity', 'exception_name', 
                             'error_code', 'message', 'source_file']
                
                with open(output_path, 'w', encoding='utf-8', newline='') as f:
                    writer = csv.writer(f)
                    writer.writerow(fieldnames)
                    
                    for anomaly in report.anomalies:
                        writer.writerow([
                            anomaly.log_entry.timestamp.isoformat() if anomaly.log_entry and anomaly.log_entry.timestamp else '',
                            anomaly.anomaly_type.value,
                            anomaly.severity.name,
                            anomaly.exception_name,
                            anomaly.error_code,
                            anomaly.message,
                            anomaly.log_entry.source_file if anomaly.log_entry else ''
                        ])
            
            elif data_type == "alerts" and report.alerts:
                # 导出告警数据
                fieldnames = ['alert_id', 'created_at', 'title', 'severity', 'source', 'status']
                
                with open(output_path, 'w', encoding='utf-8', newline='') as f:
                    writer = csv.writer(f)
                    writer.writerow(fieldnames)
                    
                    for alert in report.alerts:
                        writer.writerow([
                            alert.alert_id,
                            alert.created_at.isoformat(),
                            alert.title,
                            alert.severity.name,
                            alert.source,
                            alert.status.value
                        ])
            
            self.logger.info(f"报表已导出为CSV: {output_path}")
            return True
            
        except Exception as e:
            self.logger.error(f"导出CSV失败: {e}")
            return False
    
    def export_to_excel(self, report: AnalysisReport, output_path: str) -> bool:
        """
        导出为Excel格式
        
        Args:
            report: 分析报表
            output_path: 输出文件路径
            
        Returns:
            bool: 是否成功
        """
        if not HAS_OPENPYXL:
            self.logger.error("openpyxl库未安装，无法导出Excel")
            return False
        
        try:
            # 确保目录存在
            os.makedirs(os.path.dirname(output_path) or '.', exist_ok=True)
            
            from openpyxl import Workbook
            
            wb = Workbook()
            
            # 1. 概览表
            ws_overview = wb.active
            ws_overview.title = "概览"
            
            # 写入标题
            ws_overview['A1'] = report.title
            ws_overview['A1'].font = Font(bold=True, size=16)
            ws_overview['A2'] = f"生成时间: {report.generated_at.strftime('%Y-%m-%d %H:%M:%S')}"
            
            # 写入统计摘要
            summary_data = [
                ['统计项', '数值'],
                ['总日志数', report.total_logs],
                ['错误数', report.total_errors],
                ['警告数', report.total_warnings],
                ['异常数', report.total_anomalies],
                ['规则匹配数', report.total_rule_matches],
            ]
            
            for row_idx, row_data in enumerate(summary_data, start=4):
                for col_idx, value in enumerate(row_data, start=1):
                    cell = ws_overview.cell(row=row_idx, column=col_idx, value=value)
                    if row_idx == 4:
                        cell.font = self._header_font_white
                        cell.fill = self._header_fill
            
            # 2. 日志按级别统计表
            if report.logs_by_level:
                ws_level = wb.create_sheet("日志级别统计")
                
                level_data = [['级别', '数量']]
                for level, count in report.logs_by_level.items():
                    level_data.append([level, count])
                
                for row_idx, row_data in enumerate(level_data, start=1):
                    for col_idx, value in enumerate(row_data, start=1):
                        cell = ws_level.cell(row=row_idx, column=col_idx, value=value)
                        if row_idx == 1:
                            cell.font = self._header_font_white
                            cell.fill = self._header_fill
            
            # 3. 异常统计表
            if report.anomalies:
                ws_anomaly = wb.create_sheet("异常统计")
                
                anomaly_data = [['异常类型', '严重程度', '异常名称', '错误码', '来源文件', '消息']]
                for anomaly in report.anomalies:
                    anomaly_data.append([
                        anomaly.anomaly_type.value,
                        anomaly.severity.name,
                        anomaly.exception_name,
                        anomaly.error_code,
                        anomaly.log_entry.source_file if anomaly.log_entry else '',
                        anomaly.message[:100]  # 限制长度
                    ])
                
                for row_idx, row_data in enumerate(anomaly_data, start=1):
                    for col_idx, value in enumerate(row_data, start=1):
                        cell = ws_anomaly.cell(row=row_idx, column=col_idx, value=value)
                        if row_idx == 1:
                            cell.font = self._header_font_white
                            cell.fill = self._header_fill
            
            # 4. 详细日志表
            if report.log_entries:
                ws_logs = wb.create_sheet("详细日志")
                
                log_data = [['时间戳', '级别', '消息', '来源文件', '行号']]
                for entry in report.log_entries[:1000]:  # 限制1000行
                    log_data.append([
                        entry.timestamp.isoformat() if entry.timestamp else '',
                        entry.level,
                        entry.message,
                        entry.source_file,
                        entry.line_number
                    ])
                
                for row_idx, row_data in enumerate(log_data, start=1):
                    for col_idx, value in enumerate(row_data, start=1):
                        cell = ws_logs.cell(row=row_idx, column=col_idx, value=value)
                        if row_idx == 1:
                            cell.font = self._header_font_white
                            cell.fill = self._header_fill
            
            # 保存文件
            wb.save(output_path)
            self.logger.info(f"报表已导出为Excel: {output_path}")
            return True
            
        except Exception as e:
            self.logger.error(f"导出Excel失败: {e}")
            return False
    
    def export_to_html(self, report: AnalysisReport, output_path: str) -> bool:
        """
        导出为HTML格式
        
        Args:
            report: 分析报表
            output_path: 输出文件路径
            
        Returns:
            bool: 是否成功
        """
        try:
            # 确保目录存在
            os.makedirs(os.path.dirname(output_path) or '.', exist_ok=True)
            
            # 生成HTML内容
            html_parts = [
                "<!DOCTYPE html>",
                "<html lang='zh-CN'>",
                "<head>",
                "<meta charset='UTF-8'>",
                f"<title>{report.title}</title>",
                "<style>",
                "body { font-family: Arial, sans-serif; margin: 20px; background-color: #f5f5f5; }",
                ".container { max-width: 1200px; margin: 0 auto; background-color: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }",
                "h1 { color: #2c3e50; border-bottom: 2px solid #3498db; padding-bottom: 10px; }",
                "h2 { color: #34495e; margin-top: 30px; }",
                ".summary { display: flex; flex-wrap: wrap; gap: 20px; margin: 20px 0; }",
                ".summary-item { background-color: #ecf0f1; padding: 15px 25px; border-radius: 6px; text-align: center; }",
                ".summary-item .label { color: #7f8c8d; font-size: 14px; }",
                ".summary-item .value { color: #2c3e50; font-size: 28px; font-weight: bold; }",
                "table { width: 100%; border-collapse: collapse; margin: 15px 0; }",
                "th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }",
                "th { background-color: #3498db; color: white; font-weight: bold; }",
                "tr:hover { background-color: #f5f5f5; }",
                ".critical { color: #e74c3c; font-weight: bold; }",
                ".error { color: #e74c3c; }",
                ".warning { color: #f39c12; }",
                ".info { color: #3498db; }",
                "</style>",
                "</head>",
                "<body>",
                "<div class='container'>",
                f"<h1>{report.title}</h1>",
                f"<p style='color: #7f8c8d;'>生成时间: {report.generated_at.strftime('%Y-%m-%d %H:%M:%S')}</p>",
            ]
            
            if report.description:
                html_parts.append(f"<p>{report.description}</p>")
            
            # 摘要
            html_parts.append("<div class='summary'>")
            html_parts.append(f"<div class='summary-item'><div class='label'>总日志数</div><div class='value'>{report.total_logs}</div></div>")
            html_parts.append(f"<div class='summary-item'><div class='label'>错误数</div><div class='value error'>{report.total_errors}</div></div>")
            html_parts.append(f"<div class='summary-item'><div class='label'>警告数</div><div class='value warning'>{report.total_warnings}</div></div>")
            html_parts.append(f"<div class='summary-item'><div class='label'>异常数</div><div class='value critical'>{report.total_anomalies}</div></div>")
            html_parts.append("</div>")
            
            # 日志级别统计
            if report.logs_by_level:
                html_parts.append("<h2>日志级别统计</h2>")
                html_parts.append("<table>")
                html_parts.append("<tr><th>级别</th><th>数量</th><th>占比</th></tr>")
                total = sum(report.logs_by_level.values())
                for level, count in report.logs_by_level.items():
                    percentage = (count / total * 100) if total > 0 else 0
                    level_class = ""
                    if level in ['ERROR', 'CRITICAL', 'FATAL']:
                        level_class = "class='error'"
                    elif level in ['WARNING', 'WARN']:
                        level_class = "class='warning'"
                    html_parts.append(f"<tr><td {level_class}>{level}</td><td>{count}</td><td>{percentage:.1f}%</td></tr>")
                html_parts.append("</table>")
            
            # 异常统计
            if report.anomalies_by_type:
                html_parts.append("<h2>异常类型统计</h2>")
                html_parts.append("<table>")
                html_parts.append("<tr><th>异常类型</th><th>数量</th></tr>")
                for anomaly_type, count in report.anomalies_by_type.items():
                    html_parts.append(f"<tr><td>{anomaly_type}</td><td>{count}</td></tr>")
                html_parts.append("</table>")
            
            # 受影响的文件
            if report.affected_files:
                html_parts.append("<h2>受影响的文件（Top 10）</h2>")
                html_parts.append("<table>")
                html_parts.append("<tr><th>文件</th><th>日志数量</th></tr>")
                for item in report.affected_files:
                    html_parts.append(f"<tr><td>{item['file']}</td><td>{item['count']}</td></tr>")
                html_parts.append("</table>")
            
            # 最近的告警
            if report.recent_alerts:
                html_parts.append("<h2>最近的告警</h2>")
                html_parts.append("<table>")
                html_parts.append("<tr><th>时间</th><th>严重级别</th><th>标题</th><th>来源</th></tr>")
                for alert in report.recent_alerts[:10]:
                    severity_class = ""
                    if alert['severity'] in ['CRITICAL', 'ERROR']:
                        severity_class = "class='critical'"
                    elif alert['severity'] == 'WARNING':
                        severity_class = "class='warning'"
                    html_parts.append(f"<tr><td>{alert['created_at']}</td><td {severity_class}>{alert['severity']}</td><td>{alert['title']}</td><td>{alert['source']}</td></tr>")
                html_parts.append("</table>")
            
            # 结束HTML
            html_parts.extend([
                "</div>",
                "</body>",
                "</html>"
            ])
            
            # 写入文件
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write('\n'.join(html_parts))
            
            self.logger.info(f"报表已导出为HTML: {output_path}")
            return True
            
        except Exception as e:
            self.logger.error(f"导出HTML失败: {e}")
            return False
    
    def export_report(self, report: AnalysisReport, output_path: str,
                      format: ReportFormat = ReportFormat.JSON) -> bool:
        """
        导出报表
        
        Args:
            report: 分析报表
            output_path: 输出文件路径
            format: 导出格式
            
        Returns:
            bool: 是否成功
        """
        if format == ReportFormat.JSON:
            return self.export_to_json(report, output_path)
        elif format == ReportFormat.CSV:
            return self.export_to_csv(report, output_path)
        elif format == ReportFormat.EXCEL:
            return self.export_to_excel(report, output_path)
        elif format == ReportFormat.HTML:
            return self.export_to_html(report, output_path)
        else:
            self.logger.error(f"不支持的导出格式: {format}")
            return False
