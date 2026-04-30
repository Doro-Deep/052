"""
日志异常智能分析告警系统 - 主程序入口
Log Anomaly Intelligent Analysis and Alert System - Main Entry

功能：
- 命令行界面
- 整合所有功能模块
- 提供交互式操作
"""

import os
import sys
import argparse
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime
from pathlib import Path

# 配置颜色输出
try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    HAS_COLORAMA = True
except ImportError:
    HAS_COLORAMA = False

# 添加项目根目录到Python路径
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from log_analyzer.config import ConfigManager, RuleManager, UserManager
from log_analyzer.config.user_manager import PermissionLevel
from log_analyzer.core import (
    LogReader, LogClassifier, RuleMatcher, AnomalyDetector,
    Scheduler, Notifier, Reporter
)
from log_analyzer.core.notifier import AlertChannel, AlertMessage
from log_analyzer.core.reporter import ReportFormat
from log_analyzer.utils import PermissionManager
from log_analyzer.utils.permissions import PermissionError


class LogAnalyzerApp:
    """
    日志分析系统主应用类
    
    整合所有功能模块，提供统一的操作接口。
    """
    
    def __init__(self, config_path: str = None):
        """
        初始化应用
        
        Args:
            config_path: 配置文件路径
        """
        self._setup_logging()
        
        self.logger = logging.getLogger(__name__)
        self.logger.info("初始化日志异常智能分析告警系统...")
        
        # 初始化配置管理器
        self.config_manager = ConfigManager(config_path)
        
        # 初始化规则管理器
        self.rule_manager = RuleManager()
        
        # 初始化用户管理器
        self.user_manager = UserManager()
        
        # 初始化核心组件
        self.log_reader = LogReader()
        self.log_classifier = LogClassifier()
        self.rule_matcher = RuleMatcher()
        self.anomaly_detector = AnomalyDetector()
        self.scheduler = Scheduler(
            log_reader=self.log_reader,
            log_classifier=self.log_classifier,
            rule_matcher=self.rule_matcher,
            anomaly_detector=self.anomaly_detector,
            rule_manager=self.rule_manager
        )
        self.notifier = Notifier()
        self.reporter = Reporter()
        self.permission_manager = PermissionManager(self.user_manager)
        
        # 存储最新的扫描结果
        self._latest_scan_result = None
        
        self.logger.info("系统初始化完成")
    
    def _setup_logging(self):
        """
        设置日志系统
        """
        # 确保日志目录存在
        os.makedirs('./data/logs', exist_ok=True)
        
        # 配置根日志记录器
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            handlers=[
                logging.StreamHandler(),
                logging.FileHandler('./data/logs/app.log', encoding='utf-8')
            ]
        )
    
    def login(self, username: str, password: str) -> bool:
        """
        用户登录
        
        Args:
            username: 用户名
            password: 密码
            
        Returns:
            bool: 是否登录成功
        """
        user = self.user_manager.authenticate(username, password)
        if user:
            self.permission_manager.set_current_user(user)
            role = self.user_manager.get_role_by_id(user.role_id)
            self.logger.info(f"用户登录成功: {username} (角色: {role.name if role else '未知'})")
            return True
        else:
            self.logger.warning(f"用户登录失败: {username}")
            return False
    
    def logout(self):
        """
        用户登出
        """
        user = self.permission_manager.get_current_user()
        if user:
            self.logger.info(f"用户登出: {user.username}")
        self.permission_manager.set_current_user(None)
    
    def add_log_source(self, path: str, format: str = "auto",
                       encoding: str = "utf-8", recursive: bool = True,
                       file_patterns: List[str] = None):
        """
        添加日志源
        
        Args:
            path: 路径（文件或目录）
            format: 日志格式
            encoding: 编码
            recursive: 是否递归
            file_patterns: 文件匹配模式
        """
        self.scheduler.add_log_source(
            path=path,
            format=format,
            encoding=encoding,
            recursive=recursive,
            file_patterns=file_patterns or ["*.log", "*.txt"]
        )
    
    def scan(self, incremental: bool = False):
        """
        执行扫描
        
        Args:
            incremental: 是否增量扫描
            
        Returns:
            扫描结果
        """
        # 检查权限
        if not self.permission_manager.has_permission('execute:scan'):
            raise PermissionError("没有执行扫描的权限")
        
        self.logger.info("开始执行扫描...")
        result = self.scheduler.scan(incremental=incremental)
        self._latest_scan_result = result
        
        # 自动处理异常和告警
        self._process_scan_result(result)
        
        self.logger.info(
            f"扫描完成: 处理了 {result.logs_processed} 条日志，"
            f"发现 {result.anomalies_found} 个异常，"
            f"{result.rules_matched} 个规则匹配"
        )
        
        return result
    
    def _process_scan_result(self, scan_result):
        """
        处理扫描结果
        
        Args:
            scan_result: 扫描结果
        """
        # 生成告警
        alerts = []
        
        # 从异常生成告警
        for anomaly in scan_result.anomalies:
            alert = self.notifier.create_alert_from_anomaly(anomaly)
            alerts.append(alert)
        
        # 从规则匹配生成告警
        for match in scan_result.match_results:
            # 查找对应的分类结果
            classification = None
            for cls in scan_result.classifications:
                if (cls.log_entry.source_file == match.log_entry.source_file and
                    cls.log_entry.line_number == match.log_entry.line_number):
                    classification = cls
                    break
            
            alert = self.notifier.create_alert_from_match(match, classification)
            alerts.append(alert)
        
        # 推送告警
        if alerts:
            self.logger.info(f"准备推送 {len(alerts)} 个告警...")
            sent_count = self.notifier.push_batch(alerts)
            self.logger.info(f"已推送 {sent_count} 个告警")
    
    def start_scheduled_scan(self, interval_seconds: int = 300,
                              scan_on_startup: bool = True,
                              incremental: bool = True):
        """
        启动定时扫描
        
        Args:
            interval_seconds: 扫描间隔
            scan_on_startup: 启动时是否扫描
            incremental: 是否增量扫描
        """
        # 检查权限
        if not self.permission_manager.has_permission('execute:monitor'):
            raise PermissionError("没有执行监控的权限")
        
        self.scheduler.start_scheduled_scan(
            interval_seconds=interval_seconds,
            scan_on_startup=scan_on_startup,
            incremental=incremental
        )
    
    def start_realtime_monitor(self):
        """
        启动实时监控
        """
        # 检查权限
        if not self.permission_manager.has_permission('execute:monitor'):
            raise PermissionError("没有执行监控的权限")
        
        # 定义文件变化回调
        def on_files_changed(files: List[str]):
            self.logger.info(f"检测到文件变化: {files}")
            # 执行增量扫描
            try:
                self.scan(incremental=True)
            except Exception as e:
                self.logger.error(f"自动扫描失败: {e}")
        
        self.scheduler.start_realtime_monitor(callback=on_files_changed)
    
    def stop_monitor(self):
        """
        停止监控
        """
        self.scheduler.stop()
    
    def configure_alert_channel(self, channel: str, **kwargs):
        """
        配置告警渠道
        
        Args:
            channel: 渠道名称
            **kwargs: 配置参数
        """
        # 检查权限
        if not self.permission_manager.has_permission('manage:channels'):
            raise PermissionError("没有管理告警渠道的权限")
        
        channel_enum = AlertChannel(channel.lower())
        
        if channel_enum == AlertChannel.EMAIL:
            self.notifier.configure_email(
                smtp_server=kwargs.get('smtp_server'),
                smtp_port=kwargs.get('smtp_port', 465),
                sender_email=kwargs.get('sender_email'),
                sender_password=kwargs.get('sender_password'),
                recipients=kwargs.get('recipients', []),
                use_ssl=kwargs.get('use_ssl', True)
            )
        elif channel_enum == AlertChannel.DINGTALK:
            self.notifier.configure_dingtalk(
                webhook_url=kwargs.get('webhook_url'),
                secret=kwargs.get('secret')
            )
        elif channel_enum == AlertChannel.WECHAT:
            self.notifier.configure_wechat(
                webhook_url=kwargs.get('webhook_url')
            )
        
        self.logger.info(f"已配置告警渠道: {channel}")
    
    def generate_report(self, title: str = "日志分析报表",
                        description: str = ""):
        """
        生成分析报表
        
        Args:
            title: 报表标题
            description: 报表描述
            
        Returns:
            分析报表
        """
        # 检查权限
        if not self.permission_manager.has_permission('view:reports'):
            raise PermissionError("没有查看报表的权限")
        
        # 使用最新的扫描结果
        if not self._latest_scan_result:
            self.logger.warning("没有扫描结果，无法生成报表")
            return None
        
        report = self.reporter.generate_report(
            log_entries=self._latest_scan_result.log_entries,
            classifications=self._latest_scan_result.classifications,
            anomalies=self._latest_scan_result.anomalies,
            match_results=self._latest_scan_result.match_results,
            alerts=self.notifier.get_alert_history(),
            title=title,
            description=description
        )
        
        return report
    
    def export_report(self, report, output_path: str, format: str = "json"):
        """
        导出报表
        
        Args:
            report: 分析报表
            output_path: 输出路径
            format: 导出格式
        """
        # 检查权限
        if not self.permission_manager.has_permission('export:reports'):
            raise PermissionError("没有导出报表的权限")
        
        format_enum = ReportFormat(format.lower())
        
        # 确保输出目录存在
        os.makedirs(os.path.dirname(output_path) or '.', exist_ok=True)
        
        success = self.reporter.export_report(report, output_path, format_enum)
        
        if success:
            self.logger.info(f"报表已导出到: {output_path}")
        else:
            self.logger.error(f"导出报表失败")
        
        return success
    
    def list_rules(self, enabled_only: bool = True):
        """
        列出规则
        
        Args:
            enabled_only: 是否只列出启用的规则
            
        Returns:
            规则列表
        """
        # 检查权限
        if not self.permission_manager.has_permission('view:rules'):
            raise PermissionError("没有查看规则的权限")
        
        if enabled_only:
            return self.rule_manager.get_enabled_rules()
        else:
            return self.rule_manager.get_all_rules()
    
    def get_statistics(self):
        """
        获取统计信息
        
        Returns:
            统计信息字典
        """
        stats = {
            'scan_history': len(self.scheduler.get_scan_history()),
            'alert_history': len(self.notifier.get_alert_history()),
            'rules_count': len(self.rule_manager.get_all_rules()),
            'enabled_rules_count': len(self.rule_manager.get_enabled_rules()),
            'users_count': len(self.user_manager.get_all_users()),
        }
        
        # 如果有最新的扫描结果，添加统计
        if self._latest_scan_result:
            stats['latest_scan'] = {
                'logs_processed': self._latest_scan_result.logs_processed,
                'errors': self._latest_scan_result.total_errors,
                'warnings': self._latest_scan_result.total_warnings,
                'anomalies': self._latest_scan_result.anomalies_found,
                'rule_matches': self._latest_scan_result.rules_matched,
            }
        
        return stats


def print_banner():
    """
    打印欢迎横幅
    """
    banner = """
╔═══════════════════════════════════════════════════════════════╗
║                                                                   ║
║     日志异常智能分析告警系统 v1.0.0                              ║
║     Log Anomaly Intelligent Analysis & Alert System              ║
║                                                                   ║
║     功能: 日志解析 | 异常检测 | 规则匹配 | 告警推送 | 报表导出  ║
║                                                                   ║
╚═══════════════════════════════════════════════════════════════╝
"""
    if HAS_COLORAMA:
        print(Fore.CYAN + banner)
    else:
        print(banner)


def interactive_mode(app: LogAnalyzerApp):
    """
    交互式模式
    
    Args:
        app: 应用实例
    """
    print("\n进入交互式模式，输入 'help' 查看帮助，输入 'exit' 退出")
    
    while True:
        try:
            # 显示提示符
            if HAS_COLORAMA:
                user = app.permission_manager.get_current_user()
                if user:
                    prompt = f"{Fore.GREEN}{user.username}{Fore.RESET}@{Fore.BLUE}log-analyzer{Fore.RESET}> "
                else:
                    prompt = f"{Fore.YELLOW}guest{Fore.RESET}@{Fore.BLUE}log-analyzer{Fore.RESET}> "
            else:
                user = app.permission_manager.get_current_user()
                if user:
                    prompt = f"{user.username}@log-analyzer> "
                else:
                    prompt = "guest@log-analyzer> "
            
            command = input(prompt).strip()
            
            if not command:
                continue
            
            parts = command.split()
            cmd = parts[0].lower()
            args = parts[1:]
            
            if cmd == 'exit' or cmd == 'quit':
                print("退出系统...")
                break
            
            elif cmd == 'help':
                print_help()
            
            elif cmd == 'login':
                if len(args) < 2:
                    print("用法: login <用户名> <密码>")
                else:
                    username = args[0]
                    password = args[1]
                    if app.login(username, password):
                        print(f"登录成功！欢迎 {username}")
                    else:
                        print("登录失败：用户名或密码错误")
            
            elif cmd == 'logout':
                app.logout()
                print("已登出")
            
            elif cmd == 'whoami':
                user = app.permission_manager.get_current_user()
                if user:
                    role = app.user_manager.get_role_by_id(user.role_id)
                    print(f"当前用户: {user.username}")
                    print(f"角色: {role.name if role else '未知'}")
                    print(f"权限级别: {role.level.name if role else '未知'}")
                else:
                    print("未登录")
            
            elif cmd == 'add_source':
                if len(args) < 1:
                    print("用法: add_source <路径> [格式] [编码] [递归]")
                else:
                    path = args[0]
                    fmt = args[1] if len(args) > 1 else "auto"
                    encoding = args[2] if len(args) > 2 else "utf-8"
                    recursive = args[3].lower() != 'false' if len(args) > 3 else True
                    
                    app.add_log_source(path, fmt, encoding, recursive)
                    print(f"已添加日志源: {path}")
            
            elif cmd == 'scan':
                incremental = len(args) > 0 and args[0].lower() == 'incremental'
                
                try:
                    result = app.scan(incremental=incremental)
                    print(f"\n扫描结果:")
                    print(f"  日志文件数: {result.files_scanned}")
                    print(f"  日志条目数: {result.logs_processed}")
                    print(f"  错误数: {result.total_errors}")
                    print(f"  警告数: {result.total_warnings}")
                    print(f"  异常数: {result.anomalies_found}")
                    print(f"  规则匹配数: {result.rules_matched}")
                    
                    if result.errors:
                        print(f"\n扫描过程中的错误:")
                        for err in result.errors:
                            print(f"  - {err}")
                            
                except PermissionError as e:
                    print(f"权限错误: {e}")
            
            elif cmd == 'stats':
                stats = app.get_statistics()
                print(f"\n系统统计:")
                print(f"  扫描历史记录数: {stats['scan_history']}")
                print(f"  告警历史记录数: {stats['alert_history']}")
                print(f"  规则总数: {stats['rules_count']}")
                print(f"  启用规则数: {stats['enabled_rules_count']}")
                print(f"  用户总数: {stats['users_count']}")
                
                if 'latest_scan' in stats:
                    latest = stats['latest_scan']
                    print(f"\n最新扫描统计:")
                    print(f"  处理日志数: {latest['logs_processed']}")
                    print(f"  错误数: {latest['errors']}")
                    print(f"  警告数: {latest['warnings']}")
                    print(f"  异常数: {latest['anomalies']}")
                    print(f"  规则匹配数: {latest['rule_matches']}")
            
            elif cmd == 'list_rules':
                try:
                    enabled_only = len(args) > 0 and args[0].lower() != 'all'
                    rules = app.list_rules(enabled_only=enabled_only)
                    
                    if not rules:
                        print("没有规则")
                    else:
                        print(f"\n规则列表 ({len(rules)} 条):")
                        for rule in rules:
                            status = "启用" if rule.enabled else "禁用"
                            print(f"  [{rule.id}] {rule.name} - {rule.type.value} - {status}")
                            print(f"    模式: {rule.pattern}")
                            print(f"    级别: {rule.severity.name}")
                except PermissionError as e:
                    print(f"权限错误: {e}")
            
            elif cmd == 'report':
                try:
                    title = " ".join(args) if args else "日志分析报表"
                    report = app.generate_report(title=title)
                    
                    if report:
                        print(f"\n报表生成成功: {report.report_id}")
                        print(f"  标题: {report.title}")
                        print(f"  生成时间: {report.generated_at}")
                        print(f"  总日志数: {report.total_logs}")
                        print(f"  错误数: {report.total_errors}")
                        print(f"  警告数: {report.total_warnings}")
                        print(f"  异常数: {report.total_anomalies}")
                    else:
                        print("没有数据可生成报表，请先执行扫描")
                        
                except PermissionError as e:
                    print(f"权限错误: {e}")
            
            elif cmd == 'export':
                if len(args) < 2:
                    print("用法: export <格式> <输出路径>")
                    print("  支持的格式: json, csv, excel, html")
                else:
                    try:
                        fmt = args[0]
                        output_path = args[1]
                        
                        # 先获取最新的报表
                        report = app.generate_report()
                        if not report:
                            print("没有数据可导出，请先执行扫描")
                            continue
                        
                        if app.export_report(report, output_path, fmt):
                            print(f"导出成功: {output_path}")
                        else:
                            print("导出失败")
                            
                    except PermissionError as e:
                        print(f"权限错误: {e}")
            
            elif cmd == 'start_schedule':
                try:
                    interval = int(args[0]) if args else 300
                    app.start_scheduled_scan(interval_seconds=interval)
                    print(f"定时扫描已启动，间隔: {interval} 秒")
                except PermissionError as e:
                    print(f"权限错误: {e}")
                except ValueError:
                    print("用法: start_schedule <间隔秒数>")
            
            elif cmd == 'stop':
                app.stop_monitor()
                print("监控已停止")
            
            else:
                print(f"未知命令: {cmd}，输入 'help' 查看帮助")
                
        except KeyboardInterrupt:
            print("\n检测到中断，退出...")
            break
        except Exception as e:
            print(f"执行命令时出错: {e}")
            logging.exception("命令执行错误")


def print_help():
    """
    打印帮助信息
    """
    help_text = """
可用命令:

用户管理:
  login <用户名> <密码>  - 用户登录
  logout                 - 用户登出
  whoami                 - 显示当前用户信息

日志源管理:
  add_source <路径> [格式] [编码] [递归]
                       - 添加日志源
                         格式: auto, standard, json, nginx, apache
                         递归: true/false

扫描操作:
  scan [incremental]    - 执行扫描
                         incremental: 增量扫描（只读取新增内容）

监控操作:
  start_schedule <间隔> - 启动定时扫描（秒）
  stop                   - 停止所有监控

规则管理:
  list_rules [all]       - 列出规则（all显示所有，否则只显示启用的）

报表操作:
  report [标题]          - 生成分析报表
  export <格式> <路径>   - 导出报表
                         格式: json, csv, excel, html

其他:
  stats                  - 显示系统统计信息
  help                   - 显示帮助信息
  exit / quit            - 退出系统

默认账号:
  用户名: admin
  密码: admin123
"""
    print(help_text)


def main():
    """
    主函数
    """
    parser = argparse.ArgumentParser(
        description='日志异常智能分析告警系统',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  # 启动交互式模式
  python main.py
  
  # 执行单次扫描
  python main.py --scan --source ./logs
  
  # 启动定时扫描
  python main.py --schedule --interval 300 --source ./logs
        """
    )
    
    parser.add_argument('-c', '--config', type=str, help='配置文件路径')
    parser.add_argument('-s', '--source', type=str, action='append', help='日志源路径（可多次指定）')
    parser.add_argument('--scan', action='store_true', help='执行单次扫描')
    parser.add_argument('--schedule', action='store_true', help='启动定时扫描')
    parser.add_argument('--interval', type=int, default=300, help='定时扫描间隔（秒），默认300秒')
    parser.add_argument('--incremental', action='store_true', help='增量扫描')
    parser.add_argument('--export', type=str, help='导出报表格式（json, csv, excel, html）')
    parser.add_argument('--output', type=str, help='导出文件路径')
    parser.add_argument('--username', type=str, help='登录用户名')
    parser.add_argument('--password', type=str, help='登录密码')
    parser.add_argument('--no-banner', action='store_true', help='不显示欢迎横幅')
    parser.add_argument('--debug', action='store_true', help='启用调试模式')
    
    args = parser.parse_args()
    
    # 打印欢迎横幅
    if not args.no_banner:
        print_banner()
    
    # 设置调试模式
    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # 创建应用实例
    app = LogAnalyzerApp(args.config)
    
    # 登录（如果提供了凭据）
    if args.username and args.password:
        if not app.login(args.username, args.password):
            print("登录失败，退出...")
            sys.exit(1)
    else:
        # 使用默认管理员登录
        app.login('admin', 'admin123')
        print("使用默认管理员账号登录 (admin/admin123)")
    
    # 添加日志源
    if args.source:
        for source in args.source:
            app.add_log_source(source)
            print(f"已添加日志源: {source}")
    
    # 执行单次扫描
    if args.scan:
        print("执行扫描...")
        result = app.scan(incremental=args.incremental)
        print(f"\n扫描完成:")
        print(f"  日志条目数: {result.logs_processed}")
        print(f"  错误数: {result.total_errors}")
        print(f"  警告数: {result.total_warnings}")
        print(f"  异常数: {result.anomalies_found}")
        print(f"  规则匹配数: {result.rules_matched}")
        
        # 导出报表
        if args.export and args.output:
            report = app.generate_report()
            if report:
                app.export_report(report, args.output, args.export)
                print(f"报表已导出到: {args.output}")
        
        sys.exit(0)
    
    # 启动定时扫描
    if args.schedule:
        print(f"启动定时扫描，间隔: {args.interval} 秒...")
        app.start_scheduled_scan(interval_seconds=args.interval, incremental=args.incremental)
        
        # 保持运行
        try:
            while True:
                import time
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n停止监控...")
            app.stop_monitor()
            sys.exit(0)
    
    # 进入交互式模式
    interactive_mode(app)


if __name__ == '__main__':
    main()
