"""
权限管理工具模块
Permission Management Utility Module

功能：
- 权限检查装饰器
- 便捷的权限验证接口
- 权限上下文管理
"""

import logging
from typing import Dict, Any, Optional, Callable, TypeVar, cast
from functools import wraps
from contextlib import contextmanager

from ..config.user_manager import UserManager, User, Role, PermissionLevel


T = TypeVar('T')


class PermissionError(Exception):
    """权限错误异常"""
    pass


class PermissionManager:
    """
    权限管理器
    
    提供便捷的权限检查接口，
    支持装饰器和上下文管理器。
    """
    
    # 权限定义
    PERMISSIONS = {
        # 视图权限
        'view:dashboard': '查看仪表盘',
        'view:logs': '查看日志',
        'view:reports': '查看报表',
        'view:alerts': '查看告警',
        'view:rules': '查看规则',
        'view:users': '查看用户',
        'view:config': '查看配置',
        
        # 执行权限
        'execute:scan': '执行扫描',
        'execute:monitor': '执行监控',
        
        # 导出权限
        'export:reports': '导出报表',
        'export:logs': '导出日志',
        'export:rules': '导出规则',
        
        # 管理权限
        'manage:rules': '管理规则',
        'manage:alerts': '管理告警',
        'manage:users': '管理用户',
        'manage:roles': '管理角色',
        'manage:config': '管理配置',
        'manage:channels': '管理告警渠道',
        
        # 系统权限
        'system:shutdown': '关闭系统',
        'system:restart': '重启系统',
    }
    
    def __init__(self, user_manager: UserManager = None):
        """
        初始化权限管理器
        
        Args:
            user_manager: 用户管理器实例
        """
        self.logger = logging.getLogger(__name__)
        self.user_manager = user_manager or UserManager()
        self._current_user: Optional[User] = None
    
    def set_current_user(self, user: Optional[User]):
        """
        设置当前用户
        
        Args:
            user: 用户对象
        """
        self._current_user = user
        if user:
            self.logger.debug(f"当前用户已设置: {user.username}")
        else:
            self.logger.debug("当前用户已清除")
    
    def get_current_user(self) -> Optional[User]:
        """
        获取当前用户
        
        Returns:
            Optional[User]: 当前用户对象
        """
        return self._current_user
    
    def is_authenticated(self) -> bool:
        """
        检查用户是否已认证
        
        Returns:
            bool: 是否已认证
        """
        return self._current_user is not None and self._current_user.enabled
    
    def has_permission(self, permission: str, user: User = None) -> bool:
        """
        检查用户是否有指定权限
        
        Args:
            permission: 权限标识
            user: 用户对象（如果为None则使用当前用户）
            
        Returns:
            bool: 是否有权限
        """
        target_user = user or self._current_user
        
        if not target_user:
            self.logger.warning("权限检查失败：用户未登录")
            return False
        
        if not target_user.enabled:
            self.logger.warning(f"权限检查失败：用户已禁用 - {target_user.username}")
            return False
        
        # 委托给UserManager进行权限检查
        return self.user_manager.has_permission(target_user, permission)
    
    def has_permission_level(self, required_level: PermissionLevel, user: User = None) -> bool:
        """
        检查用户是否有指定级别的权限
        
        Args:
            required_level: 要求的权限级别
            user: 用户对象（如果为None则使用当前用户）
            
        Returns:
            bool: 是否有权限
        """
        target_user = user or self._current_user
        
        if not target_user:
            self.logger.warning("权限级别检查失败：用户未登录")
            return False
        
        if not target_user.enabled:
            return False
        
        return self.user_manager.has_permission_level(target_user, required_level)
    
    def require_permission(self, permission: str) -> Callable[[Callable[..., T]], Callable[..., T]]:
        """
        权限检查装饰器
        
        用于装饰需要特定权限才能执行的函数。
        
        Args:
            permission: 所需的权限标识
            
        Returns:
            Callable: 装饰器函数
            
        Example:
            @permission_manager.require_permission('execute:scan')
            def run_scan():
                pass
        """
        def decorator(func: Callable[..., T]) -> Callable[..., T]:
            @wraps(func)
            def wrapper(*args, **kwargs) -> T:
                if not self.has_permission(permission):
                    user = self._current_user
                    username = user.username if user else "未登录用户"
                    raise PermissionError(
                        f"用户 '{username}' 没有权限 '{permission}'，"
                        f"无法执行操作: {func.__name__}"
                    )
                
                self.logger.debug(f"权限检查通过: {permission}，执行函数: {func.__name__}")
                return func(*args, **kwargs)
            
            return wrapper
        
        return decorator
    
    def require_permission_level(self, required_level: PermissionLevel) -> Callable[[Callable[..., T]], Callable[..., T]]:
        """
        权限级别检查装饰器
        
        用于装饰需要特定权限级别才能执行的函数。
        
        Args:
            required_level: 所需的权限级别
            
        Returns:
            Callable: 装饰器函数
        """
        def decorator(func: Callable[..., T]) -> Callable[..., T]:
            @wraps(func)
            def wrapper(*args, **kwargs) -> T:
                if not self.has_permission_level(required_level):
                    user = self._current_user
                    username = user.username if user else "未登录用户"
                    raise PermissionError(
                        f"用户 '{username}' 的权限级别不足，"
                        f"需要: {required_level.name}，无法执行操作: {func.__name__}"
                    )
                
                self.logger.debug(
                    f"权限级别检查通过: 需要 {required_level.name}，"
                    f"执行函数: {func.__name__}"
                )
                return func(*args, **kwargs)
            
            return wrapper
        
        return decorator
    
    @contextmanager
    def permission_context(self, permission: str, raise_error: bool = True):
        """
        权限上下文管理器
        
        用于在代码块中检查权限。
        
        Args:
            permission: 所需的权限标识
            raise_error: 是否在权限不足时抛出异常
            
        Yields:
            bool: 是否有权限
            
        Example:
            with permission_manager.permission_context('export:reports'):
                export_report()
        """
        has_perm = self.has_permission(permission)
        
        if not has_perm and raise_error:
            user = self._current_user
            username = user.username if user else "未登录用户"
            raise PermissionError(
                f"用户 '{username}' 没有权限 '{permission}'"
            )
        
        yield has_perm
    
    @contextmanager
    def login_context(self, username: str, password: str):
        """
        登录上下文管理器
        
        在代码块中临时登录为指定用户，代码块结束后恢复原用户。
        
        Args:
            username: 用户名
            password: 密码
            
        Yields:
            Optional[User]: 登录的用户对象
            
        Example:
            with permission_manager.login_context('admin', 'password') as user:
                # 这里使用admin权限执行操作
                pass
        """
        original_user = self._current_user
        
        try:
            user = self.user_manager.authenticate(username, password)
            if user:
                self.set_current_user(user)
                yield user
            else:
                raise PermissionError(f"登录失败: 用户名或密码错误")
        finally:
            self.set_current_user(original_user)
    
    def get_user_permissions(self, user: User = None) -> List[str]:
        """
        获取用户的所有权限
        
        Args:
            user: 用户对象（如果为None则使用当前用户）
            
        Returns:
            List[str]: 权限标识列表
        """
        target_user = user or self._current_user
        
        if not target_user:
            return []
        
        role = self.user_manager.get_role_by_id(target_user.role_id)
        if not role:
            return []
        
        # 如果有全权限，返回所有权限
        if '*' in role.permissions:
            return list(self.PERMISSIONS.keys())
        
        # 展开通配符权限
        permissions = []
        for perm in role.permissions:
            if perm.endswith(':*'):
                prefix = perm[:-1]
                for full_perm in self.PERMISSIONS.keys():
                    if full_perm.startswith(prefix):
                        permissions.append(full_perm)
            else:
                if perm in self.PERMISSIONS:
                    permissions.append(perm)
        
        return permissions
    
    def get_current_role(self) -> Optional[Role]:
        """
        获取当前用户的角色
        
        Returns:
            Optional[Role]: 角色对象
        """
        if not self._current_user:
            return None
        
        return self.user_manager.get_role_by_id(self._current_user.role_id)
    
    def check_multiple_permissions(self, permissions: List[str], 
                                   require_all: bool = True,
                                   user: User = None) -> bool:
        """
        检查多个权限
        
        Args:
            permissions: 权限标识列表
            require_all: 是否需要所有权限（True为全部需要，False为只需一个）
            user: 用户对象
            
        Returns:
            bool: 是否满足权限要求
        """
        if require_all:
            # 需要所有权限
            for perm in permissions:
                if not self.has_permission(perm, user):
                    return False
            return True
        else:
            # 只需一个权限
            for perm in permissions:
                if self.has_permission(perm, user):
                    return True
            return False
    
    def get_permission_description(self, permission: str) -> str:
        """
        获取权限的描述
        
        Args:
            permission: 权限标识
            
        Returns:
            str: 权限描述
        """
        return self.PERMISSIONS.get(permission, permission)
    
    def list_all_permissions(self) -> Dict[str, str]:
        """
        列出所有可用权限
        
        Returns:
            Dict[str, str]: 权限标识到描述的映射
        """
        return self.PERMISSIONS.copy()
