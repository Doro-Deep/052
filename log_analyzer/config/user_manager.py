"""
用户权限配置管理模块
User Permission Configuration Management Module

功能：
- 用户管理（增删改查）
- 角色权限管理
- 权限验证
"""

import os
import yaml
import hashlib
import logging
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, field, asdict
from enum import Enum
from datetime import datetime


class PermissionLevel(Enum):
    """权限级别枚举"""
    GUEST = 0        # 访客：只读查看
    VIEWER = 10      # 查看者：查看日志和报表
    OPERATOR = 20    # 操作员：执行扫描、导出报表
    MANAGER = 30     # 管理员：管理规则、配置告警
    ADMIN = 40       # 超级管理员：用户管理、系统配置


@dataclass
class Role:
    """角色数据类"""
    id: str
    name: str
    level: PermissionLevel
    description: str = ""
    permissions: list = field(default_factory=list)


@dataclass
class User:
    """用户数据类"""
    id: str
    username: str
    password_hash: str
    role_id: str
    email: str = ""
    phone: str = ""
    enabled: bool = True
    created_at: str = ""
    last_login: str = ""


class UserManager:
    """
    用户权限管理器
    
    负责用户管理、角色管理和权限验证，
    提供完整的权限分级管理功能。
    """
    
    DEFAULT_USERS_PATH = "./config/users.yaml"
    DEFAULT_ROLES_PATH = "./config/roles.yaml"
    
    # 默认角色配置
    DEFAULT_ROLES = [
        {
            "id": "ROLE_GUEST",
            "name": "访客",
            "level": PermissionLevel.GUEST,
            "description": "访客角色，只读查看",
            "permissions": ["view:dashboard", "view:logs"]
        },
        {
            "id": "ROLE_VIEWER",
            "name": "查看者",
            "level": PermissionLevel.VIEWER,
            "description": "查看者角色，查看日志和报表",
            "permissions": ["view:dashboard", "view:logs", "view:reports", "view:alerts"]
        },
        {
            "id": "ROLE_OPERATOR",
            "name": "操作员",
            "level": PermissionLevel.OPERATOR,
            "description": "操作员角色，执行扫描和导出",
            "permissions": ["view:dashboard", "view:logs", "view:reports", "view:alerts",
                          "execute:scan", "export:reports", "export:logs"]
        },
        {
            "id": "ROLE_MANAGER",
            "name": "管理员",
            "level": PermissionLevel.MANAGER,
            "description": "管理员角色，管理规则和告警",
            "permissions": ["view:dashboard", "view:logs", "view:reports", "view:alerts",
                          "execute:scan", "export:reports", "export:logs",
                          "manage:rules", "manage:alerts", "manage:config"]
        },
        {
            "id": "ROLE_ADMIN",
            "name": "超级管理员",
            "level": PermissionLevel.ADMIN,
            "description": "超级管理员，全权限",
            "permissions": ["*"]
        }
    ]
    
    # 默认用户配置
    DEFAULT_USERS = [
        {
            "id": "USER_ADMIN",
            "username": "admin",
            "password_hash": "",  # 将在初始化时计算
            "role_id": "ROLE_ADMIN",
            "email": "admin@example.com",
            "phone": "",
            "enabled": True,
            "created_at": "",
            "last_login": ""
        }
    ]
    
    def __init__(self, users_path: Optional[str] = None, roles_path: Optional[str] = None):
        """
        初始化用户权限管理器
        
        Args:
            users_path: 用户配置文件路径
            roles_path: 角色配置文件路径
        """
        self.users_path = users_path or self.DEFAULT_USERS_PATH
        self.roles_path = roles_path or self.DEFAULT_ROLES_PATH
        self.roles: List[Role] = []
        self.users: List[User] = []
        self.logger = logging.getLogger(__name__)
        
        # 加载角色和用户
        self._load_roles()
        self._load_users()
    
    @staticmethod
    def _hash_password(password: str) -> str:
        """
        对密码进行哈希处理
        
        Args:
            password: 原始密码
            
        Returns:
            str: 哈希后的密码字符串
        """
        # 使用SHA-256进行哈希（生产环境建议使用更安全的bcrypt）
        return hashlib.sha256(password.encode('utf-8')).hexdigest()
    
    def _load_roles(self) -> None:
        """
        加载角色配置文件
        
        如果配置文件不存在，创建默认角色
        """
        if os.path.exists(self.roles_path):
            try:
                with open(self.roles_path, 'r', encoding='utf-8') as f:
                    roles_data = yaml.safe_load(f)
                self.roles = self._parse_roles(roles_data)
                self.logger.info(f"角色配置文件已加载: {self.roles_path}，共 {len(self.roles)} 个角色")
            except Exception as e:
                self.logger.error(f"加载角色配置文件失败: {e}，使用默认角色")
                self._create_default_roles()
        else:
            self.logger.warning(f"角色配置文件不存在: {self.roles_path}，创建默认角色")
            self._create_default_roles()
    
    def _parse_roles(self, roles_data: List[Dict[str, Any]]) -> List[Role]:
        """
        解析角色数据
        
        Args:
            roles_data: 从YAML文件读取的角色列表
            
        Returns:
            List[Role]: 解析后的角色对象列表
        """
        parsed_roles = []
        
        if not roles_data:
            return parsed_roles
        
        for role_data in roles_data:
            try:
                # 解析权限级别
                level = PermissionLevel[role_data.get("level", "GUEST")]
                
                # 创建角色对象
                role = Role(
                    id=role_data.get("id", ""),
                    name=role_data.get("name", ""),
                    level=level,
                    description=role_data.get("description", ""),
                    permissions=role_data.get("permissions", [])
                )
                
                parsed_roles.append(role)
            except Exception as e:
                self.logger.error(f"解析角色失败: {role_data.get('name', '未知角色')}，错误: {e}")
        
        return parsed_roles
    
    def _create_default_roles(self) -> None:
        """
        创建默认角色配置
        """
        # 确保目录存在
        os.makedirs(os.path.dirname(self.roles_path), exist_ok=True)
        
        try:
            # 转换默认角色为字典
            roles_dict = []
            for role in self.DEFAULT_ROLES:
                role_dict = role.copy()
                role_dict["level"] = role["level"].name
                roles_dict.append(role_dict)
            
            with open(self.roles_path, 'w', encoding='utf-8') as f:
                yaml.dump(roles_dict, f, default_flow_style=False, allow_unicode=True)
            
            # 重新加载角色
            self.roles = self._parse_roles(self.DEFAULT_ROLES)
            self.logger.info(f"默认角色配置文件已创建: {self.roles_path}")
        except Exception as e:
            self.logger.error(f"创建默认角色配置文件失败: {e}")
    
    def _load_users(self) -> None:
        """
        加载用户配置文件
        
        如果配置文件不存在，创建默认用户
        """
        if os.path.exists(self.users_path):
            try:
                with open(self.users_path, 'r', encoding='utf-8') as f:
                    users_data = yaml.safe_load(f)
                self.users = self._parse_users(users_data)
                self.logger.info(f"用户配置文件已加载: {self.users_path}，共 {len(self.users)} 个用户")
            except Exception as e:
                self.logger.error(f"加载用户配置文件失败: {e}，使用默认用户")
                self._create_default_users()
        else:
            self.logger.warning(f"用户配置文件不存在: {self.users_path}，创建默认用户")
            self._create_default_users()
    
    def _parse_users(self, users_data: List[Dict[str, Any]]) -> List[User]:
        """
        解析用户数据
        
        Args:
            users_data: 从YAML文件读取的用户列表
            
        Returns:
            List[User]: 解析后的用户对象列表
        """
        parsed_users = []
        
        if not users_data:
            return parsed_users
        
        for user_data in users_data:
            try:
                # 创建用户对象
                user = User(
                    id=user_data.get("id", ""),
                    username=user_data.get("username", ""),
                    password_hash=user_data.get("password_hash", ""),
                    role_id=user_data.get("role_id", ""),
                    email=user_data.get("email", ""),
                    phone=user_data.get("phone", ""),
                    enabled=user_data.get("enabled", True),
                    created_at=user_data.get("created_at", ""),
                    last_login=user_data.get("last_login", "")
                )
                
                parsed_users.append(user)
            except Exception as e:
                self.logger.error(f"解析用户失败: {user_data.get('username', '未知用户')}，错误: {e}")
        
        return parsed_users
    
    def _create_default_users(self) -> None:
        """
        创建默认用户配置
        """
        # 确保目录存在
        os.makedirs(os.path.dirname(self.users_path), exist_ok=True)
        
        try:
            # 为默认用户设置密码（admin123）
            default_users = self.DEFAULT_USERS.copy()
            default_users[0]["password_hash"] = self._hash_password("admin123")
            default_users[0]["created_at"] = datetime.now().isoformat()
            
            with open(self.users_path, 'w', encoding='utf-8') as f:
                yaml.dump(default_users, f, default_flow_style=False, allow_unicode=True)
            
            # 重新加载用户
            self.users = self._parse_users(default_users)
            self.logger.info(f"默认用户配置文件已创建: {self.users_path}")
            self.logger.info("默认用户名: admin, 密码: admin123")
        except Exception as e:
            self.logger.error(f"创建默认用户配置文件失败: {e}")
    
    def get_all_roles(self) -> List[Role]:
        """
        获取所有角色
        
        Returns:
            List[Role]: 所有角色对象列表
        """
        return self.roles
    
    def get_role_by_id(self, role_id: str) -> Optional[Role]:
        """
        根据ID获取角色
        
        Args:
            role_id: 角色ID
            
        Returns:
            Optional[Role]: 角色对象，如果不存在则返回None
        """
        for role in self.roles:
            if role.id == role_id:
                return role
        return None
    
    def get_all_users(self) -> List[User]:
        """
        获取所有用户
        
        Returns:
            List[User]: 所有用户对象列表
        """
        return self.users
    
    def get_user_by_id(self, user_id: str) -> Optional[User]:
        """
        根据ID获取用户
        
        Args:
            user_id: 用户ID
            
        Returns:
            Optional[User]: 用户对象，如果不存在则返回None
        """
        for user in self.users:
            if user.id == user_id:
                return user
        return None
    
    def get_user_by_username(self, username: str) -> Optional[User]:
        """
        根据用户名获取用户
        
        Args:
            username: 用户名
            
        Returns:
            Optional[User]: 用户对象，如果不存在则返回None
        """
        for user in self.users:
            if user.username == username:
                return user
        return None
    
    def authenticate(self, username: str, password: str) -> Optional[User]:
        """
        用户认证
        
        Args:
            username: 用户名
            password: 密码
            
        Returns:
            Optional[User]: 认证成功返回用户对象，否则返回None
        """
        user = self.get_user_by_username(username)
        
        if not user:
            self.logger.warning(f"认证失败: 用户不存在 - {username}")
            return None
        
        if not user.enabled:
            self.logger.warning(f"认证失败: 用户已禁用 - {username}")
            return None
        
        password_hash = self._hash_password(password)
        if user.password_hash != password_hash:
            self.logger.warning(f"认证失败: 密码错误 - {username}")
            return None
        
        # 更新最后登录时间
        user.last_login = datetime.now().isoformat()
        self.save_users()
        
        self.logger.info(f"用户认证成功: {username}")
        return user
    
    def has_permission(self, user: User, permission: str) -> bool:
        """
        检查用户是否有指定权限
        
        Args:
            user: 用户对象
            permission: 权限标识（如 "view:logs", "execute:scan"）
            
        Returns:
            bool: 是否有权限
        """
        if not user or not user.enabled:
            return False
        
        role = self.get_role_by_id(user.role_id)
        if not role:
            return False
        
        # 检查是否有全权限
        if "*" in role.permissions:
            return True
        
        # 检查具体权限
        for perm in role.permissions:
            # 支持通配符，如 "view:*" 匹配所有view开头的权限
            if perm.endswith(":*"):
                prefix = perm[:-1]
                if permission.startswith(prefix):
                    return True
            elif perm == permission:
                return True
        
        return False
    
    def has_permission_level(self, user: User, required_level: PermissionLevel) -> bool:
        """
        检查用户是否有指定级别的权限
        
        Args:
            user: 用户对象
            required_level: 要求的权限级别
            
        Returns:
            bool: 是否有权限
        """
        if not user or not user.enabled:
            return False
        
        role = self.get_role_by_id(user.role_id)
        if not role:
            return False
        
        return role.level.value >= required_level.value
    
    def add_user(self, username: str, password: str, role_id: str, 
                 email: str = "", phone: str = "") -> bool:
        """
        添加新用户
        
        Args:
            username: 用户名
            password: 密码
            role_id: 角色ID
            email: 邮箱
            phone: 电话
            
        Returns:
            bool: 是否添加成功
        """
        # 检查用户名是否已存在
        if self.get_user_by_username(username):
            self.logger.error(f"用户名已存在: {username}")
            return False
        
        # 检查角色是否存在
        if not self.get_role_by_id(role_id):
            self.logger.error(f"角色不存在: {role_id}")
            return False
        
        # 创建用户对象
        user = User(
            id=f"USER_{len(self.users) + 1:03d}",
            username=username,
            password_hash=self._hash_password(password),
            role_id=role_id,
            email=email,
            phone=phone,
            enabled=True,
            created_at=datetime.now().isoformat(),
            last_login=""
        )
        
        self.users.append(user)
        self.logger.info(f"用户已添加: {username}")
        return self.save_users()
    
    def update_user(self, user_id: str, updates: Dict[str, Any]) -> bool:
        """
        更新用户信息
        
        Args:
            user_id: 用户ID
            updates: 更新的键值对
            
        Returns:
            bool: 是否更新成功
        """
        user = self.get_user_by_id(user_id)
        if not user:
            self.logger.error(f"用户不存在: {user_id}")
            return False
        
        for key, value in updates.items():
            if hasattr(user, key):
                # 特殊处理密码
                if key == "password":
                    user.password_hash = self._hash_password(value)
                elif key == "password_hash":
                    user.password_hash = value
                else:
                    setattr(user, key, value)
        
        self.logger.info(f"用户已更新: {user.username}")
        return self.save_users()
    
    def delete_user(self, user_id: str) -> bool:
        """
        删除用户
        
        Args:
            user_id: 用户ID
            
        Returns:
            bool: 是否删除成功
        """
        user = self.get_user_by_id(user_id)
        if not user:
            self.logger.error(f"用户不存在: {user_id}")
            return False
        
        # 防止删除最后一个管理员
        admin_role = self.get_role_by_id("ROLE_ADMIN")
        if user.role_id == "ROLE_ADMIN":
            admin_count = sum(1 for u in self.users if u.role_id == "ROLE_ADMIN" and u.enabled)
            if admin_count <= 1:
                self.logger.error(f"不能删除最后一个管理员: {user.username}")
                return False
        
        self.users.remove(user)
        self.logger.info(f"用户已删除: {user.username}")
        return self.save_users()
    
    def change_password(self, user: User, old_password: str, new_password: str) -> bool:
        """
        修改用户密码
        
        Args:
            user: 用户对象
            old_password: 旧密码
            new_password: 新密码
            
        Returns:
            bool: 是否修改成功
        """
        if not user:
            self.logger.error("用户对象为空")
            return False
        
        # 验证旧密码
        old_hash = self._hash_password(old_password)
        if user.password_hash != old_hash:
            self.logger.warning(f"密码修改失败: 旧密码错误 - {user.username}")
            return False
        
        # 更新密码
        user.password_hash = self._hash_password(new_password)
        self.logger.info(f"密码已修改: {user.username}")
        return self.save_users()
    
    def save_users(self) -> bool:
        """
        保存用户配置到文件
        
        Returns:
            bool: 是否保存成功
        """
        try:
            # 转换用户对象为字典
            users_dict = []
            for user in self.users:
                user_dict = asdict(user)
                users_dict.append(user_dict)
            
            # 确保目录存在
            os.makedirs(os.path.dirname(self.users_path), exist_ok=True)
            
            with open(self.users_path, 'w', encoding='utf-8') as f:
                yaml.dump(users_dict, f, default_flow_style=False, allow_unicode=True)
            
            self.logger.info(f"用户配置文件已保存: {self.users_path}")
            return True
        except Exception as e:
            self.logger.error(f"保存用户配置文件失败: {e}")
            return False
    
    def save_roles(self) -> bool:
        """
        保存角色配置到文件
        
        Returns:
            bool: 是否保存成功
        """
        try:
            # 转换角色对象为字典
            roles_dict = []
            for role in self.roles:
                role_dict = asdict(role)
                role_dict["level"] = role.level.name
                roles_dict.append(role_dict)
            
            # 确保目录存在
            os.makedirs(os.path.dirname(self.roles_path), exist_ok=True)
            
            with open(self.roles_path, 'w', encoding='utf-8') as f:
                yaml.dump(roles_dict, f, default_flow_style=False, allow_unicode=True)
            
            self.logger.info(f"角色配置文件已保存: {self.roles_path}")
            return True
        except Exception as e:
            self.logger.error(f"保存角色配置文件失败: {e}")
            return False
