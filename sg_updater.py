#!/usr/bin/env python3
"""
阿里云安全组IP自动更新工具

功能：获取本机公网IP，自动更新阿里云安全组规则，只允许当前IP访问指定端口。
通过规则描述标记管理自动添加的规则，不影响手动添加的规则。

使用方式：
    python sg_updater.py              # 使用默认配置文件 config.ini
    python sg_updater.py -c path.ini  # 指定配置文件路径
    python sg_updater.py --dry-run    # 试运行，只显示将要执行的操作
"""

import argparse
import configparser
import ipaddress
import logging
import sys
from typing import Optional, List, Dict

import requests
from alibabacloud_ecs20140526.client import Client as EcsClient
from alibabacloud_ecs20140526 import models as ecs_models
from alibabacloud_tea_openapi import models as open_api_models
from alibabacloud_tea_util import models as util_models


# ──────────────────────────── 日志配置 ────────────────────────────

def setup_logging(level: str = "INFO", file_path: Optional[str] = None):
    """配置日志"""
    log_level = getattr(logging, level.upper(), logging.INFO)
    fmt = "%(asctime)s [%(levelname)s] %(message)s"
    datefmt = "%Y-%m-%d %H:%M:%S"

    handlers = [logging.StreamHandler(sys.stdout)]
    if file_path:
        handlers.append(logging.FileHandler(file_path, encoding="utf-8"))

    logging.basicConfig(level=log_level, format=fmt, datefmt=datefmt, handlers=handlers)


logger = logging.getLogger("sg_updater")


# ──────────────────────────── 配置加载 ────────────────────────────

class Config:
    """配置管理"""

    def __init__(self, settings: configparser.ConfigParser, section: str):
        self._cp = settings
        self.name = section
        self.access_key_id = settings.get(section, "access_key_id")
        self.access_key_secret = settings.get(section, "access_key_secret")
        self.security_group_id = settings.get(section, "security_group_id")
        self.region_id = settings.get(section, "region_id")

        rules = "security_group" if section == "aliyun" else section
        self.rule_description = settings.get(rules, "rule_description", fallback="auto-update")
        self.policy = settings.get(rules, "policy", fallback="accept")
        self.nic_type = settings.get(rules, "nic_type", fallback="internet")
        self.ports = settings.get(rules, "ports", fallback="22")
        self.ip_protocol = settings.get(rules, "ip_protocol", fallback="tcp")

        self.manage_icmp = settings.getboolean(rules, "manage_icmp", fallback=False)
        self._validate()

    def _validate(self):
        """校验必要配置项"""
        required_fields = {
            "access_key_id": self.access_key_id,
            "access_key_secret": self.access_key_secret,
            "security_group_id": self.security_group_id,
            "region_id": self.region_id,
        }
        for name, value in required_fields.items():
            if not value or value.startswith("YOUR_"):
                raise ValueError(f"配置项 [{self.name}] {name} 未设置，请在本地配置文件中填写")

        if not self.ports:
            raise ValueError("配置项 [security_group] ports 未设置")

        # 校验端口格式
        for port in self.ports.split(","):
            port = port.strip()
            if "/" in port:
                parts = port.split("/")
                if not all(p.isdigit() and 0 <= int(p) <= 65535 for p in parts):
                    raise ValueError(f"端口范围格式错误: {port}")
            elif not port.isdigit() or not (0 <= int(port) <= 65535):
                raise ValueError(f"端口号格式错误: {port}")


# ──────────────────────────── 公网IP获取 ────────────────────────────

def get_public_ip(api_urls: List[str], timeout: int = 10) -> str:
    """
    通过外部API获取本机公网IP
    依次尝试多个API，直到成功
    """
    # 不同API需要不同的请求头来获取纯文本响应
    url_headers = {
        "https://ifconfig.me": {"User-Agent": "curl/7.88.1"},  # 需要curl UA才返回纯文本
        "https://ip.sb": {"User-Agent": "curl/7.88.1"},        # 同上
    }
    default_headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AliyunSGUpdater/1.0"
    }

    for url in api_urls:
        try:
            logger.debug(f"尝试通过 {url} 获取公网IP...")
            headers = url_headers.get(url, default_headers)
            # 禁用代理，直连获取真实公网IP（避免全局代理返回代理服务器IP）
            with requests.Session() as session:
                session.trust_env = False
                resp = session.get(url, headers=headers, timeout=timeout)
            resp.raise_for_status()
            ip = resp.text.strip()

            # 验证是否为合法的IPv4地址
            if not ipaddress.IPv4Address(ip).is_global:
                raise ValueError("需要公网 IPv4 地址")
            logger.info(f"获取公网IP成功: {ip} (via {url})")
            return ip
        except requests.RequestException as e:
            logger.warning(f"通过 {url} 获取IP失败: {e}")
        except ValueError:
            logger.warning(f"通过 {url} 返回的不是有效IP: {resp.text.strip()[:50]}")

    raise RuntimeError("所有IP检测API均失败，无法获取公网IP")


# ──────────────────────────── 阿里云ECS操作 ────────────────────────────

class SecurityGroupManager:
    """阿里云安全组管理器"""

    def __init__(self, config: Config):
        self.config = config
        self.client = self._create_client()

    def _create_client(self) -> EcsClient:
        """创建阿里云ECS客户端"""
        config = open_api_models.Config(
            access_key_id=self.config.access_key_id,
            access_key_secret=self.config.access_key_secret,
            read_timeout=30000,       # 读取超时30秒（SDK单位为毫秒）
            connect_timeout=10000,    # 连接超时10秒（SDK单位为毫秒）
            no_proxy="*",             # 禁用代理，直连阿里云API
        )
        config.endpoint = f"ecs.{self.config.region_id}.aliyuncs.com"
        return EcsClient(config)

    def get_auto_rules(self, current_cidr: str) -> List[Dict]:
        """
        获取安全组中带有自动标记描述的所有入方向规则
        返回规则列表，每条规则包含关键信息（含 SecurityGroupRuleId）
        """
        request = ecs_models.DescribeSecurityGroupAttributeRequest(
            security_group_id=self.config.security_group_id,
            region_id=self.config.region_id,
            direction="ingress",
        )

        try:
            runtime = util_models.RuntimeOptions(read_timeout=30000, connect_timeout=10000, no_proxy="*")
            response = self.client.describe_security_group_attribute_with_options(request, runtime)
            permissions = response.body.permissions.permission

            auto_rules = []
            for rule in permissions or []:
                if (rule.description != self.config.rule_description
                        and (rule.policy or "").lower() == "accept"
                        and rule.source_cidr_ip != current_cidr):
                    logger.warning(
                        "请核查其他入站放行规则 %s：协议 %s，端口 %s，来源 %s；"
                        "该规则可能允许其他来源访问。",
                        rule.security_group_rule_id, rule.ip_protocol, rule.port_range,
                        rule.source_cidr_ip or "IPv6、安全组或其他来源",
                    )
                # 只筛选带自动标记的规则
                if rule.description == self.config.rule_description:
                    auto_rules.append({
                        "security_group_rule_id": rule.security_group_rule_id,
                        "ip_protocol": rule.ip_protocol,
                        "port_range": rule.port_range,
                        "source_cidr_ip": rule.source_cidr_ip,
                        "policy": rule.policy,
                        "nic_type": rule.nic_type,
                        "description": rule.description,
                    })

            logger.info(f"安全组 {self.config.security_group_id} 中共有 {len(auto_rules)} 条自动管理规则")
            return auto_rules
        except Exception as e:
            logger.error(f"查询安全组规则失败: {e}")
            raise

    def revoke_rules_by_ids(self, rule_ids: List[str]) -> bool:
        """
        通过安全组规则ID批量删除规则
        """
        if not rule_ids:
            return True

        request = ecs_models.RevokeSecurityGroupRequest(
            security_group_id=self.config.security_group_id,
            region_id=self.config.region_id,
            security_group_rule_id=rule_ids,
        )

        try:
            runtime = util_models.RuntimeOptions(read_timeout=30000, connect_timeout=10000, no_proxy="*")
            self.client.revoke_security_group_with_options(request, runtime)
            logger.info(f"已批量删除 {len(rule_ids)} 条规则: {', '.join(rule_ids)}")
            return True
        except Exception as e:
            logger.error(f"批量删除规则失败: {e}")
            # 回退：逐条删除
            logger.info("尝试逐条删除...")
            all_ok = True
            for rid in rule_ids:
                if not self._revoke_single_rule_by_id(rid):
                    all_ok = False
            return all_ok

    def _revoke_single_rule_by_id(self, rule_id: str) -> bool:
        """通过规则ID删除单条规则"""
        request = ecs_models.RevokeSecurityGroupRequest(
            security_group_id=self.config.security_group_id,
            region_id=self.config.region_id,
            security_group_rule_id=[rule_id],
        )

        try:
            runtime = util_models.RuntimeOptions(read_timeout=30000, connect_timeout=10000, no_proxy="*")
            self.client.revoke_security_group_with_options(request, runtime)
            logger.info(f"已删除规则: {rule_id}")
            return True
        except Exception as e:
            logger.error(f"删除规则 {rule_id} 失败: {e}")
            return False

    def authorize_rule(self, ip: str, protocol: str, port_range: str) -> bool:
        """
        添加一条安全组入方向规则
        """
        cidr_ip = f"{ip}/32"

        # 构造 Permissions 中的单条规则
        permission = ecs_models.AuthorizeSecurityGroupRequestPermissions(
            ip_protocol=protocol,
            port_range=port_range,
            source_cidr_ip=cidr_ip,
            policy=self.config.policy,
            nic_type=self.config.nic_type,
            description=self.config.rule_description,
        )

        request = ecs_models.AuthorizeSecurityGroupRequest(
            security_group_id=self.config.security_group_id,
            region_id=self.config.region_id,
            permissions=[permission],
        )

        try:
            runtime = util_models.RuntimeOptions(read_timeout=30000, connect_timeout=10000, no_proxy="*")
            self.client.authorize_security_group_with_options(request, runtime)
            logger.info(f"已添加规则: {protocol} {port_range} <- {cidr_ip}")
            return True
        except Exception as e:
            # 如果规则已存在，阿里云会返回 InvalidPermission.Duplicate 错误
            error_str = str(e)
            if "InvalidPermission.Duplicate" in error_str or "already exist" in error_str.lower():
                logger.info(f"规则已存在，跳过: {protocol} {port_range} <- {cidr_ip}")
                return True
            logger.error(f"添加规则失败: {e}")
            return False

    def modify_rule_ip(self, rule_id: str, ip: str, protocol: str, port_range: str) -> bool:
        """
        通过规则ID原地更新一条安全组入方向规则。

        使用 ModifySecurityGroupRule 可以避免先删除旧规则后再添加新规则造成的
        短暂访问中断。
        """
        cidr_ip = f"{ip}/32"
        request = ecs_models.ModifySecurityGroupRuleRequest(
            security_group_id=self.config.security_group_id,
            security_group_rule_id=rule_id,
            region_id=self.config.region_id,
            source_cidr_ip=cidr_ip,
        )

        try:
            runtime = util_models.RuntimeOptions(read_timeout=30000, connect_timeout=10000, no_proxy="*")
            self.client.modify_security_group_rule_with_options(request, runtime)
            logger.info(
                f"已更新规则: {rule_id} -> "
                f"{protocol} {port_range} <- {cidr_ip}"
            )
            return True
        except Exception as e:
            logger.error(f"更新规则 {rule_id} 失败: {e}")
            return False

    def update_security_group(self, current_ip: str, dry_run: bool = False) -> dict:
        """
        更新安全组规则的核心逻辑

        策略：
        1. 获取所有带自动标记的入方向规则
        2. 按端口分组，对每个端口：
           - 已有完全匹配的当前IP规则 → 保留一条
           - 只有旧IP规则 → 原地修改其中一条为当前IP
           - 没有规则 → 添加一条
           - 删除该端口下其余带自动标记的历史/重复规则
        3. 只有在保留、修改或新增目标规则成功后，才删除多余规则

        返回操作统计
        """
        stats = {"added": 0, "modified": 0, "removed": 0, "skipped": 0, "errors": 0}
        current_cidr = f"{current_ip}/32"

        targets = [(self.config.ip_protocol.lower(), port) for port in self._parse_port_ranges()]
        if self.config.manage_icmp:
            targets.append(("icmp", "-1/-1"))

        existing_rules = self.get_auto_rules(current_cidr)
        for protocol, port_range in targets:
            port_rules = [rule for rule in existing_rules
                          if rule["ip_protocol"].lower() == protocol and rule["port_range"] == port_range]
            desired_rules = [
                rule for rule in port_rules
                if rule["source_cidr_ip"] == current_cidr
                and rule["policy"].lower() == self.config.policy.lower()
            ]
            reusable_rules = [
                rule for rule in port_rules
                if rule.get("security_group_rule_id")
                and rule["policy"].lower() == self.config.policy.lower()
            ]

            keep_rule: Optional[Dict] = None
            target_ready = False

            if desired_rules:
                keep_rule = desired_rules[0]
                target_ready = True
                stats["skipped"] += 1
                logger.debug(f"规则已存在，无需更新: {port_range} <- {current_cidr}")
            elif reusable_rules:
                # 优先复用有规则ID的历史规则，原地修改为当前IP。
                keep_rule = reusable_rules[0]
                rule_id = keep_rule["security_group_rule_id"]
                if dry_run:
                    logger.info(
                        f"[试运行] 将更新规则: {rule_id} -> "
                        f"{protocol} {port_range} <- {current_cidr}"
                    )
                    stats["modified"] += 1
                    target_ready = True
                elif self.modify_rule_ip(rule_id, current_ip, protocol, port_range):
                    stats["modified"] += 1
                    target_ready = True
                else:
                    stats["errors"] += 1

            if not desired_rules and not reusable_rules:
                # 没有可安全复用的规则（包括协议/策略发生变化），先添加目标规则。
                if dry_run:
                    logger.info(f"[试运行] 将添加规则: {protocol} "
                                f"{port_range} <- {current_cidr}")
                    stats["added"] += 1
                    target_ready = True
                else:
                    if self.authorize_rule(current_ip, protocol, port_range):
                        stats["added"] += 1
                        target_ready = True
                    else:
                        stats["errors"] += 1

            # 目标规则就绪后，删除同端口下其余所有自动管理规则。
            if target_ready:
                keep_rule_id = keep_rule.get("security_group_rule_id") if keep_rule else None
                redundant_rules = [
                    rule for rule in port_rules
                    if rule.get("security_group_rule_id") != keep_rule_id
                ]
                redundant_ids = [
                    rule["security_group_rule_id"]
                    for rule in redundant_rules
                    if rule.get("security_group_rule_id")
                ]
                missing_id_count = len(redundant_rules) - len(redundant_ids)

                if missing_id_count:
                    logger.warning(
                        f"端口 {port_range} 有 {missing_id_count} 条多余规则缺少 rule_id，无法删除"
                    )
                    stats["errors"] += missing_id_count

                if redundant_ids:
                    if dry_run:
                        for rule in redundant_rules:
                            if rule.get("security_group_rule_id"):
                                logger.info(
                                    f"[试运行] 将删除历史/重复规则: "
                                    f"{rule['ip_protocol']} {rule['port_range']} "
                                    f"<- {rule['source_cidr_ip']} "
                                    f"(ID: {rule['security_group_rule_id']})"
                                )
                        stats["removed"] += len(redundant_ids)
                    elif self.revoke_rules_by_ids(redundant_ids):
                        stats["removed"] += len(redundant_ids)
                    else:
                        stats["errors"] += len(redundant_ids)

        return stats

    def _parse_port_ranges(self) -> List[str]:
        """
        将配置中的端口列表解析为阿里云 port_range 格式
        阿里云格式: 单端口 "22/22"，端口范围 "8080/8090"
        """
        result = []
        for port in self.config.ports.split(","):
            port = port.strip()
            if "/" in port:
                # 已经是范围格式，直接使用
                result.append(port)
            else:
                # 单端口，转为 "port/port" 格式
                result.append(f"{port}/{port}")
        return result


# ──────────────────────────── 主程序 ────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="阿里云安全组IP自动更新工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python sg_updater.py                # 使用默认配置
  python sg_updater.py -c prod.ini    # 指定配置文件
  python sg_updater.py --dry-run      # 试运行模式
        """,
    )
    parser.add_argument("-c", "--config", default="config.ini", help="配置文件路径 (默认: config.ini)")
    parser.add_argument("--dry-run", action="store_true", help="试运行模式，只显示操作不实际执行")
    args = parser.parse_args()

    settings = configparser.ConfigParser(interpolation=None)
    try:
        with open(args.config, encoding="utf-8-sig") as stream:
            settings.read_file(stream)
        setup_logging(settings.get("log", "level", fallback="INFO"),
                      settings.get("log", "file_path", fallback=""))
        urls = settings.get("ip_detection", "api_urls",
                            fallback="https://api.ipify.org,https://ifconfig.me,https://ip.sb")
        current_ip = get_public_ip([u.strip() for u in urls.split(",") if u.strip()],
                                   settings.getint("ip_detection", "timeout", fallback=10))
    except (OSError, configparser.Error, ValueError, RuntimeError) as exc:
        logger.error("启动失败：%s", exc)
        return 1

    sections = ["aliyun"] + [s for s in settings.sections() if s.startswith("aliyun:")]
    failed = False
    for section in sections:
        try:
            config = Config(settings, section)
            logger.info("[%s] %s %s%s", section, config.region_id, config.security_group_id,
                        "（试运行）" if args.dry_run else "")
            stats = SecurityGroupManager(config).update_security_group(current_ip, args.dry_run)
            logger.info("[%s] 新增 %d，修改 %d，删除 %d，跳过 %d，错误 %d", section,
                        stats["added"], stats["modified"], stats["removed"],
                        stats["skipped"], stats["errors"])
            if stats["errors"]:
                failed = True
        except Exception as exc:
            failed = True
            logger.error("[%s] 更新失败：%s", section, exc)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
