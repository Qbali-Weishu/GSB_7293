#!/usr/bin/env python3
"""
批量端口检测工具
支持TCP/UDP协议探测，IPv6，并发检测，失败告警，终端输出检测表
"""

import argparse
import errno
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Tuple, Dict, Optional, Any


ERROR_CODE_MAPPING = {
    errno.ECONNREFUSED: "连接被拒绝",
    errno.ETIMEDOUT: "连接超时",
    errno.EHOSTUNREACH: "主机不可达",
    errno.ENETUNREACH: "网络不可达",
    errno.ECONNRESET: "连接被重置",
    errno.EPERM: "权限被拒绝",
    errno.EACCES: "权限不足",
    errno.EINPROGRESS: "操作正在进行中",
    errno.EALREADY: "操作已在进行",
    errno.EISCONN: "已连接",
    errno.EBADF: "无效的文件描述符",
    errno.EINVAL: "无效参数",
    errno.EMFILE: "打开文件过多",
    errno.ENFILE: "系统文件表满",
    errno.ENOBUFS: "无可用缓冲区",
    errno.ENOMEM: "内存不足",
    errno.EOPNOTSUPP: "操作不支持",
    errno.EPROTONOSUPPORT: "协议不支持",
    errno.EPROTOTYPE: "协议类型错误",
    errno.ESOCKTNOSUPPORT: "套接字类型不支持",
}


class TimeoutExpired(Exception):
    """整体超时异常"""
    pass


class PortChecker:
    def __init__(
        self,
        protocol: str,
        timeout: float,
        retries: int,
        retry_delay: float = 1.0,
        alert_script: Optional[str] = None,
        total_timeout: Optional[float] = None
    ):
        self.protocol = protocol.upper()
        self.timeout = timeout
        self.retries = retries
        self.retry_delay = retry_delay
        self.alert_script = alert_script
        self.total_timeout = total_timeout
        self._print_lock = threading.Lock()
        self._start_time = time.time()
        
        if self.alert_script:
            self._validate_alert_script()
    
    def _validate_alert_script(self) -> None:
        """验证告警脚本是否存在且可执行"""
        if not os.path.exists(self.alert_script):
            raise FileNotFoundError(f"告警脚本不存在: {self.alert_script}")
        if not os.path.isfile(self.alert_script):
            raise ValueError(f"告警脚本不是文件: {self.alert_script}")
        if not os.access(self.alert_script, os.X_OK):
            raise PermissionError(f"告警脚本不可执行: {self.alert_script}")
    
    def _check_total_timeout(self) -> None:
        """检查是否超过整体超时"""
        if self.total_timeout is None:
            return
        if time.time() - self._start_time > self.total_timeout:
            raise TimeoutExpired(f"整体超时 ({self.total_timeout}秒)")
    
    def _get_error_description(self, error_code: int) -> str:
        """将错误码转换为友好描述"""
        return ERROR_CODE_MAPPING.get(error_code, f"未知错误 (错误码: {error_code})")
    
    def _resolve_address(self, host: str, port: int) -> List[Tuple[Any, ...]]:
        """解析地址，支持 IPv4 和 IPv6"""
        try:
            addr_info = socket.getaddrinfo(
                host,
                port,
                socket.AF_UNSPEC,
                socket.SOCK_STREAM if self.protocol == "TCP" else socket.SOCK_DGRAM
            )
            return addr_info
        except socket.gaierror:
            return []
    
    def _is_ipv6_address(self, host: str) -> bool:
        """检查是否为IPv6地址"""
        try:
            socket.inet_pton(socket.AF_INET6, host)
            return True
        except (socket.error, ValueError):
            return False
    
    def _format_target(self, host: str, port: int) -> str:
        """格式化目标地址，IPv6地址加上中括号"""
        if self._is_ipv6_address(host):
            return f"[{host}]:{port}"
        return f"{host}:{port}"
    
    def check_tcp_port(self, host: str, port: int) -> Tuple[bool, str, bool]:
        """检测TCP端口（支持IPv6）
        
        Returns:
            (success, message, is_dns_failure)
        """
        addr_info = self._resolve_address(host, port)
        
        if not addr_info:
            return False, "DNS解析失败", True
        
        last_error = None
        last_error_code = None
        
        for af, socktype, proto, canonname, sa in addr_info:
            try:
                self._check_total_timeout()
                
                sock = socket.socket(af, socktype, proto)
                sock.settimeout(self.timeout)
                result = sock.connect_ex(sa)
                sock.close()
                
                if result == 0:
                    ip_ver = "IPv6" if af == socket.AF_INET6 else "IPv4"
                    return True, f"TCP连接成功 ({ip_ver})", False
                else:
                    last_error_code = result
                    last_error = self._get_error_description(result)
            except TimeoutExpired:
                raise
            except socket.timeout:
                last_error = "连接超时"
                last_error_code = errno.ETIMEDOUT
            except socket.error as e:
                last_error_code = e.errno if e.errno else errno.ECONNREFUSED
                last_error = self._get_error_description(last_error_code)
        
        return False, f"TCP连接失败 - {last_error}", False
    
    def check_udp_port(self, host: str, port: int) -> Tuple[bool, str, bool]:
        """检测UDP端口（支持IPv6，区分ICMP不可达和超时）
        
        Returns:
            (success, message, is_dns_failure)
        """
        addr_info = self._resolve_address(host, port)
        
        if not addr_info:
            return False, "DNS解析失败", True
        
        for af, socktype, proto, canonname, sa in addr_info:
            try:
                self._check_total_timeout()
                
                sock = socket.socket(af, socktype, proto)
                sock.settimeout(self.timeout)
                
                test_message = b'PING'
                sock.sendto(test_message, sa)
                
                try:
                    data, server = sock.recvfrom(1024)
                    sock.close()
                    ip_ver = "IPv6" if af == socket.AF_INET6 else "IPv4"
                    return True, f"UDP响应成功 ({ip_ver})", False
                except socket.timeout:
                    sock.close()
                    continue
                except ConnectionResetError:
                    sock.close()
                    return False, "UDP端口不可达 (ICMP端口不可达)", False
                except socket.error as e:
                    sock.close()
                    if e.errno in [errno.ECONNREFUSED, errno.ECONNRESET]:
                        return False, "UDP端口不可达 (ICMP端口不可达)", False
                    elif e.errno == errno.EHOSTUNREACH:
                        return False, "UDP主机不可达", False
                    elif e.errno == errno.ENETUNREACH:
                        return False, "UDP网络不可达", False
                    continue
                    
            except TimeoutExpired:
                raise
            except socket.gaierror:
                continue
            except Exception:
                continue
        
        return False, "UDP连接超时 (无响应)", False
    
    def check_port_with_retry(self, host: str, port: int) -> Tuple[bool, str, int]:
        """带重试机制的端口检测
        
        DNS解析失败不重试
        """
        last_error = ""
        for attempt in range(1, self.retries + 1):
            try:
                if self.protocol == "TCP":
                    success, error, is_dns_failure = self.check_tcp_port(host, port)
                else:
                    success, error, is_dns_failure = self.check_udp_port(host, port)
                
                if success:
                    return True, error, attempt
                last_error = error
                
                if is_dns_failure:
                    return False, last_error, attempt
                
                if attempt < self.retries and self.retry_delay > 0:
                    time.sleep(self.retry_delay)
                    
            except TimeoutExpired:
                return False, f"检测超时 - 整体超时", attempt
        
        return False, last_error, self.retries
    
    def call_alert_script(self, host: str, port: int, error: str) -> bool:
        """调用外部告警脚本"""
        if not self.alert_script:
            return False
        
        target_str = self._format_target(host, port)
        
        try:
            with self._print_lock:
                print(f"[告警] 目标 {target_str} 检测失败，正在触发告警...", flush=True)
            
            env = os.environ.copy()
            env.update({
                "TARGET_HOST": host,
                "TARGET_PORT": str(port),
                "PROTOCOL": self.protocol,
                "ERROR_MESSAGE": error
            })
            
            result = subprocess.run(
                [self.alert_script],
                env=env,
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode != 0:
                with self._print_lock:
                    print(f"[告警脚本执行失败] 退出码: {result.returncode}, 错误: {result.stderr}", flush=True)
                return False
            
            with self._print_lock:
                print(f"[告警] 目标 {target_str} 告警已触发", flush=True)
            return True
            
        except subprocess.TimeoutExpired:
            with self._print_lock:
                print(f"[告警脚本执行超时]", flush=True)
            return False
        except Exception as e:
            with self._print_lock:
                print(f"[告警脚本调用异常] {str(e)}", flush=True)
            return False
    
    def safe_print(self, message: str, end: str = "\n"):
        """线程安全的打印"""
        with self._print_lock:
            print(message, end=end, flush=True)


def parse_target_file(file_path: str) -> List[Tuple[str, int]]:
    """解析目标列表文件
    格式: host:port 每行一个
    支持 IPv6 地址: [::1]:8080 或 ::1:8080
    """
    targets = []
    with open(file_path, 'r', encoding='utf-8') as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            
            host = ""
            port = 0
            
            if line.startswith('['):
                end_bracket = line.find(']')
                if end_bracket != -1 and end_bracket + 1 < len(line) and line[end_bracket + 1] == ':':
                    host = line[1:end_bracket]
                    port_part = line[end_bracket + 2:]
                    try:
                        port = int(port_part.strip())
                    except ValueError:
                        print(f"[警告] 第 {line_num} 行端口无效: {line}")
                        continue
                else:
                    print(f"[警告] 第 {line_num} 行 IPv6 地址格式错误: {line}")
                    continue
            else:
                last_colon = line.rfind(':')
                if last_colon != -1:
                    possible_port = line[last_colon + 1:]
                    remaining = line[:last_colon]
                    
                    try:
                        port = int(possible_port.strip())
                        host = remaining.strip()
                    except ValueError:
                        print(f"[警告] 第 {line_num} 行端口无效: {line}")
                        continue
                else:
                    print(f"[警告] 第 {line_num} 行格式错误，缺少端口: {line}")
                    continue
            
            if host and 1 <= port <= 65535:
                targets.append((host, port))
            else:
                print(f"[警告] 第 {line_num} 行端口号无效 (1-65535): {line}")
    
    return targets


def truncate_target_with_port(host: str, port: int, max_len: int) -> str:
    """截断目标，保证端口号完整露出
    
    对于长主机名，从中间截断，保留开头和结尾
    IPv6地址格式: [host]:port
    """
    def _is_ipv6(h: str) -> bool:
        try:
            socket.inet_pton(socket.AF_INET6, h)
            return True
        except (socket.error, ValueError):
            return False
    
    is_ipv6 = _is_ipv6(host)
    
    if is_ipv6:
        full_str = f"[{host}]:{port}"
        port_suffix = f"]:{port}"
        prefix = "["
    else:
        full_str = f"{host}:{port}"
        port_suffix = f":{port}"
        prefix = ""
    
    if len(full_str) <= max_len:
        return full_str
    
    port_len = len(port_suffix)
    prefix_len = len(prefix)
    
    fixed_chars = port_len + prefix_len
    
    if max_len <= fixed_chars:
        return port_suffix[-max_len:]
    
    available_for_host_and_ellipsis = max_len - fixed_chars
    
    if available_for_host_and_ellipsis <= 3:
        result = f"{prefix}...{port_suffix}"
        return result[:max_len]
    
    ellipsis = "..."
    ellipsis_len = len(ellipsis)
    
    available_for_host = available_for_host_and_ellipsis - ellipsis_len
    
    if available_for_host <= 0:
        result = f"{prefix}...{port_suffix}"
        return result[:max_len]
    
    if len(host) <= available_for_host:
        result = f"{prefix}{host}{port_suffix}"
        return result[:max_len]
    
    left_chars = available_for_host // 2
    right_chars = available_for_host - left_chars
    
    left_part = host[:left_chars]
    right_part = host[-right_chars:] if right_chars > 0 else ""
    
    truncated_host = left_part + ellipsis + right_part
    
    result = prefix + truncated_host + port_suffix
    
    if len(result) > max_len:
        result = result[:max_len]
    
    return result


def calculate_column_widths(results: List[Dict]) -> Dict[str, int]:
    """计算各列的最佳宽度"""
    widths = {
        'index': len(str(len(results))) + 2,
        'target': 15,
        'protocol': 6,
        'status': 8,
        'attempts': 6,
        'message': 15
    }
    
    def _format_target_safe(host: str, port: int) -> str:
        try:
            socket.inet_pton(socket.AF_INET6, host)
            return f"[{host}]:{port}"
        except (socket.error, ValueError):
            return f"{host}:{port}"
    
    for result in results:
        target_len = len(_format_target_safe(result['host'], result['port']))
        if target_len > widths['target']:
            widths['target'] = target_len
        
        message_len = len(result['message'])
        if message_len > widths['message']:
            widths['message'] = message_len
    
    widths['target'] = min(max(widths['target'], 15), 35)
    widths['message'] = min(max(widths['message'], 15), 50)
    
    return widths


def truncate_text(text: str, max_len: int) -> str:
    """截断文本到指定长度，超过部分用...表示"""
    if len(text) <= max_len:
        return text
    return text[:max_len - 3] + "..."


def print_result_table(results: List[Dict]):
    """打印检测结果表格（自动调整列宽）"""
    total = len(results)
    success_count = sum(1 for r in results if r['success'])
    failed_count = total - success_count
    
    widths = calculate_column_widths(results)
    
    success_color = "\033[92m"
    failed_color = "\033[91m"
    reset_color = "\033[0m"
    
    total_width = (
        widths['index'] + 1 +
        widths['target'] + 1 +
        widths['protocol'] + 1 +
        widths['status'] + 1 +
        widths['attempts'] + 1 +
        widths['message']
    )
    total_width = max(total_width, 60)
    
    print("\n" + "=" * total_width)
    print("端口检测报告")
    print("=" * total_width)
    
    print(f"\n统计: 总计 {total} 个目标 | "
          f"{success_color}成功 {success_count}{reset_color} | "
          f"{failed_color}失败 {failed_count}{reset_color}")
    print("-" * total_width)
    
    header_format = (
        f"{{:<{widths['index']}}}"
        f"{{:<{widths['target']}}}"
        f"{{:<{widths['protocol']}}}"
        f"{{:<{widths['status']}}}"
        f"{{:<{widths['attempts']}}}"
        f"{{}}"
    )
    
    print(header_format.format(
        '#', '目标', '协议', '状态', '重试', '详情'
    ))
    print("-" * total_width)
    
    for idx, result in enumerate(results, 1):
        status_text = "✓ 成功" if result['success'] else "✗ 失败"
        
        target_formatted = truncate_target_with_port(
            result['host'], 
            result['port'], 
            widths['target']
        )
        message_truncated = truncate_text(result['message'], widths['message'])
        
        if result['success']:
            status = f"{success_color}{status_text}{reset_color}"
        else:
            status = f"{failed_color}{status_text}{reset_color}"
        
        status_padding = " " * (widths['status'] - len(status_text))
        
        print(
            f"{idx:<{widths['index']}}"
            f"{target_formatted:<{widths['target']}}"
            f"{result['protocol']:<{widths['protocol']}}"
            f"{status}{status_padding}"
            f"{result['attempts']:<{widths['attempts']}}"
            f"{message_truncated}"
        )
    
    print("-" * total_width)
    
    if failed_count > 0:
        print(f"\n{failed_color}失败目标列表:{reset_color}")
        print("-" * 40)
        for result in results:
            if not result['success']:
                def _fmt(h, p):
                    try:
                        socket.inet_pton(socket.AF_INET6, h)
                        return f"[{h}]:{p}"
                    except:
                        return f"{h}:{p}"
                print(f"  - {_fmt(result['host'], result['port'])} ({result['protocol']}) - {result['message']}")
        print("-" * 40)
    
    print("\n" + "=" * total_width)


def run_sequential(
    checker: PortChecker,
    targets: List[Tuple[str, int]],
    protocol: str,
    success_color: str,
    failed_color: str,
    reset_color: str
) -> Tuple[List[Dict], List[Tuple[str, int, str]]]:
    """顺序执行检测"""
    results = []
    failed_targets = []
    
    for host, port in targets:
        target_str = checker._format_target(host, port)
        checker.safe_print(
            f"[检测中] {target_str} ({protocol.upper()})...",
            end=""
        )
        
        try:
            success, message, attempts = checker.check_port_with_retry(host, port)
        except TimeoutExpired as e:
            success = False
            message = str(e)
            attempts = 1
        
        if success:
            checker.safe_print(
                f" {success_color}✓ 成功{reset_color} (重试{attempts}次)"
            )
        else:
            checker.safe_print(
                f" {failed_color}✗ 失败{reset_color} - {message}"
            )
            failed_targets.append((host, port, message))
            if checker.alert_script:
                checker.call_alert_script(host, port, message)
        
        results.append({
            'host': host,
            'port': port,
            'protocol': protocol.upper(),
            'success': success,
            'message': message,
            'attempts': attempts
        })
    
    return results, failed_targets


def run_concurrent(
    checker: PortChecker,
    targets: List[Tuple[str, int]],
    protocol: str,
    concurrency: int,
    success_color: str,
    failed_color: str,
    reset_color: str,
    quiet: bool = False
) -> Tuple[List[Dict], List[Tuple[str, int, str]]]:
    """并发执行检测
    
    Args:
        quiet: 静默模式，不输出实时进度
    """
    results = []
    failed_targets = []
    result_lock = threading.Lock()
    print_lock = threading.Lock()
    
    if not quiet:
        print(f"[并发模式] 使用 {concurrency} 线程并发检测，进度输出可能不按顺序...")
        print("-" * 80)
    
    def check_single_target(host: str, port: int) -> Dict:
        """检测单个目标"""
        target_str = checker._format_target(host, port)
        
        try:
            success, message, attempts = checker.check_port_with_retry(host, port)
        except TimeoutExpired as e:
            success = False
            message = str(e)
            attempts = 1
        
        if not quiet:
            with print_lock:
                if success:
                    status_str = f"{success_color}✓ 成功{reset_color}"
                    print(f"[检测中] {target_str} ({protocol.upper()})... {status_str} (重试{attempts}次)", flush=True)
                else:
                    status_str = f"{failed_color}✗ 失败{reset_color}"
                    print(f"[检测中] {target_str} ({protocol.upper()})... {status_str} - {message}", flush=True)
        
        if not success and checker.alert_script:
            checker.call_alert_script(host, port, message)
        
        return {
            'host': host,
            'port': port,
            'protocol': protocol.upper(),
            'success': success,
            'message': message,
            'attempts': attempts
        }
    
    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        future_to_target = {
            executor.submit(check_single_target, host, port): (host, port)
            for host, port in targets
        }
        
        for future in as_completed(future_to_target):
            try:
                result = future.result()
                with result_lock:
                    results.append(result)
                    if not result['success']:
                        failed_targets.append((
                            result['host'],
                            result['port'],
                            result['message']
                        ))
            except Exception as e:
                host, port = future_to_target[future]
                target_str = checker._format_target(host, port)
                with print_lock:
                    print(f"[错误] {target_str} 检测异常: {e}", flush=True)
    
    results.sort(key=lambda x: targets.index((x['host'], x['port'])))
    
    return results, failed_targets


def main():
    parser = argparse.ArgumentParser(description='批量端口检测工具')
    parser.add_argument('-f', '--file', required=True, help='目标列表文件路径')
    parser.add_argument('-p', '--protocol', choices=['TCP', 'UDP', 'tcp', 'udp'], 
                        default='TCP', help='探测协议 (TCP/UDP)，默认TCP')
    parser.add_argument('-t', '--timeout', type=float, default=2.0, 
                        help='超时时间(秒)，默认2.0')
    parser.add_argument('-r', '--retries', type=int, default=1, 
                        help='重试次数，默认1次 (DNS解析失败不重试)')
    parser.add_argument('-d', '--retry-delay', type=float, default=1.0,
                        help='重试间隔时间(秒)，默认1.0秒')
    parser.add_argument('-c', '--concurrency', type=int, default=0,
                        help='并发数，0表示顺序执行(默认)，>0启用并发')
    parser.add_argument('-q', '--quiet', action='store_true',
                        help='静默模式，并发时不输出实时进度，只显示最终表格')
    parser.add_argument('-T', '--total-timeout', type=float, default=None,
                        help='整体超时时间(秒)，超过此时间程序退出，默认无限制')
    parser.add_argument('-a', '--alert', help='告警脚本路径，检测失败时调用')
    
    args = parser.parse_args()
    protocol = args.protocol.upper()
    
    success_color = "\033[92m"
    failed_color = "\033[91m"
    reset_color = "\033[0m"
    
    print(f"端口检测工具启动")
    print(f"目标文件: {args.file}")
    print(f"探测协议: {protocol}")
    print(f"超时时间: {args.timeout}秒")
    print(f"重试次数: {args.retries}次 (DNS解析失败不重试)")
    print(f"重试间隔: {args.retry_delay}秒")
    if args.concurrency > 0:
        print(f"并发模式: 启用 ({args.concurrency} 线程)")
        if args.quiet:
            print(f"静默模式: 已启用")
    else:
        print(f"执行模式: 顺序执行")
    if args.total_timeout:
        print(f"整体超时: {args.total_timeout}秒")
    if args.alert:
        print(f"告警脚本: {args.alert}")
    print("-" * 80)
    
    try:
        targets = parse_target_file(args.file)
    except FileNotFoundError:
        print(f"错误: 目标文件不存在: {args.file}")
        return 1
    except Exception as e:
        print(f"错误: 解析目标文件失败: {str(e)}")
        return 1
    
    if not targets:
        print("错误: 目标文件中没有有效的目标")
        return 1
    
    print(f"共加载 {len(targets)} 个目标\n")
    
    try:
        checker = PortChecker(
            protocol=args.protocol,
            timeout=args.timeout,
            retries=args.retries,
            retry_delay=args.retry_delay,
            alert_script=args.alert,
            total_timeout=args.total_timeout
        )
    except (FileNotFoundError, PermissionError, ValueError) as e:
        print(f"错误: {e}")
        return 1
    
    def _signal_handler(signum, frame):
        print(f"\n\n{failed_color}检测被用户中断{reset_color}")
        sys.exit(130)
    
    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)
    
    try:
        if args.concurrency > 0:
            results, failed_targets = run_concurrent(
                checker, targets, protocol, args.concurrency,
                success_color, failed_color, reset_color,
                quiet=args.quiet
            )
        else:
            results, failed_targets = run_sequential(
                checker, targets, protocol,
                success_color, failed_color, reset_color
            )
    except TimeoutExpired as e:
        print(f"\n{failed_color}错误: {e}{reset_color}")
        return 3
    
    print_result_table(results)
    
    if failed_targets:
        print(f"\n{failed_color}警告: 检测到 {len(failed_targets)} 个不可达目标{reset_color}")
        return 2
    else:
        print(f"\n{success_color}所有目标均可达{reset_color}")
        return 0


if __name__ == '__main__':
    sys.exit(main())
