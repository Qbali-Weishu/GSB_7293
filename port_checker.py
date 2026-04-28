#!/usr/bin/env python3
"""
批量端口检测工具
支持TCP/UDP协议探测，失败告警，终端输出检测表
"""

import argparse
import socket
import subprocess
import time
from typing import List, Tuple, Dict, Optional


class PortChecker:
    def __init__(self, protocol: str, timeout: float, retries: int, alert_script: Optional[str] = None):
        self.protocol = protocol.upper()
        self.timeout = timeout
        self.retries = retries
        self.alert_script = alert_script
        
    def check_tcp_port(self, host: str, port: int) -> Tuple[bool, str]:
        """检测TCP端口"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            if result == 0:
                return True, "TCP连接成功"
            else:
                return False, f"TCP连接失败 (错误码: {result})"
        except socket.gaierror:
            return False, "DNS解析失败"
        except socket.timeout:
            return False, "TCP连接超时"
        except Exception as e:
            return False, f"TCP连接异常: {str(e)}"
    
    def check_udp_port(self, host: str, port: int) -> Tuple[bool, str]:
        """检测UDP端口"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)
            
            test_message = b'PING'
            sock.sendto(test_message, (host, port))
            
            data, server = sock.recvfrom(1024)
            sock.close()
            return True, "UDP响应成功"
        except socket.timeout:
            return False, "UDP连接超时"
        except ConnectionRefusedError:
            return False, "UDP连接被拒绝"
        except socket.gaierror:
            return False, "DNS解析失败"
        except Exception as e:
            return False, f"UDP连接异常: {str(e)}"
    
    def check_port_with_retry(self, host: str, port: int) -> Tuple[bool, str, int]:
        """带重试机制的端口检测"""
        last_error = ""
        for attempt in range(1, self.retries + 1):
            if self.protocol == "TCP":
                success, error = self.check_tcp_port(host, port)
            else:
                success, error = self.check_udp_port(host, port)
            
            if success:
                return True, error, attempt
            last_error = error
            
            if attempt < self.retries:
                time.sleep(0.5)
        
        return False, last_error, self.retries
    
    def call_alert_script(self, host: str, port: int, error: str):
        """调用外部告警脚本"""
        if not self.alert_script:
            return
        
        try:
            env = {
                "TARGET_HOST": host,
                "TARGET_PORT": str(port),
                "PROTOCOL": self.protocol,
                "ERROR_MESSAGE": error
            }
            
            result = subprocess.run(
                [self.alert_script],
                env=env,
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode != 0:
                print(f"[告警脚本执行失败] 退出码: {result.returncode}, 错误: {result.stderr}")
        except Exception as e:
            print(f"[告警脚本调用异常] {str(e)}")


def parse_target_file(file_path: str) -> List[Tuple[str, int]]:
    """解析目标列表文件
    格式: host:port 每行一个
    """
    targets = []
    with open(file_path, 'r', encoding='utf-8') as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            
            if ':' in line:
                parts = line.rsplit(':', 1)
                host = parts[0].strip()
                try:
                    port = int(parts[1].strip())
                    if 1 <= port <= 65535:
                        targets.append((host, port))
                    else:
                        print(f"[警告] 第 {line_num} 行端口号无效: {line}")
                except ValueError:
                    print(f"[警告] 第 {line_num} 行格式错误: {line}")
            else:
                print(f"[警告] 第 {line_num} 行格式错误，缺少端口: {line}")
    
    return targets


def print_result_table(results: List[Dict]):
    """打印检测结果表格"""
    total = len(results)
    success_count = sum(1 for r in results if r['success'])
    failed_count = total - success_count
    
    print("\n" + "=" * 80)
    print("端口检测报告")
    print("=" * 80)
    
    success_color = "\033[92m"
    failed_color = "\033[91m"
    reset_color = "\033[0m"
    
    print(f"\n统计: 总计 {total} 个目标 | "
          f"{success_color}成功 {success_count}{reset_color} | "
          f"{failed_color}失败 {failed_count}{reset_color}")
    print("-" * 80)
    
    print(f"{'#':<4} {'目标':<25} {'协议':<6} {'状态':<8} {'重试':<6} {'详情'}")
    print("-" * 80)
    
    for idx, result in enumerate(results, 1):
        status = f"{success_color}✓ 成功{reset_color}" if result['success'] else f"{failed_color}✗ 失败{reset_color}"
        target = f"{result['host']}:{result['port']}"
        print(f"{idx:<4} {target:<25} {result['protocol']:<6} {status:<16} {result['attempts']:<6} {result['message']}")
    
    print("-" * 80)
    
    if failed_count > 0:
        print(f"\n{failed_color}失败目标列表:{reset_color}")
        print("-" * 40)
        for result in results:
            if not result['success']:
                print(f"  - {result['host']}:{result['port']} ({result['protocol']}) - {result['message']}")
        print("-" * 40)
    
    print("\n" + "=" * 80)


def main():
    parser = argparse.ArgumentParser(description='批量端口检测工具')
    parser.add_argument('-f', '--file', required=True, help='目标列表文件路径')
    parser.add_argument('-p', '--protocol', choices=['TCP', 'UDP', 'tcp', 'udp'], 
                        default='TCP', help='探测协议 (TCP/UDP)，默认TCP')
    parser.add_argument('-t', '--timeout', type=float, default=2.0, 
                        help='超时时间(秒)，默认2.0')
    parser.add_argument('-r', '--retries', type=int, default=1, 
                        help='重试次数，默认1次')
    parser.add_argument('-a', '--alert', help='告警脚本路径，检测失败时调用')
    
    args = parser.parse_args()
    
    print(f"端口检测工具启动")
    print(f"目标文件: {args.file}")
    print(f"探测协议: {args.protocol.upper()}")
    print(f"超时时间: {args.timeout}秒")
    print(f"重试次数: {args.retries}次")
    if args.alert:
        print(f"告警脚本: {args.alert}")
    print("-" * 80)
    
    try:
        targets = parse_target_file(args.file)
    except FileNotFoundError:
        print(f"错误: 目标文件不存在: {args.file}")
        return
    except Exception as e:
        print(f"错误: 解析目标文件失败: {str(e)}")
        return
    
    if not targets:
        print("错误: 目标文件中没有有效的目标")
        return
    
    print(f"共加载 {len(targets)} 个目标\n")
    
    success_color = "\033[92m"
    failed_color = "\033[91m"
    reset_color = "\033[0m"
    
    checker = PortChecker(
        protocol=args.protocol,
        timeout=args.timeout,
        retries=args.retries,
        alert_script=args.alert
    )
    
    results = []
    failed_targets = []
    
    for host, port in targets:
        print(f"[检测中] {host}:{port} ({args.protocol.upper()})...", end="", flush=True)
        
        success, message, attempts = checker.check_port_with_retry(host, port)
        
        if success:
            print(f" {success_color}✓ 成功{reset_color} (重试{attempts}次)")
        else:
            print(f" {failed_color}✗ 失败{reset_color} - {message}")
            failed_targets.append((host, port, message))
            if args.alert:
                checker.call_alert_script(host, port, message)
        
        results.append({
            'host': host,
            'port': port,
            'protocol': args.protocol.upper(),
            'success': success,
            'message': message,
            'attempts': attempts
        })
    
    print_result_table(results)
    
    if failed_targets:
        print(f"\n\033[91m警告: 检测到 {len(failed_targets)} 个不可达目标\033[0m")
    else:
        print("\n\033[92m所有目标均可达\033[0m")


if __name__ == '__main__':
    main()
