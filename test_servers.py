#!/usr/bin/env python3
"""
测试服务脚本 - 用于临时启动和关闭多个测试端口
支持TCP和UDP协议，确保端口真监听后才返回成功
"""

import argparse
import socket
import threading
import time
import sys
import os
import signal
from typing import List, Tuple, Optional


class TestServer:
    def __init__(self, port: int, protocol: str = "TCP"):
        self.port = port
        self.protocol = protocol.upper()
        self.running = False
        self.ready = False
        self.thread: Optional[threading.Thread] = None
        self.sock: Optional[socket.socket] = None
        self._startup_error: Optional[str] = None
    
    def start_tcp_server(self):
        """启动TCP服务"""
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.settimeout(1.0)
            self.sock.bind(('0.0.0.0', self.port))
            self.sock.listen(5)
            self.running = True
            self.ready = True
            
            while self.running:
                try:
                    conn, addr = self.sock.accept()
                    conn.close()
                except socket.timeout:
                    continue
                except Exception:
                    if self.running:
                        raise
        except Exception as e:
            self._startup_error = str(e)
            self.running = False
            self.ready = False
    
    def start_udp_server(self):
        """启动UDP服务"""
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.settimeout(1.0)
            self.sock.bind(('0.0.0.0', self.port))
            self.running = True
            self.ready = True
            
            while self.running:
                try:
                    data, addr = self.sock.recvfrom(1024)
                    self.sock.sendto(b'PONG', addr)
                except socket.timeout:
                    continue
                except Exception:
                    if self.running:
                        raise
        except Exception as e:
            self._startup_error = str(e)
            self.running = False
            self.ready = False
    
    def _verify_tcp_port(self) -> bool:
        """验证TCP端口是否真的在监听"""
        try:
            test_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            test_sock.settimeout(0.5)
            result = test_sock.connect_ex(('127.0.0.1', self.port))
            test_sock.close()
            return result == 0
        except Exception:
            return False
    
    def _verify_udp_port(self) -> bool:
        """验证UDP端口是否真的在监听
        
        UDP是无连接的，需要多次尝试来确保可靠性
        """
        max_attempts = 3
        timeout_per_attempt = 0.5
        
        for attempt in range(max_attempts):
            try:
                test_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                test_sock.settimeout(timeout_per_attempt)
                
                test_sock.sendto(b'PING', ('127.0.0.1', self.port))
                
                try:
                    data, _ = test_sock.recvfrom(1024)
                    test_sock.close()
                    if data == b'PONG':
                        return True
                except socket.timeout:
                    test_sock.close()
                    continue
                except ConnectionResetError:
                    test_sock.close()
                    continue
                    
            except Exception:
                continue
        
        return False
    
    def start(self, timeout: float = 5.0) -> bool:
        """启动服务线程，并验证端口真的在监听
        
        Args:
            timeout: 等待服务就绪的超时时间（秒）
            
        Returns:
            True 如果服务成功启动并验证通过，False 否则
        """
        if self.running:
            return self.ready
        
        self.ready = False
        self._startup_error = None
        
        if self.protocol == "TCP":
            target = self.start_tcp_server
        else:
            target = self.start_udp_server
        
        self.thread = threading.Thread(target=target, daemon=True)
        self.thread.start()
        
        start_time = time.time()
        while time.time() - start_time < timeout:
            if self._startup_error:
                print(f"[错误] {self.protocol} 端口 {self.port} 启动失败: {self._startup_error}")
                return False
            
            if self.ready:
                if self.protocol == "TCP":
                    if self._verify_tcp_port():
                        return True
                else:
                    if self._verify_udp_port():
                        return True
            
            time.sleep(0.1)
        
        if self._startup_error:
            print(f"[错误] {self.protocol} 端口 {self.port} 启动失败: {self._startup_error}")
        else:
            print(f"[错误] {self.protocol} 端口 {self.port} 启动超时")
        
        self.running = False
        self.ready = False
        return False
    
    def stop(self):
        """停止服务"""
        self.running = False
        self.ready = False
        if self.sock:
            try:
                self.sock.close()
            except:
                pass
        if self.thread:
            self.thread.join(timeout=2.0)


class ServerManager:
    def __init__(self):
        self.servers: List[TestServer] = []
        self.pid_file = '/tmp/test_servers.pid'
    
    def save_pid(self):
        """保存PID到文件"""
        with open(self.pid_file, 'w') as f:
            f.write(str(os.getpid()))
    
    def load_pid(self) -> Optional[int]:
        """从文件加载PID"""
        if os.path.exists(self.pid_file):
            with open(self.pid_file, 'r') as f:
                try:
                    return int(f.read().strip())
                except:
                    return None
        return None
    
    def clear_pid(self):
        """清除PID文件"""
        if os.path.exists(self.pid_file):
            os.remove(self.pid_file)
    
    def start_servers(self, ports: List[int], protocol: str = "TCP") -> int:
        """启动多个服务，确保每个端口都真的在监听"""
        started = 0
        for port in ports:
            print(f"[启动中] {protocol} 端口 {port}...", end="", flush=True)
            
            server = TestServer(port, protocol)
            if server.start():
                self.servers.append(server)
                started += 1
                print(f" \033[92m✓ 已启动\033[0m")
            else:
                print(f" \033[91m✗ 失败\033[0m")
        
        return started
    
    def stop_all(self):
        """停止所有服务"""
        for server in self.servers:
            print(f"[停止中] {server.protocol} 端口 {server.port}...", end="", flush=True)
            server.stop()
            print(f" \033[92m✓ 已停止\033[0m")
        self.servers.clear()
        self.clear_pid()


def parse_port_list(port_str: str) -> List[int]:
    """解析端口列表
    支持格式: 8080,8081,8082 或 8080-8085
    """
    ports = []
    for part in port_str.split(','):
        part = part.strip()
        if '-' in part:
            try:
                start, end = part.split('-')
                start_port = int(start.strip())
                end_port = int(end.strip())
                if 1 <= start_port <= 65535 and 1 <= end_port <= 65535:
                    ports.extend(range(min(start_port, end_port), max(start_port, end_port) + 1))
            except ValueError:
                continue
        else:
            try:
                port = int(part)
                if 1 <= port <= 65535:
                    ports.append(port)
            except ValueError:
                continue
    return sorted(set(ports))


def main():
    parser = argparse.ArgumentParser(description='测试服务管理脚本')
    parser.add_argument('action', choices=['start', 'stop', 'status'], help='操作类型: start/stop/status')
    parser.add_argument('-p', '--ports', help='端口列表 (如: 8080,8081,8082 或 8080-8085)')
    parser.add_argument('-t', '--protocol', choices=['TCP', 'UDP', 'tcp', 'udp'], 
                        default='TCP', help='协议类型，默认TCP')
    
    args = parser.parse_args()
    protocol = args.protocol.upper()
    
    manager = ServerManager()
    
    if args.action == 'start':
        if not args.ports:
            print("错误: 使用 start 命令时必须指定 -p/--ports 参数")
            sys.exit(1)
        
        ports = parse_port_list(args.ports)
        if not ports:
            print("错误: 无效的端口列表")
            sys.exit(1)
        
        print(f"正在启动 {protocol} 服务端口: {', '.join(map(str, ports))}")
        print("-" * 50)
        
        started = manager.start_servers(ports, protocol)
        
        if started > 0:
            manager.save_pid()
            print("-" * 50)
            print(f"成功启动 {started} 个 {protocol} 服务")
            print(f"PID已保存到: {manager.pid_file}")
            print("\n服务运行中... 按 Ctrl+C 停止")
            
            def signal_handler(signum, frame):
                print("\n正在停止服务...")
                manager.stop_all()
                print("已停止所有服务")
                sys.exit(0)
            
            signal.signal(signal.SIGINT, signal_handler)
            signal.signal(signal.SIGTERM, signal_handler)
            
            while True:
                time.sleep(1)
        else:
            print("没有成功启动任何服务")
            sys.exit(1)
    
    elif args.action == 'stop':
        pid = manager.load_pid()
        if pid:
            try:
                os.kill(pid, signal.SIGTERM)
                print(f"已发送停止信号到进程 {pid}")
                manager.clear_pid()
            except ProcessLookupError:
                print(f"进程 {pid} 不存在")
                manager.clear_pid()
            except Exception as e:
                print(f"停止失败: {e}")
        else:
            print("没有找到运行中的服务进程")
    
    elif args.action == 'status':
        pid = manager.load_pid()
        if pid:
            try:
                os.kill(pid, 0)
                print(f"服务正在运行 (PID: {pid})")
            except ProcessLookupError:
                print(f"PID文件存在但进程不存在 (PID: {pid})，正在清理...")
                manager.clear_pid()
        else:
            print("没有运行中的服务")


if __name__ == '__main__':
    main()
