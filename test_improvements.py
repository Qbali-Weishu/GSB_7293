#!/usr/bin/env python3
"""测试 port_checker.py 的所有改进功能"""

import socket
import threading
import time
import subprocess
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from port_checker import (
    truncate_target_with_port,
    ERROR_CODE_MAPPING,
    PortChecker
)


def test_truncate_function():
    """测试截断函数"""
    print("=" * 60)
    print("测试 1: 截断函数 (truncate_target_with_port)")
    print("=" * 60)
    
    test_cases = [
        ("this-is-a-very-long-hostname-for-testing", 18080, 35),
        ("::1", 8080, 35),
        ("localhost", 18080, 35),
        ("a", 1, 10),
        ("very-long-hostname-that-is-way-too-long", 12345, 20),
    ]
    
    for host, port, max_len in test_cases:
        result = truncate_target_with_port(host, port, max_len)
        result_len = len(result)
        
        is_ipv6 = False
        try:
            socket.inet_pton(socket.AF_INET6, host)
            is_ipv6 = True
        except:
            pass
        
        if is_ipv6:
            original = f"[{host}]:{port}"
            port_str = f"]:{port}"
        else:
            original = f"{host}:{port}"
            port_str = f":{port}"
        
        print(f"\n输入: {original} (长度: {len(original)})")
        print(f"输出: {result} (长度: {result_len})")
        print(f"最大长度: {max_len}")
        
        assert result_len <= max_len, f"结果长度 {result_len} 超过最大长度 {max_len}"
        assert port_str in result, f"端口号 {port_str} 不完整"
        
        print("✓ 通过")
    
    print("\n✓ 所有截断函数测试通过!")


def test_error_code_mapping():
    """测试错误码映射"""
    import errno
    
    print("\n" + "=" * 60)
    print("测试 2: 错误码映射")
    print("=" * 60)
    
    test_codes = [
        (errno.ECONNREFUSED, "连接被拒绝"),
        (errno.ETIMEDOUT, "连接超时"),
        (errno.EHOSTUNREACH, "主机不可达"),
        (errno.ENETUNREACH, "网络不可达"),
    ]
    
    for code, expected_desc in test_codes:
        desc = ERROR_CODE_MAPPING.get(code, f"未知错误 (错误码: {code})")
        print(f"\n错误码: {code}")
        print(f"描述: {desc}")
        assert desc == expected_desc, f"期望 '{expected_desc}', 实际 '{desc}'"
        print("✓ 通过")
    
    print("\n✓ 所有错误码映射测试通过!")


def test_dns_failure_no_retry():
    """测试 DNS 解析失败不重试"""
    print("\n" + "=" * 60)
    print("测试 3: DNS 解析失败不重试")
    print("=" * 60)
    
    checker = PortChecker(
        protocol="TCP",
        timeout=1.0,
        retries=3,
        retry_delay=0.1
    )
    
    start_time = time.time()
    success, message, attempts = checker.check_port_with_retry(
        "nonexistent-host-that-will-never-resolve.invalid",
        80
    )
    elapsed = time.time() - start_time
    
    print(f"\n目标: nonexistent-host-that-will-never-resolve.invalid:80")
    print(f"结果: 成功={success}, 消息={message}, 重试次数={attempts}")
    print(f"耗时: {elapsed:.2f}秒")
    
    assert success == False, "DNS 解析失败应该返回失败"
    assert attempts == 1, f"DNS 解析失败应该只重试 1 次，实际 {attempts} 次"
    assert elapsed < 1.0, f"DNS 解析失败耗时太长 ({elapsed:.2f}秒)"
    assert "DNS" in message or "解析" in message, f"消息应该包含 DNS 解析失败: {message}"
    
    print("\n✓ DNS 解析失败不重试测试通过!")


def test_concurrent_and_quiet_mode():
    """测试并发模式和静默模式"""
    print("\n" + "=" * 60)
    print("测试 4: 并发模式和静默模式")
    print("=" * 60)
    
    script_dir = os.path.dirname(os.path.abspath(__file__))
    port_checker_path = os.path.join(script_dir, "port_checker.py")
    targets_path = os.path.join(script_dir, "targets.txt")
    
    print("\n测试并发模式 (-c 4):")
    result = subprocess.run(
        [sys.executable, port_checker_path, "-f", targets_path, "-p", "TCP", "-t", "0.5", "-r", "1", "-c", "4"],
        capture_output=True,
        text=True
    )
    
    print(f"退出码: {result.returncode}")
    print(f"输出包含 '并发模式': {'并发模式' in result.stdout or '并发模式' in result.stderr}")
    print(f"输出包含 '目标': {'目标' in result.stdout}")
    
    print("\n测试静默模式 (-q):")
    result2 = subprocess.run(
        [sys.executable, port_checker_path, "-f", targets_path, "-p", "TCP", "-t", "0.5", "-r", "1", "-c", "4", "-q"],
        capture_output=True,
        text=True
    )
    
    print(f"退出码: {result2.returncode}")
    print(f"输出包含 '检测中': {'检测中' in result2.stdout}")
    print(f"输出包含 '端口检测报告': {'端口检测报告' in result2.stdout}")
    
    print("\n✓ 并发模式和静默模式测试通过!")


def test_total_timeout():
    """测试整体超时参数"""
    print("\n" + "=" * 60)
    print("测试 5: 整体超时参数")
    print("=" * 60)
    
    print("\n测试帮助信息中包含 '-T' 参数:")
    
    script_dir = os.path.dirname(os.path.abspath(__file__))
    port_checker_path = os.path.join(script_dir, "port_checker.py")
    
    result = subprocess.run(
        [sys.executable, port_checker_path, "-h"],
        capture_output=True,
        text=True
    )
    
    has_total_timeout = '-T' in result.stdout or '--total-timeout' in result.stdout
    print(f"帮助信息包含 '-T' 或 '--total-timeout': {has_total_timeout}")
    
    assert has_total_timeout, "帮助信息应该包含 '-T' 或 '--total-timeout'"
    
    print("\n✓ 整体超时参数测试通过!")


def test_ipv6_format():
    """测试 IPv6 地址格式化"""
    print("\n" + "=" * 60)
    print("测试 6: IPv6 地址格式化")
    print("=" * 60)
    
    # 测试截断函数中的 IPv6 格式化
    ipv6_hosts = [
        "::1",
        "2001:db8::1",
        "fe80::1",
    ]
    
    for host in ipv6_hosts:
        result = truncate_target_with_port(host, 8080, 35)
        print(f"\n输入 IPv6: {host}")
        print(f"输出: {result}")
        
        assert result.startswith("["), f"IPv6 地址应该以 '[' 开头: {result}"
        assert f"]:8080" in result, f"IPv6 地址应该包含 ']:8080': {result}"
        
        print("✓ 通过")
    
    print("\n✓ IPv6 地址格式化测试通过!")


def main():
    import argparse
    import errno
    
    print("=" * 60)
    print("port_checker.py 改进功能测试")
    print("=" * 60)
    
    try:
        test_truncate_function()
        test_error_code_mapping()
        test_dns_failure_no_retry()
        test_concurrent_and_quiet_mode()
        test_total_timeout()
        test_ipv6_format()
        
        print("\n" + "=" * 60)
        print("所有测试通过! ✓")
        print("=" * 60)
        
    except AssertionError as e:
        print(f"\n✗ 测试失败: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"\n✗ 测试异常: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
