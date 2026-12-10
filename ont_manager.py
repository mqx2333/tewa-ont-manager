# -*- coding: utf-8 -*-
# ont_manager.py — TEWA / 天邑 光猫（ONT）管理 GUI
# Copyright (C) 2026 mqx2333
# SPDX-License-Identifier: GPL-3.0-or-later
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU General Public License as published by the Free Software
# Foundation, either version 3 of the License, or (at your option) any later
# version.  This program is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for more
# details.
"""
TEWA-708G 光猫 · 超管密码获取 + IPv6 放行规则管理（GUI）

功能
  ① 超管密码：一键 开启Telnet -> 读取设备MAC -> 离线算SU -> 提权 -> 取 telecomadmin 密码
  ② 放行规则：连接光猫 root，查看 / 添加 / 删除 ip6tables (INPUT/FORWARD) 的端口放行规则
  ③ Telnet 开关：一键开关 Telnet（网络层 iptables 拦截新连接；可选定时自动恢复防锁死）
  ④ IPv6 路由修复：光猫下发的委派前缀若落成 on-link，一键补回指向二级路由的下一跳
     （修复因前缀变更导致的全屋 IPv6 双向不通；运行时改动，重启/换前缀后重跑）
  ⑤ IPv6 路由健康检测：一次判断"路由是否正常"——委派路由有无下一跳、放行规则前缀
     是否与当前前缀一致、本机 IPv6 出站、规则端口有没有服务在监听，并给出可执行建议。

依赖：仅 Python 3 标准库（tkinter）。无需第三方包。
用法：python ont_manager.py        （或双击 run.bat）

声明：仅用于自有设备的网络调试。请在法律允许的范围内使用，后果自负。
      放行规则为运行时规则，光猫重启后失效。
"""
import ipaddress
import json
import os
import queue
import re
import socket
import time
import threading
import subprocess
import urllib.request
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, scrolledtext

APP_VERSION = "1.1.0"
CONFIG_PATH = os.path.join(os.path.expanduser("~"), ".tewa_ont_manager.json")
GLOBAL_V6_NET = ipaddress.ip_network("2000::/3")
# DHCPv6 客户端/服务端端口：固件自带的系统规则，永远不会有用户服务监听，不参与“端口监听”检查
SYSTEM_PORTS = {546, 547}

# ---------------------------------------------------------------------------
# SU 密码算法（由设备 MAC 派生 root 密码，社区逆向）
# ---------------------------------------------------------------------------
SU_CT1 = "QbNUTaMecPWVSKdCgXIJRrsfYXwyqpvnDHWzQuPmAGtAxRTphBcwBnNkjbFmvVMqaFkEutSrDCxsCKjBzEyDEUJTZfHZghMHYFdeASGNaUgFtdbYRkshJHkFNXMcKdfw"
SU_CT2 = "NXMcKdfwRkshJHkFaUgFtdbYYFdeASGNZfHZghMHzEyDEUJTDCxsCKjBaFkEutSrjbFmvVMqhBcwBnNkAGtAxRTpDHWzQuPmYXwyqpvngXIJRrsfcPWVSKdCQbNUTaMe"
SU_CT3 = "eMaTUNbQCdKSVWPcfsrRJIXgnvpqywXYmPuQzWHDpTRxAtGAkNnBwcBhqMVvmFbjrStuEkFaBjKCsxCDTJUEDyEzHMhgZHfZNGSAedFYYbdtFgUaFkHJhskRwfdKcMXN"


def generate_su(mac_or_hex):
    """返回 (su1, su2, su3) 三个候选；无效 MAC 返回 ()。"""
    hex_clean = "".join(c for c in mac_or_hex.upper() if c in "0123456789ABCDEF")
    if len(hex_clean) < 12:
        return ()
    v19 = [ord(c) for c in reversed(hex_clean[-8:])]
    v10 = next(((v - 48) | j for j, v in enumerate(v19) if 49 <= v <= 57), 5)
    a1, a2, a3 = [], [], []
    for k in range(len(v19)):
        v15 = (v19[k] & v19[7 - k]) if k < 4 else (v19[k] | v19[k - 4])
        v16 = v15 + v10
        if v16 > 127:
            v10 = k
            v16 = k
        a1.append(SU_CT1[v16])
        a2.append(SU_CT2[v16])
        a3.append(SU_CT3[v16])
        v10 += max(k, 1)
    return ("".join(a1), "".join(a2), "".join(a3))


# ---------------------------------------------------------------------------
# Telnet 会话
# ---------------------------------------------------------------------------
class OntTelnet:
    def __init__(self, host, port=23, user="telnetadmin", password="telnetadmin"):
        self.host = host
        self.port = int(port)
        self.user = user
        self.password = password
        self.sock = None

    def _read(self, max_ms, quiet_ms=None):
        """读到「静默 quiet_ms」或「总计 max_ms」即返回（自适应，比固定 sleep 快很多）。"""
        if quiet_ms is None:
            quiet_ms = min(1000, max(350, int(max_ms) // 3))
        deadline = time.time() + max_ms / 1000.0
        data = b""
        last = time.time()
        self.sock.settimeout(0.15)
        while time.time() < deadline:
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                if data and (time.time() - last) * 1000.0 >= quiet_ms:
                    break
                continue
            except OSError:
                break
            if not chunk:
                break
            data += chunk
            last = time.time()
            if len(data) > 262144:
                break
        return data.decode("latin-1", "replace")

    def _write(self, line):
        self.sock.sendall((line + "\r\n").encode("latin-1"))

    def connect(self):
        self.sock = socket.create_connection((self.host, self.port), timeout=10)
        self._read(1200)
        self._write(self.user)
        self._read(900)
        self._write(self.password)
        self._read(1200)

    def cmd(self, command, wait_ms=900, quiet_ms=None):
        self._write(command)
        return self._read(wait_ms, quiet_ms)

    def read_mac(self):
        out = self.cmd("cat /sys/class/net/eth0/address", 900)
        m = re.search(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", out)
        return m.group(0) if m else ""

    def login_root(self, su_candidates):
        """依次试 SU，成功返回命中的密码，否则 None。成功后停留在 root(#)。"""
        for su in su_candidates:
            self._write("su")
            self._read(700)
            self._write(su)
            out = self._read(1200)
            if "#" not in out:
                out += self._read(900)   # 慢设备兜底：再补读一轮
            if "#" in out:
                return su
        return None

    def close(self):
        try:
            if self.sock:
                self.sock.close()
        except Exception:
            pass
        self.sock = None


# ---------------------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------------------
def enable_telnet_http(host):
    """请求免登录接口开启 Telnet，返回是否收到成功响应。"""
    try:
        with urllib.request.urlopen("http://%s:8080/entelnet.cgi" % host, timeout=6) as r:
            body = r.read().decode("latin-1", "replace")
        return "SUCCESS" in body.upper()
    except Exception:
        return False


def parse_ip6tables(text):
    """把 ip6tables -S 输出解析成规则列表。"""
    rules = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line.startswith("-A "):
            continue
        toks = line.split()
        chain = toks[1] if len(toks) > 1 else ""
        dest = proto = dport = target = ""
        i = 2
        while i < len(toks):
            t = toks[i]
            if t == "-d" and i + 1 < len(toks):
                dest = toks[i + 1]; i += 2; continue
            if t == "-p" and i + 1 < len(toks):
                proto = toks[i + 1]; i += 2; continue
            if t == "--dport" and i + 1 < len(toks):
                dport = toks[i + 1]; i += 2; continue
            if t == "-j" and i + 1 < len(toks):
                target = toks[i + 1]; i += 2; continue
            i += 1
        rules.append({"line": line, "chain": chain, "dest": dest,
                      "proto": proto, "dport": dport, "target": target})
    return rules


_LOCAL64_CACHE = {"t": 0.0, "v": ""}


def local_ipv6_prefix(max_age=60):
    """返回本机 RA 下发的 /64 前缀，如 2001:db8:1:2::/64；取不到返回 ''。
    结果缓存 max_age 秒，避免每次点按钮都起一次 PowerShell（约 1 秒）。"""
    now = time.time()
    if _LOCAL64_CACHE["v"] and now - _LOCAL64_CACHE["t"] < max_age:
        return _LOCAL64_CACHE["v"]
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "(Get-NetIPAddress -AddressFamily IPv6 | "
             "Where-Object {$_.PrefixOrigin -eq 'RouterAdvertisement' -and "
             "$_.IPAddress -notlike 'fe80*' -and $_.PrefixLength -eq 64} | "
             "Select-Object -First 1 -ExpandProperty IPAddress)"],
            capture_output=True, text=True, timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        ip = out.stdout.strip().splitlines()
        ip = ip[0].strip() if ip else ""
        if ip and ":" in ip:
            try:
                net = ipaddress.ip_network(ip + "/64", strict=False)
                val = net.compressed
            except ValueError:
                val = ":".join(ip.split(":")[:4]) + "::/64"
            _LOCAL64_CACHE.update(t=now, v=val)
            return val
    except Exception:
        pass
    return ""


def parse_ip6_routes(text):
    """解析 `ip -6 route` 输出。"""
    routes = []
    for line in text.replace("\r", "").splitlines():
        line = line.strip()
        m = re.match(r"^([0-9A-Fa-f:]+/\d+)\s+(.*)$", line)
        if not m:
            continue
        dest, rest = m.group(1), m.group(2)
        vm = re.search(r"\bvia\s+([0-9A-Fa-f:]+)", rest)
        dm = re.search(r"\bdev\s+(\S+)", rest)
        routes.append({"dest": dest,
                       "via": vm.group(1) if vm else "",
                       "dev": dm.group(1) if dm else ""})
    return routes


def find_delegated_prefix(routes):
    """挑出 br0 上、无下一跳的全局网段（=被委派但没指向二级路由的前缀）。"""
    cands = [r for r in routes
             if r["dev"] == "br0" and not r["via"]
             and re.match(r"^[0-9A-Fa-f:]+/\d+$", r["dest"])
             and not r["dest"].lower().startswith("fe80")]
    if not cands:
        return None
    cands.sort(key=lambda r: int(r["dest"].split("/")[1]))
    return cands[0]["dest"]


def parse_ip6_neigh(text):
    """解析 `ip -6 neigh` 输出。注意：命令已带 dev 时，输出行会省略 dev 字段。"""
    out = []
    pat_dev = re.compile(r"^([0-9A-Fa-f:]+)\s+dev\s+(\S+)\s+lladdr\s+([0-9a-fA-F:]+)\s*(.*)$")
    pat_nodev = re.compile(r"^([0-9A-Fa-f:]+)\s+lladdr\s+([0-9a-fA-F:]+)\s*(.*)$")
    for line in text.replace("\r", "").splitlines():
        line = line.strip()
        m = pat_dev.match(line)
        if m:
            out.append({"addr": m.group(1), "dev": m.group(2),
                        "mac": m.group(3), "flags": m.group(4)})
            continue
        m = pat_nodev.match(line)
        if m:
            out.append({"addr": m.group(1), "dev": "br0",
                        "mac": m.group(2), "flags": m.group(3)})
    return out


def neigh_reachable(neighs, addr):
    """邻居表里该地址是否“链路可达”。返回 True/False/None(无记录)。

    有 lladdr 且状态属于 REACHABLE/DELAY/PROBE/STALE，说明二层地址已知、链路在；
    这比 ping 可靠——有些固件对“全局地址下一跳”的 ping 回程会失败。
    """
    for n in neighs:
        if n["addr"].lower() == addr.lower():
            return any(s in n["flags"].upper()
                       for s in ("REACHABLE", "DELAY", "PROBE", "STALE"))
    return None


def _eui64_linklocal(mac):
    try:
        b = [int(x, 16) for x in mac.split(":")]
    except Exception:
        return ""
    if len(b) != 6:
        return ""
    b[0] ^= 0x02
    return "fe80::%02x%02x:%02xff:fe%02x:%02x%02x" % (b[0], b[1], b[2], b[3], b[4], b[5])


def _eui64_to_mac(addr):
    """从 EUI-64 形式的 IPv6 地址里还原 MAC（IID 含 ff:fe）。"""
    try:
        b = []
        for h in addr.split(":")[-4:]:
            b += [int(h[:2], 16), int(h[2:], 16)]
        if b[3] != 0xff or b[4] != 0xfe:
            return ""
        mac = [b[0] ^ 0x02, b[1], b[2], b[5], b[6], b[7]]
        return ":".join("%02x" % x for x in mac)
    except Exception:
        return ""


def find_router_next_hop(neighs, prefix, routes=None):
    """探测二级路由在 br0 上的下一跳，返回可用于 `via` 的 IPv6 地址（找不到返回 ''）。"""
    net = None
    try:
        import ipaddress
        net = ipaddress.ip_network(prefix, strict=False)
    except Exception:
        pass
    # 1) 邻居表：带 router 标志、落在 prefix 内的全局地址
    for n in neighs:
        if n["dev"] != "br0" or "router" not in n["flags"]:
            continue
        if n["addr"].lower().startswith("fe80"):
            continue
        if net is not None:
            try:
                import ipaddress
                if ipaddress.ip_address(n["addr"]) not in net:
                    continue
            except Exception:
                continue
        return n["addr"]
    # 2) 邻居表：带 router 标志的链路本地地址
    for n in neighs:
        if n["dev"] == "br0" and "router" in n["flags"] \
                and n["addr"].lower().startswith("fe80"):
            return n["addr"]
    # 3) 邻居表：带 router 标志的 MAC -> 链路本地
    for n in neighs:
        if n["dev"] == "br0" and "router" in n["flags"]:
            ll = _eui64_linklocal(n["mac"])
            if ll:
                return ll
    # 4) 从已有 via 路由（旧前缀残留）的 EUI-64 下一跳推链路本地
    if routes:
        for r in routes:
            if r["via"] and "ff:fe" in r["via"].lower():
                ll = _eui64_linklocal(_eui64_to_mac(r["via"])) if _eui64_to_mac(r["via"]) else ""
                if ll:
                    return ll
    return ""


# ---------------------------------------------------------------------------
# 健康检测的判定工具
# ---------------------------------------------------------------------------
def normalize_net(cidr):
    """把任意写法的 IPv6 网段规范成 compressed 形式；非法返回 ''。"""
    try:
        return ipaddress.ip_network(cidr, strict=False).compressed
    except ValueError:
        return ""


def classify_delegated_routes(routes):
    """挑出 br0 上的全局 IPv6 路由（/64 及更粗），标注是否缺下一跳（on-link）。

    返回 [{prefix, via, onlink}]，同一前缀去重（优先保留带 via 的那条）。
    """
    seen = {}
    for r in routes:
        if r["dev"] != "br0":
            continue
        try:
            net = ipaddress.ip_network(r["dest"], strict=False)
        except ValueError:
            continue
        if net.version != 6 or net.prefixlen > 64:
            continue
        if net.network_address not in GLOBAL_V6_NET:
            continue
        item = {"prefix": net.compressed, "via": r["via"], "onlink": not r["via"]}
        old = seen.get(item["prefix"])
        if old is None or (item["via"] and not old["via"]):
            seen[item["prefix"]] = item
    return list(seen.values())


def ont_ping6(c, addr, tries=1, wait_ms=6000, quiet_ms=3000):
    """在光猫上 ping6 指定地址。返回 True / False / None（命令不可用或读不全）。"""
    outs = []
    for cmd in ("ping6 -c %d -W 2 %s 2>&1" % (tries, addr),
                "ping -6 -c %d -W 2 %s 2>&1" % (tries, addr)):
        # ping 输出慢：给足总时长，且静默窗口放宽，避免提前返回读不到结果行
        out = c.cmd(cmd, wait_ms, quiet_ms)
        low = out.lower()
        if "not found" in low or "unknown option" in low or "applet not found" in low:
            continue
        outs.append(low)
        break
    if not outs:
        return None
    low = outs[0]
    if "packet loss" not in low and "transmitted" not in low:
        return None            # 没读到结果行，别误判成“不可达”
    if "0% packet loss" in low or "1 packets received" in low or "1 received" in low:
        return True
    return False


def local_port_listening(port, timeout=0.4):
    """本机是否有服务在监听该端口（先试 IPv6 回环，再试 IPv4）。"""
    try:
        port = int(port)
    except (TypeError, ValueError):
        return None
    for host in ("::1", "127.0.0.1"):
        try:
            s = socket.create_connection((host, port), timeout=timeout)
            s.close()
            return True
        except Exception:
            continue
    return False


def probe_ports(ports):
    """并发探测多个端口是否在监听（逐个探测时，未监听端口会各等满超时）。"""
    if not ports:
        return {}
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=min(8, len(ports))) as ex:
        return dict(zip(ports, ex.map(local_port_listening, ports)))


def allow_ports_from_rules(rules):
    """从 ACCEPT 规则里收集被放行的端口列表（去重、升序；排除 DHCPv6 系统端口）。"""
    ports = []
    for r in rules:
        if r["target"] != "ACCEPT":
            continue
        if not r["dport"] or not r["dport"].isdigit():
            continue
        p = int(r["dport"])
        if p in SYSTEM_PORTS:
            continue
        if p not in ports:
            ports.append(p)
    return sorted(ports)


def rule_prefixes(rules):
    """ACCEPT 规则里出现的目的 /64 前缀集合（规范形式）。"""
    out = set()
    for r in rules:
        if r["target"] != "ACCEPT" or not r["dest"] or not r["dest"].endswith("/64"):
            continue
        n = normalize_net(r["dest"])
        if n:
            out.add(n)
    return out


def load_config():
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_config(data):
    try:
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------
class App:
    def __init__(self, root):
        self.root = root
        self.root.title("TEWA-708G 光猫 · 超管密码 / 放行规则管理  v" + APP_VERSION)
        self.root.geometry("880x690")
        self.root.minsize(800, 620)

        cfg = load_config()
        self.cfg = cfg

        self.su_found = tk.StringVar(value="")
        self.mac_var = tk.StringVar(value=cfg.get("mac", ""))
        self.ip_var = tk.StringVar(value=cfg.get("ip", "192.168.1.1"))
        self.port_var = tk.StringVar(value=cfg.get("port", "23"))
        self.user_var = tk.StringVar(value=cfg.get("user", "telnetadmin"))
        self.pw_var = tk.StringVar(value=cfg.get("password", "telnetadmin"))
        self.status_var = tk.StringVar(value="未连接")
        self.rule_show_all = tk.BooleanVar(value=bool(cfg.get("show_all", False)))
        self.scope_mode = tk.StringVar(value="all")
        self.scope_var = tk.StringVar(value="")
        self.rule_map = {}   # treeview iid -> 规则原始行

        # Telnet 开关状态
        self.tel_state = tk.StringVar(value="未知（点『刷新状态』）")
        self.auto_recover = tk.StringVar(value=str(cfg.get("auto_recover", 300)))

        # 常驻 root 会话：三类操作共用，复用可省掉每次重连 + SU 试错（约 3~5 秒）
        self._root_client = None
        self._root_lock = threading.RLock()

        # IPv6 路由修复 / 健康检测
        self.nexthop_var = tk.StringVar(value="")
        self.route_state = tk.StringVar(value="未检测")
        self.route_state_lbl = None
        self.auto_check = tk.BooleanVar(value=bool(cfg.get("auto_check", False)))
        self.auto_minutes = tk.StringVar(value=str(cfg.get("auto_minutes", 10)))
        self.last_health = None
        self._checking = False
        self.btn_check = None

        # 后台线程 → 主线程的结果队列（Tk 非线程安全，绝不能让工作线程直接碰控件）
        self._results = queue.Queue()
        self._tls = threading.local()   # 保存“本线程的参数快照”，避免后台读 Tk 变量

        self._build_top()
        self._build_notebook()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(3500, self._auto_tick)
        self.root.after(80, self._pump)

    # 《Telnet 关闭》用的封禁规则（只拦新连接，不断开当前会话）
    TEL_RULE = "-p tcp --dport 23 -m conntrack --ctstate NEW -j DROP"

    def _tel_rule_add(self):
        return "iptables -I INPUT 1 " + self.TEL_RULE

    def _tel_rule_del(self):
        return "iptables -D INPUT " + self.TEL_RULE

    # -- 顶部：连接参数 ----------------------------------------------------
    def _build_top(self):
        f = ttk.LabelFrame(self.root, text="连接参数（光猫）")
        f.pack(fill="x", padx=10, pady=(10, 4))
        rows = [
            ("光猫 IP", self.ip_var, 12),
            ("Telnet 端口", self.port_var, 6),
            ("用户", self.user_var, 12),
            ("密码", self.pw_var, 12),
        ]
        for idx, (label, var, width) in enumerate(rows):
            ttk.Label(f, text=label).grid(row=0, column=idx * 2, padx=(8, 2), pady=8, sticky="e")
            e = ttk.Entry(f, textvariable=var, width=width)
            e.grid(row=0, column=idx * 2 + 1, padx=(0, 8), pady=8, sticky="w")
        ttk.Label(self.root, textvariable=self.status_var, foreground="#0a7").pack(anchor="w", padx=14)

    # -- Notebook -----------------------------------------------------------
    def _build_notebook(self):
        nb = ttk.Notebook(self.root)
        nb.pack(fill="both", expand=True, padx=10, pady=8)
        self.nb = nb
        self.tab_su = ttk.Frame(nb)
        self.tab_rules = ttk.Frame(nb)
        self.tab_telnet = ttk.Frame(nb)
        self.tab_route = ttk.Frame(nb)
        nb.add(self.tab_su, text="  ① 超管密码  ")
        nb.add(self.tab_rules, text="  ② 放行规则  ")
        nb.add(self.tab_telnet, text="  ③ Telnet 开关  ")
        nb.add(self.tab_route, text="  ④ IPv6 路由修复  ")
        self._build_tab_su()
        self._build_tab_rules()
        self._build_tab_telnet()
        self._build_tab_route()

    # -- Tab 1: 超管密码 ---------------------------------------------------
    def _build_tab_su(self):
        t = self.tab_su
        box = ttk.LabelFrame(t, text="设备 MAC（留空则自动从光猫读取）")
        box.pack(fill="x", padx=8, pady=8)
        ttk.Entry(box, textvariable=self.mac_var, width=26).pack(side="left", padx=8, pady=8)
        ttk.Button(box, text="从光猫读取", command=self.on_read_mac).pack(side="left", padx=4)

        ttk.Button(t, text="⚡ 一键获取超管密码（开Telnet → 提权 → 取密码）",
                   command=self.on_oneclick).pack(fill="x", padx=8, pady=10)

        res = ttk.LabelFrame(t, text="超管密码")
        res.pack(fill="x", padx=8, pady=4)
        row = ttk.Frame(res); row.pack(fill="x", padx=8, pady=8)
        self.pw_show = tk.StringVar(value="—")
        lbl = ttk.Label(row, textvariable=self.pw_show, font=("Consolas", 18, "bold"),
                        foreground="#c00")
        lbl.pack(side="left")
        ttk.Button(row, text="复制", command=self.copy_pw).pack(side="left", padx=12)

        ttk.Label(t, text="日志").pack(anchor="w", padx=10)
        self.log_su = scrolledtext.ScrolledText(t, height=12, font=("Consolas", 9))
        self.log_su.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    # -- Tab 2: 放行规则 ---------------------------------------------------
    def _build_tab_rules(self):
        t = self.tab_rules

        bar = ttk.Frame(t); bar.pack(fill="x", padx=8, pady=6)
        ttk.Button(bar, text="连接并提权", command=self.on_connect).pack(side="left")
        ttk.Button(bar, text="刷新规则", command=self.on_refresh).pack(side="left", padx=6)
        ttk.Checkbutton(bar, text="显示全部规则(含固件默认)", variable=self.rule_show_all,
                        command=self.render_rules_last).pack(side="left", padx=10)
        ttk.Button(bar, text="导出为 .sh", command=self.on_export).pack(side="right")

        cols = ("chain", "proto", "dport", "dest", "target")
        self.tree = ttk.Treeview(t, columns=cols, show="headings", height=9)
        for c, w in zip(cols, (80, 70, 90, 340, 90)):
            self.tree.heading(c, text={"chain": "链", "proto": "协议", "dport": "端口",
                                       "dest": "目的地址(-d)", "target": "动作"}[c])
            self.tree.column(c, width=w, anchor="w")
        self.tree.pack(fill="both", expand=True, padx=8, pady=4)
        self.last_rules = []

        ttk.Button(t, text="删除选中规则", command=self.on_delete).pack(anchor="w", padx=8, pady=(0, 6))

        add = ttk.LabelFrame(t, text="添加放行")
        add.pack(fill="x", padx=8, pady=4)
        r1 = ttk.Frame(add); r1.pack(fill="x", padx=8, pady=6)
        ttk.Label(r1, text="链:").pack(side="left")
        self.cmb_chain = ttk.Combobox(r1, values=["INPUT", "FORWARD", "两者"], width=8, state="readonly")
        self.cmb_chain.current(2); self.cmb_chain.pack(side="left", padx=4)
        ttk.Label(r1, text="协议:").pack(side="left", padx=(10, 0))
        self.cmb_proto = ttk.Combobox(r1, values=["tcp", "udp", "tcp+udp"], width=9, state="readonly")
        self.cmb_proto.current(2); self.cmb_proto.pack(side="left", padx=4)
        ttk.Label(r1, text="端口(可逗号多填):").pack(side="left", padx=(10, 0))
        self.ent_port = ttk.Entry(r1, width=22); self.ent_port.pack(side="left", padx=4)
        self.ent_port.insert(0, self.cfg.get("ports", "10000,10001"))

        r2 = ttk.Frame(add); r2.pack(fill="x", padx=8, pady=(0, 8))
        ttk.Radiobutton(r2, text="所有地址", variable=self.scope_mode, value="all",
                        command=self._scope_state).pack(side="left")
        ttk.Radiobutton(r2, text="指定地址/前缀:", variable=self.scope_mode, value="spec",
                        command=self._scope_state).pack(side="left", padx=(10, 0))
        self.ent_scope = ttk.Entry(r2, textvariable=self.scope_var, width=34)
        self.ent_scope.pack(side="left", padx=4)
        self.btn_scope64 = ttk.Button(r2, text="本机 /64", command=self.fill_local_64)
        self.btn_scope64.pack(side="left", padx=4)
        ttk.Button(r2, text="添加放行", command=self.on_add).pack(side="right")
        self._scope_state()

        ttk.Label(t, text="日志").pack(anchor="w", padx=10)
        self.log_rules = scrolledtext.ScrolledText(t, height=7, font=("Consolas", 9))
        self.log_rules.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    # -- Tab 3: Telnet 开关 ------------------------------------------------
    def _build_tab_telnet(self):
        t = self.tab_telnet

        st = ttk.LabelFrame(t, text="当前状态（端口 23）")
        st.pack(fill="x", padx=8, pady=8)
        ttk.Label(st, textvariable=self.tel_state, font=("Microsoft YaHei", 12, "bold")) \
            .pack(side="left", padx=10, pady=10)
        ttk.Button(st, text="刷新状态", command=self.on_tel_status).pack(side="right", padx=8)

        ops = ttk.Frame(t); ops.pack(fill="x", padx=8, pady=4)
        ttk.Button(ops, text="✔ 开启 Telnet", command=self.on_tel_open) \
            .pack(side="left", ipadx=20, ipady=6)
        ttk.Button(ops, text="✘ 关闭 Telnet", command=self.on_tel_close) \
            .pack(side="left", padx=12, ipadx=20, ipady=6)

        rec = ttk.LabelFrame(t, text="防锁死：关闭后自动恢复")
        rec.pack(fill="x", padx=8, pady=6)
        ttk.Label(rec, text="自动恢复延时(秒)，0 = 不自动恢复:").pack(side="left", padx=8, pady=8)
        ttk.Spinbox(rec, from_=0, to=86400, width=8, textvariable=self.auto_recover) \
            .pack(side="left", padx=4)

        note = ("说明：光猫根文件系统只读，无法持久禁用 telnetd；本开关用 iptables 只拦截"
                "【新的】TCP:23 连接（当前管理会话与放行规则操作不受影响）。\n"
                "· 关闭后，本工具仍能通过已建立的常驻会话再次『开启』；若会话丢失，靠上面的"
                "自动恢复或重启光猫（运行规则会清空、Telnet 也会回到关闭）恢复。")
        ttk.Label(t, text=note, foreground="#666", justify="left") \
            .pack(anchor="w", padx=12, pady=(6, 2))

        ttk.Label(t, text="日志").pack(anchor="w", padx=10)
        self.log_tel = scrolledtext.ScrolledText(t, height=8, font=("Consolas", 9))
        self.log_tel.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    def _port23_open(self):
        try:
            s = socket.create_connection((self._p("ip", "192.168.1.1"), 23), timeout=3)
            s.close()
            return True
        except Exception:
            return False

    def _ensure_tel_root(self):
        """返回常驻 root 会话（内部加锁，供 Telnet 开关复用）。"""
        with self._root_lock:
            return self._get_root_locked()

    def on_tel_status(self):
        self.tel_state.set("检测中…")
        def work():
            return self._port23_open()
        def done(open_, err):
            if err:
                self.tel_state.set("检测失败"); return
            self.tel_state.set("端口 23：开放（Telnet 可用）" if open_ else "端口 23：已关闭/被拦")
        self._run_async(work, done)

    def on_tel_open(self):
        self.log_tel.delete("1.0", "end")
        def work():
            msgs = []
            ok = enable_telnet_http(self._p("ip", "192.168.1.1"))
            msgs.append("[开] entelnet.cgi -> " + ("SUCCESS" if ok else "无响应（可能已开/端口不同）"))
            try:
                def fn(c):
                    c.cmd(self._tel_rule_del(), 700)
                self._root_session(fn)
                msgs.append("[开] 已尝试移除 23 端口封禁规则")
            except Exception as e:
                msgs.append("[开] 未能撤销封禁(无 root 会话时正常): %s" % e)
            return msgs
        def done(res, err):
            if err:
                self._log(self.log_tel, "[-] " + str(err)); return
            for m in res:
                self._log(self.log_tel, m)
            self.on_tel_status()
        self._run_async(work, done)

    def on_tel_close(self):
        self.log_tel.delete("1.0", "end")
        def work():
            msgs = []
            def fn(c):
                c.cmd(self._tel_rule_add(), 800)
                try:
                    n = int(self._p("recover", "0"))
                except Exception:
                    n = 0
                if n > 0:
                    c.cmd("setsid sh -c 'sleep %d; iptables -D INPUT %s' </dev/null "
                          ">/dev/null 2>&1 &" % (n, self.TEL_RULE), 600)
                return n
            n = self._root_session(fn)[0]
            msgs.append("[关] 已拦截新的 TCP:23 连接（iptables DROP NEW）")
            if n > 0:
                msgs.append("[关] 已设置 %d 秒后自动恢复（防锁死）" % n)
            return msgs
        def done(res, err):
            if err:
                self._log(self.log_tel, "[-] " + str(err))
                messagebox.showerror("关闭失败", str(err)); return
            for m in res:
                self._log(self.log_tel, m)
            self.on_tel_status()
        self._run_async(work, done)

    # -- Tab 4: IPv6 路由修复 / 健康检测 -----------------------------------
    def _build_tab_route(self):
        t = self.tab_route

        st = ttk.LabelFrame(t, text="健康状态（点『检测路由健康』刷新）")
        st.pack(fill="x", padx=8, pady=(8, 4))
        self.route_state_lbl = tk.Label(st, textvariable=self.route_state,
                                        font=("Microsoft YaHei", 11, "bold"),
                                        anchor="w", justify="left", wraplength=820)
        self.route_state_lbl.pack(fill="x", padx=10, pady=8)

        tip = ("光猫下发给二级路由的委派前缀，有时会落成 on-link（没有下一跳），"
               "导致光猫把包直接往局域网里 NDP（实际主机在路由器后面），"
               "全屋 IPv6 出站/入站一起失效。\n"
               "『检测』会一次性核对：光猫路由 → 放行规则前缀 → 本机出站 → 端口监听，"
               "并给出该点哪个按钮。修复为运行时改动，光猫重启/换前缀后需重跑。")
        ttk.Label(t, text=tip, wraplength=850, justify="left",
                  foreground="#444").pack(anchor="w", padx=10, pady=4)

        row = ttk.Frame(t); row.pack(fill="x", padx=8, pady=4)
        self.btn_check = ttk.Button(row, text="🔍 检测路由健康", command=self.on_check_route)
        self.btn_check.pack(side="left", ipadx=12, ipady=5)
        ttk.Button(row, text="⚡ 一键修复", command=self.on_fix_route) \
            .pack(side="left", padx=8, ipadx=12, ipady=5)
        ttk.Button(row, text="查看当前路由", command=self.on_show_routes) \
            .pack(side="left", padx=4)
        ttk.Button(row, text="📌 重钉放行（前缀变了）", command=self.on_repin) \
            .pack(side="left", padx=4)

        row2 = ttk.Frame(t); row2.pack(fill="x", padx=8, pady=2)
        ttk.Label(row2, text="下一跳(留空自动探测):").pack(side="left")
        ttk.Entry(row2, textvariable=self.nexthop_var, width=36).pack(side="left", padx=4)
        ttk.Checkbutton(row2, text="启动后自动检测", variable=self.auto_check) \
            .pack(side="left", padx=(16, 2))
        ttk.Label(row2, text="每").pack(side="left")
        ttk.Spinbox(row2, from_=1, to=1440, width=4, textvariable=self.auto_minutes) \
            .pack(side="left", padx=2)
        ttk.Label(row2, text="分钟").pack(side="left")

        ttk.Label(t, text="日志").pack(anchor="w", padx=10, pady=(6, 0))
        self.log_route = scrolledtext.ScrolledText(t, height=12, font=("Consolas", 9))
        self.log_route.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    def _set_route_state(self, text, level="unknown"):
        self.route_state.set(text)
        colors = {"ok": "#0a7", "warn": "#b8860b", "bad": "#c00", "unknown": "#666"}
        try:
            self.route_state_lbl.configure(foreground=colors.get(level, "#666"))
        except Exception:
            pass

    # -- 健康检测 ----------------------------------------------------------
    def _set_check_btn(self, enabled):
        try:
            if self.btn_check is not None:
                self.btn_check.configure(state="normal" if enabled else "disabled")
        except Exception:
            pass

    def on_check_route(self, silent=False):
        if self._checking:
            self.status_var.set("检测进行中…")
            if not silent:
                self._log(self.log_route,
                          "[i] 上一次检测还在进行，请等它跑完（约 5~10 秒）")
            return
        self._checking = True
        self._set_check_btn(False)
        self.status_var.set("检测中…")
        if not silent:
            self.log_route.delete("1.0", "end")
            self._log(self.log_route,
                      "[…] 正在读光猫路由 / 规则，并探测本机出站与端口（约 5~10 秒）…")
            self._set_route_state("检测中…（读光猫路由 / 规则 / 本机出站）", "unknown")

        def work():
            local64 = local_ipv6_prefix(0)

            def fn(c):
                routes = parse_ip6_routes(c.cmd("ip -6 route", 2200))
                items = classify_delegated_routes(routes)
                neighs = parse_ip6_neigh(c.cmd("ip -6 neigh show dev br0", 1800))
                rules = parse_ip6tables(c.cmd("ip6tables -S INPUT", 1500) + "\n" +
                                        c.cmd("ip6tables -S FORWARD", 1500))
                probe = {}
                for it in items:
                    nh = it["via"]
                    if not nh or nh in probe:
                        continue
                    link = neigh_reachable(neighs, nh)
                    probe[nh] = link if link is not None else \
                        ont_ping6(c, nh, wait_ms=3500, quiet_ms=2000)
                return {"routes": routes, "items": items, "neighs": neighs,
                        "rules": rules, "probe": probe}

            # 光猫读取与本机出站自检并行，省掉约 2.5 秒
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=2) as ex:
                f_root = ex.submit(lambda: self._root_session(fn)[0])
                f_out = ex.submit(self._ipv6_outbound_ok)
                data = f_root.result()
                data["outbound"] = f_out.result()
            data["local64"] = local64
            # 端口探测留在后台线程做：并发探测，避免未监听端口逐个等满超时
            ports = allow_ports_from_rules(data["rules"])
            data["port_state"] = probe_ports(ports)
            return data

        def done(data, err):
            self._checking = False
            self._set_check_btn(True)
            self.status_var.set("检测完成")
            if err:
                self._set_route_state("❌ 检测失败：" + str(err), "bad")
                if not silent:
                    self._log(self.log_route, "[-] " + str(err))
                return
            self._render_health(data)

        self._run_async(work, done)

    def _render_health(self, d):
        items = d["items"]
        rules = d["rules"]
        probe = d["probe"]
        local64 = d["local64"]
        outbound = d["outbound"]

        onlink = [i for i in items if i["onlink"]]
        proper = [i for i in items if not i["onlink"]]
        dead_nh = [v for v, ok in probe.items() if ok is False]
        rule_pfxs = rule_prefixes(rules)
        ports = allow_ports_from_rules(rules)
        port_state = d.get("port_state")
        if port_state is None:
            port_state = probe_ports(ports)
        no_listen = [p for p, ok in port_state.items() if ok is False]

        problems, warns = [], []
        if onlink:
            problems.append("委派前缀被落成 on-link（无下一跳），全屋 IPv6 双向不通")
        if outbound is False:
            problems.append("本机 IPv6 出站不通")
        if not local64:
            warns.append("本机未取到 RA 下发的 /64 前缀（可能没连上 IPv6）")
        if proper and dead_nh:
            warns.append("下一跳不可达：" + ", ".join(dead_nh))
        if local64 and rule_pfxs and normalize_net(local64) not in rule_pfxs:
            warns.append("放行规则钉在旧前缀 %s，当前是 %s（需重钉）" %
                         (", ".join(sorted(rule_pfxs)), local64))
        if local64 and not rule_pfxs:
            warns.append("没有任何带 /64 的放行规则（外网可能进不来）")
        if no_listen:
            warns.append("端口无服务监听：" + ", ".join(str(p) for p in no_listen))
        if not items:
            warns.append("光猫 br0 上没发现委派前缀路由（可能未启用 IPv6 路由）")

        if problems:
            self._set_route_state("❌ 异常：" + "；".join(problems), "bad")
        elif warns:
            self._set_route_state("⚠️ 注意：" + "；".join(warns), "warn")
        else:
            head = proper[0]["prefix"] if proper else "-"
            nh = proper[0]["via"] if proper else "-"
            self._set_route_state("✅ 正常：%s → %s，出站通，放行前缀一致" % (head, nh), "ok")

        log = self.log_route
        log.insert("end", "==== IPv6 路由健康检测 %s ====\n" % time.strftime("%H:%M:%S"))

        log.insert("end", "\n[1] 光猫 IPv6 路由（br0）\n")
        if not items:
            log.insert("end", "    (无)\n")
        for it in items:
            if it["onlink"]:
                log.insert("end", "    ✘ %-28s dev br0   on-link（缺下一跳）\n" % it["prefix"])
            else:
                ok = probe.get(it["via"])
                mark = "✔" if ok else ("✘" if ok is False else "?")
                log.insert("end", "    %s %-28s via %s  (下一跳%s)\n" %
                           (mark, it["prefix"], it["via"],
                            "可达" if ok else ("不可达" if ok is False else "未探测")))

        log.insert("end", "\n[2] 放行规则前缀\n")
        if not rule_pfxs:
            log.insert("end", "    ! 没有 /64 目的地址的 ACCEPT 规则\n")
        else:
            for p in sorted(rule_pfxs):
                same = bool(local64) and normalize_net(p) == normalize_net(local64)
                log.insert("end", "    %s %s%s\n" %
                           ("✔" if same else "✘", p,
                            "" if same else "  ← 与当前前缀不符"))
        log.insert("end", "    当前本机前缀: %s\n" % (local64 or "(未取到)"))

        log.insert("end", "\n[3] 本机 IPv6 出站: %s\n" %
                   ("✔ 通" if outbound else ("✘ 不通" if outbound is False else "? 未测")))

        log.insert("end", "\n[4] 放行端口 / 本机监听\n")
        if not ports:
            log.insert("end", "    (规则里没有具体端口)\n")
        for p in ports:
            ok = port_state.get(p)
            log.insert("end", "    %s %-6s %s\n" %
                       ("✔" if ok else "✘", str(p),
                        "有服务监听" if ok else "无服务监听（外网会被拒）"))

        log.insert("end", "\n[建议]\n")
        sug = []
        if onlink:
            sug.append("点『⚡ 一键修复』补下一跳（运行时生效，光猫重启后重跑）")
        if local64 and rule_pfxs and normalize_net(local64) not in rule_pfxs:
            sug.append("点『📌 重钉放行』把规则前缀换成当前 /64")
        if local64 and not rule_pfxs:
            sug.append("点『📌 重钉放行』按当前前缀补一套规则（端口取 ② 页里的常用端口）")
        if no_listen:
            sug.append("先把对应服务跑起来（如 BitComet 的 23456）")
        if dead_nh:
            sug.append("确认二级路由在线；必要时在输入框手填其链路本地地址")
        if outbound is False:
            sug.append("本机 IPv6 出站异常：先修路由，再复测")
        if not sug:
            sug.append("无需处理")
        for s in sug:
            log.insert("end", "    · " + s + "\n")
        log.insert("end", "\n")
        log.see("end")

    def _auto_tick(self):
        try:
            if self.auto_check.get() and not self._checking:
                self.on_check_route(silent=True)
        finally:
            try:
                n = max(1, int(self.auto_minutes.get()))
            except Exception:
                n = 10
            self.root.after(n * 60000, self._auto_tick)

    def on_repin(self):
        self.log_route.delete("1.0", "end")

        def work():
            cur = local_ipv6_prefix(0)   # 强制刷新，不吃缓存
            if not cur:
                raise RuntimeError("未取到本机当前 /64 前缀，无法重钉")

            ports = [p.strip() for p in
                     re.split(r"[,\s]+", self._p("ports", "10000,10001"))
                     if p.strip().isdigit()]

            def fn(c):
                out = c.cmd("ip6tables -S INPUT", 1500) + "\n" + \
                    c.cmd("ip6tables -S FORWARD", 1500)
                rules = parse_ip6tables(out)
                todo, done, skip, created = [], [], [], []
                for r in rules:
                    if r["target"] != "ACCEPT" or not r["dest"] or not r["dport"]:
                        continue
                    if not r["dest"].endswith("/64"):
                        continue
                    if normalize_net(r["dest"]) == normalize_net(cur):
                        skip.append(r["line"])
                        continue
                    todo.append(r)
                if todo:
                    # 有旧前缀规则：逐条换成当前前缀（删旧 + 插新，保持放行语义）
                    for r in todo:
                        spec = r["line"][3:]                 # 去掉 "-A "
                        new_spec = spec.replace("-d " + r["dest"], "-d " + cur, 1)
                        c.cmd("ip6tables -D " + spec, 700)
                        c.cmd("ip6tables -I " + new_spec, 700)
                        done.append((r["dest"], new_spec))
                else:
                    # 一条 /64 放行都没有（光猫重启后很常见）：按当前前缀 + 常用端口补一套
                    have = set(allow_ports_from_rules(rules))
                    for pt in ports:
                        if int(pt) in have:
                            continue
                        for ch in ("INPUT", "FORWARD"):
                            for pr in ("tcp", "udp"):
                                spec = "%s -d %s -p %s --dport %s -j ACCEPT" % (
                                    ch, cur, pr, pt)
                                c.cmd("ip6tables -I " + spec, 700)
                                created.append(spec)
                return {"cur": cur, "done": done, "skip": skip, "created": created}

            return self._root_session(fn)[0]

        def done(res, err):
            if err:
                self._set_route_state("❌ 重钉失败：" + str(err), "bad")
                self._log(self.log_route, "[-] " + str(err))
                return
            log = self.log_route
            log.insert("end", "==== 重钉放行规则 → %s ====\n" % res["cur"])
            if not res["done"] and not res["created"]:
                log.insert("end", "[=] 现有规则已全部指向当前前缀，无需重钉\n")
            for old, spec in res["done"]:
                log.insert("end", "[+] %s → %s\n    %s\n" % (old, res["cur"], spec))
            if res["created"]:
                log.insert("end", "[+] 未发现 /64 放行规则，已按常用端口补 %d 条：\n" %
                           len(res["created"]))
                for spec in res["created"]:
                    log.insert("end", "    ip6tables -I %s\n" % spec)
            if res["done"] or res["created"]:
                log.insert("end", "[i] 运行时规则，光猫重启后需重新执行本按钮\n")
            log.see("end")
            self.on_check_route(silent=True)

        self._run_async(work, done)

    def _ipv6_outbound_ok(self):
        try:
            rc = subprocess.run(
                ["ping", "-6", "-n", "1", "-w", "2500", "2001:4860:4860::8888"],
                capture_output=True, timeout=8,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).returncode
            return rc == 0
        except Exception:
            return None

    def on_show_routes(self):
        self.log_route.delete("1.0", "end")
        def work():
            return self._root_session(lambda c: c.cmd("ip -6 route", 2200))
        def done(res, err):
            if err:
                self._log(self.log_route, "[-] " + str(err)); return
            out = res[0]
            for l in out.replace("\r", "").splitlines():
                if "/" in l:
                    self._log(self.log_route, l)
        self._run_async(work, done)

    def on_fix_route(self):
        self.log_route.delete("1.0", "end")
        self._set_route_state("修复中…", "unknown")

        def work():
            def fn(c):
                routes = parse_ip6_routes(c.cmd("ip -6 route", 2200))
                items = classify_delegated_routes(routes)
                onlink = [i for i in items if i["onlink"]]
                if not onlink:
                    proper = [i for i in items if not i["onlink"]]
                    return {"changed": False, "prefix": "",
                            "nexthop": proper[0]["via"] if proper else "",
                            "note": "未发现 on-link 的委派前缀"}
                prefix = onlink[0]["prefix"]
                neighs = parse_ip6_neigh(c.cmd("ip -6 neigh show dev br0", 1800))
                nh = self._p("nexthop") or \
                    find_router_next_hop(neighs, prefix, routes)
                if not nh:
                    raise RuntimeError("未探测到二级路由下一跳，请在上方输入框手动填写其 IPv6 地址")
                # 先清掉该前缀的 on-link/重复路由，再补带下一跳的路由
                for _ in range(6):
                    d = c.cmd("ip -6 route del %s" % prefix, 600).lower()
                    if ("rtnetlink" in d or "no such" in d
                            or "not found" in d or "cannot" in d):
                        break
                cmd = "ip -6 route replace %s via %s dev br0" % (prefix, nh)
                c.cmd(cmd, 1200)
                after = classify_delegated_routes(
                    parse_ip6_routes(c.cmd("ip -6 route", 2200)))
                fixed = [i for i in after if i["prefix"] == normalize_net(prefix) and i["via"]]
                nh_ok = ont_ping6(c, nh) if fixed else None
                return {"changed": True, "prefix": prefix, "nexthop": nh,
                        "cmd": cmd, "fixed": bool(fixed), "nh_ok": nh_ok,
                        "rest": [i["prefix"] for i in onlink[1:]]}

            info = self._root_session(fn)[0]
            info["outbound"] = self._ipv6_outbound_ok()
            return info

        def done(res, err):
            if err:
                self._set_route_state("❌ 修复失败：" + str(err), "bad")
                self._log(self.log_route, "[-] " + str(err))
                messagebox.showerror("修复失败", str(err)); return
            info = res
            log = self.log_route
            if not info["changed"]:
                log.insert("end", "[=] %s，无需修复\n" % info.get("note", ""))
            else:
                log.insert("end", "[+] " + info["cmd"] + "\n")
                if info["fixed"]:
                    log.insert("end", "[✔] 路由已指向 %s（下一跳%s）\n" %
                               (info["nexthop"],
                                "可达" if info["nh_ok"] else
                                ("不可达" if info["nh_ok"] is False else "未探测")))
                else:
                    log.insert("end", "[!] 命令已执行但回读未见 via，请查看路由表\n")
                log.insert("end", "[i] 运行时改动，光猫重启/换前缀后需重跑。\n")
                if info.get("rest"):
                    log.insert("end", "[!] 还有其它 on-link 前缀未处理: %s\n" %
                               ", ".join(info["rest"]))
            ob = info.get("outbound")
            log.insert("end", "[自检] 本机 IPv6 出站: %s\n" %
                       ("正常" if ob else ("仍异常" if ob is False else "未测")))
            log.see("end")
            self.on_check_route(silent=True)

        self._run_async(work, done)

    def _scope_state(self):
        state = "normal" if self.scope_mode.get() == "spec" else "disabled"
        self.ent_scope.configure(state=state)
        self.btn_scope64.configure(state=state)

    # -- 通用日志/线程 -----------------------------------------------------
    def _log(self, widget, msg):
        widget.insert("end", msg.rstrip() + "\n")
        widget.see("end")

    def _snapshot_params(self):
        """在主线程读取所有 Tk 变量，供后台线程使用。"""
        return {
            "ip": self.ip_var.get().strip(),
            "port": self.port_var.get().strip(),
            "user": self.user_var.get().strip(),
            "pw": self.pw_var.get().strip(),
            "mac": self.mac_var.get().strip(),
            "ports": self.ent_port.get().strip(),
            "nexthop": self.nexthop_var.get().strip(),
            "recover": self.auto_recover.get().strip(),
        }

    def _p(self, key, default=""):
        """在后台线程取参数快照；没有快照（理论上不该发生）就返回默认值。"""
        params = getattr(self._tls, "params", None)
        if not params:
            return default
        return params.get(key, default)

    def _run_async(self, work, done):
        """后台执行 work，结果放队列，由主线程的 _pump 回调 done（Tk 必须单线程访问）。"""
        params = self._snapshot_params()

        def _t():
            self._tls.params = params
            try:
                res = work()
                err = None
            except Exception as e:            # noqa
                res, err = None, e
            self._results.put((done, res, err))
        threading.Thread(target=_t, daemon=True).start()

    def _pump(self):
        """主线程定时消化后台结果。"""
        while True:
            try:
                done, res, err = self._results.get_nowait()
            except queue.Empty:
                break
            try:
                done(res, err)
            except Exception:
                pass
        try:
            self.root.after(60, self._pump)
        except tk.TclError:
            pass

    def _on_close(self):
        try:
            save_config({
                "ip": self.ip_var.get().strip(),
                "port": self.port_var.get().strip(),
                "user": self.user_var.get().strip(),
                "password": self.pw_var.get().strip(),
                "mac": self.mac_var.get().strip(),
                "show_all": bool(self.rule_show_all.get()),
                "auto_recover": self.auto_recover.get().strip(),
                "auto_check": bool(self.auto_check.get()),
                "auto_minutes": self.auto_minutes.get().strip(),
                "ports": self.ent_port.get().strip(),
            })
        except Exception:
            pass
        self._close_root()
        try:
            self.root.destroy()
        except Exception:
            pass

    def _new_client(self):
        return OntTelnet(self._p("ip", "192.168.1.1"), self._p("port", "23"),
                         self._p("user", "telnetadmin"), self._p("pw", "telnetadmin"))

    def _get_root_locked(self):
        """（须持 _root_lock）返回可用的 root 会话；失效才重连并重新提权。"""
        c = self._root_client
        if c and c.sock:
            try:
                if "__alive__" in c.cmd("echo __alive__", 600):
                    return c
            except Exception:
                pass
            try:
                c.close()
            except Exception:
                pass
        self._root_client = None
        c = self._new_client()
        c.connect()
        mac = self._p("mac") or c.read_mac()
        if not mac:
            c.close()
            raise RuntimeError(
                "连上了 23 端口但没读到设备信息。\n"
                "光猫通常只允许 1 个 Telnet 会话——请先关掉其它 Telnet 客户端"
                "或另一个工具窗口，再重试。")
        used = c.login_root(generate_su(mac))
        if not used:
            c.close()
            raise RuntimeError("SU 提权失败，请检查 MAC（%s）" % mac)
        self._root_client = c
        return c

    def _close_root(self):
        with self._root_lock:
            try:
                if self._root_client:
                    self._root_client.close()
            except Exception:
                pass
            self._root_client = None

    def _root_session(self, fn):
        """复用常驻 root 会话执行 fn；会话失效/中途断开才重连提权。"""
        with self._root_lock:
            c = self._get_root_locked()
            try:
                return fn(c), "root"
            except Exception:
                try:
                    c.close()
                except Exception:
                    pass
                self._root_client = None
                raise

    # -- 超管密码 ----------------------------------------------------------
    def on_read_mac(self):
        self.log_su.delete("1.0", "end")
        self.status_var.set("连接中…")
        def work():
            # 复用常驻会话；光猫只允许 1 个 Telnet 会话，绝不能再新建一条
            return self._root_session(lambda c: c.read_mac())[0]
        def done(mac, err):
            if err:
                self.status_var.set("失败"); messagebox.showerror("错误", str(err)); return
            if mac:
                self.mac_var.set(mac)
                self.status_var.set("已读取 MAC: " + mac)
                self._log(self.log_su, "[+] MAC = " + mac)
            else:
                self.status_var.set("未取到 MAC")
        self._run_async(work, done)

    def on_oneclick(self):
        self.pw_show.set("…"); self.log_su.delete("1.0", "end")
        host = self.ip_var.get().strip()
        self.status_var.set("执行中…")
        def work():
            lines = []
            lines.append("[*] 目标 %s" % host)
            ok = enable_telnet_http(host)
            lines.append("[*] entelnet.cgi: " + ("SUCCESS，Telnet 已开启" if ok else "未确认(可能已开/端口不同)"))
            # 光猫只允许 1 个 Telnet 会话：让常驻会话先让位，否则自己和自己抢
            self._close_root()
            c = self._new_client()
            try:
                c.connect()
                mac = self._p("mac") or c.read_mac()
                if not mac:
                    raise RuntimeError(
                        "连上了 23 端口但没读到设备信息。\n"
                        "光猫通常只允许 1 个 Telnet 会话——请先关掉其它 Telnet 客户端"
                        "或另一个工具窗口，再重试。")
                lines.append("[*] 设备 MAC = " + mac)
                sus = generate_su(mac)
                lines.append("[*] SU 候选 = " + ", ".join(sus))
                used = c.login_root(sus)
                if not used:
                    raise RuntimeError("SU 提权失败（MAC=%s）" % mac)
                lines.append("[+] 提权成功，SU = " + used)
                c.cmd("exit", 700)
                out = c.cmd("telecomadmin get", 2600)
                m = re.search(r"passwd\s*=\s*(\S+)", out)
                if not m:
                    raise RuntimeError("未从输出解析到 passwd=…：\n" + out)
                return m.group(1), mac, used, lines
            finally:
                c.close()
        def done(res, err):
            if err:
                self.pw_show.set("失败"); self.status_var.set("失败")
                self._log(self.log_su, "[-] " + str(err))
                messagebox.showerror("失败", str(err)); return
            pw, mac, used, lines = res
            self.mac_var.set(mac)
            for l in lines:
                self._log(self.log_su, l)
            self._log(self.log_su, "[+] 超管密码 = " + pw)
            self.pw_show.set(pw)
            self.status_var.set("完成")
            self.root.clipboard_clear(); self.root.clipboard_append(pw)
            self._log(self.log_su, "[i] 密码已复制到剪贴板")
        self._run_async(work, done)

    def copy_pw(self):
        pw = self.pw_show.get()
        if pw and pw not in ("—", "…"):
            self.root.clipboard_clear(); self.root.clipboard_append(pw)

    # -- 放行规则 ----------------------------------------------------------
    def on_connect(self):
        self.status_var.set("连接并提权中…")
        def work():
            return self._root_session(lambda c: None)
        def done(res, err):
            if err:
                self.status_var.set("失败"); messagebox.showerror("错误", str(err)); return
            self.status_var.set("已连接 root（会话复用中）")
            self._log(self.log_rules, "[+] root 就绪（会话复用，后续操作免重连）")
            self.on_refresh()
        self._run_async(work, done)

    def on_refresh(self):
        self.status_var.set("读取规则中…")
        def work():
            def fn(c):
                out = c.cmd("ip6tables -S INPUT", 1500)
                out += "\n" + c.cmd("ip6tables -S FORWARD", 1500)
                return parse_ip6tables(out)
            return self._root_session(fn)
        def done(res, err):
            if err:
                self.status_var.set("失败"); messagebox.showerror("错误", str(err)); return
            rules = res[0]
            self.last_rules = rules
            self.status_var.set("已连接 root，共 %d 条 -A 规则" % len(rules))
            self.render_rules_last()
        self._run_async(work, done)

    def render_rules_last(self):
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self.rule_map.clear()
        shown = 0
        for r in self.last_rules:
            if not self.rule_show_all.get() and not r["dport"]:
                continue
            iid = self.tree.insert("", "end", values=(r["chain"], r["proto"] or "-",
                                                      r["dport"] or "-", r["dest"] or "-",
                                                      r["target"] or "-"))
            self.rule_map[iid] = r["line"]
            shown += 1

    def _collect_add_cmds(self):
        chain = self.cmb_chain.get()
        proto = self.cmb_proto.get()
        portstr = self.ent_port.get().strip()
        chains = ["INPUT", "FORWARD"] if chain == "两者" else [chain]
        protos = ["tcp", "udp"] if proto == "tcp+udp" else [proto]
        ports = [p.strip() for p in re.split(r"[,\s]+", portstr) if p.strip()]
        if not ports:
            raise ValueError("请填写端口")
        for p in ports:
            if not p.isdigit() or not (0 < int(p) < 65536):
                raise ValueError("端口不合法: " + p)
        scope = self.scope_var.get().strip() if self.scope_mode.get() == "spec" else ""
        cmds = []
        for ch in chains:
            for pr in protos:
                for pt in ports:
                    cmd = "ip6tables -I %s 1" % ch
                    if scope:
                        cmd += " -d %s" % scope
                    cmd += " -p %s --dport %s -j ACCEPT" % (pr, pt)
                    cmds.append(cmd)
        return cmds

    def on_add(self):
        try:
            cmds = self._collect_add_cmds()
        except Exception as e:
            messagebox.showerror("参数错误", str(e)); return
        self.status_var.set("添加中…")
        def work():
            def fn(c):
                existing = parse_ip6tables(c.cmd("ip6tables -S INPUT", 1500) + "\n" +
                                           c.cmd("ip6tables -S FORWARD", 1500))
                keys = set()
                for r in existing:
                    if r["target"] == "ACCEPT":
                        keys.add((r["chain"], r["proto"], r["dport"],
                                  normalize_net(r["dest"])))
                outs, skipped = [], []
                for cmd in cmds:
                    toks = cmd.split()
                    ch, proto, dport, dest = toks[2], "", "", ""
                    i = 4
                    while i < len(toks):
                        t = toks[i]
                        if t == "-d" and i + 1 < len(toks):
                            dest = toks[i + 1]; i += 2; continue
                        if t == "-p" and i + 1 < len(toks):
                            proto = toks[i + 1]; i += 2; continue
                        if t == "--dport" and i + 1 < len(toks):
                            dport = toks[i + 1]; i += 2; continue
                        i += 1
                    key = (ch, proto, dport, normalize_net(dest))
                    if key in keys:
                        skipped.append(cmd)
                        continue
                    keys.add(key)
                    outs.append(cmd + "\n" + c.cmd(cmd, 700))
                return outs, skipped
            return self._root_session(fn)
        def done(res, err):
            if err:
                self.status_var.set("失败"); messagebox.showerror("错误", str(err)); return
            outs, skipped = res[0]
            for o in outs:
                self._log(self.log_rules, "[+] " + o.strip())
            for s in skipped:
                self._log(self.log_rules, "[=] 已存在，跳过: " + s)
            self.status_var.set("新增 %d 条，跳过重复 %d 条" % (len(outs), len(skipped)))
            self.on_refresh()
        self._run_async(work, done)

    def on_delete(self):
        sel = list(self.tree.selection())
        if not sel:
            messagebox.showinfo("提示", "请先在列表中选择要删除的规则"); return
        lines = [self.rule_map[i] for i in sel]
        if not messagebox.askyesno("确认", "删除选中的 %d 条规则？\n\n%s" %
                                   (len(lines), "\n".join(lines[:12]))):
            return
        self.status_var.set("删除中…")
        def work():
            def fn(c):
                outs = []
                for line in lines:
                    cmd = "ip6tables -D " + line[3:]   # 把 "-A " 换成 "-D "
                    outs.append(cmd + "\n" + c.cmd(cmd, 700))
                return outs
            return self._root_session(fn)
        def done(res, err):
            if err:
                self.status_var.set("失败"); messagebox.showerror("错误", str(err)); return
            outs = res[0]
            for o in outs:
                self._log(self.log_rules, "[-] " + o.strip())
            self.status_var.set("已删除 %d 条" % len(outs))
            self.on_refresh()
        self._run_async(work, done)

    def fill_local_64(self):
        p = local_ipv6_prefix()
        if p:
            self.scope_var.set(p)
        else:
            messagebox.showinfo("提示", "未检测到本机 /64 前缀，请手动填写。")

    def on_export(self):
        rules = [r for r in self.last_rules if r["dport"] and r["target"] == "ACCEPT"]
        if not rules:
            messagebox.showinfo("提示", "当前没有可导出的 ACCEPT 规则（请先刷新）"); return
        path = filedialog.asksaveasfilename(defaultextension=".sh",
                                            initialfile="ip6_allow.sh",
                                            filetypes=[("Shell", "*.sh")])
        if not path:
            return
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write("#!/bin/sh\n# 光猫 IPv6 放行（重启后需重放）\n")
            for r in rules:
                line = r["line"]           # -A CHAIN ... -j ACCEPT
                f.write("ip6tables -I " + line[3:] + "\n")
        self._log(self.log_rules, "[i] 已导出: " + path)
        messagebox.showinfo("完成", "已导出到:\n" + path)


def main():
    root = tk.Tk()
    try:
        root.call("tk", "scaling", 1.2)
    except Exception:
        pass
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
