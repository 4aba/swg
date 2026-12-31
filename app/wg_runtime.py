"""Host-side WireGuard + routing runtime. Runs inside the container (host netns)."""
import ipaddress
import os
import re
import shlex
import shutil
import subprocess
import threading
import time

IFACE = "sdwg0"
WG_SOCK = "/var/run/wireguard/" + IFACE + ".sock"
CHAINS = (
    ("nat", "POSTROUTING", "SDOCKER-POST"),
    ("filter", "FORWARD", "SDOCKER-FWD"),
    ("filter", "INPUT", "SDOCKER-IN"),
)
INET_RE = re.compile(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+/\d+)")


def _which(*names):
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return names[-1]


class Runtime:
    def __init__(self):
        self.proc = None
        self.errors = {}
        self.lock = threading.RLock()
        self._spawn_failed_at = 0.0
        self.wg_bin = _which("wg")
        self.wireguard_go = _which("wireguard-go")
        self.ip_bin = _which("ip")
        self.sysctl_bin = _which("sysctl")
        self.iptables = _which("iptables-legacy", "iptables")
        self.tmpdir = "/tmp/s-docker"
        os.makedirs(self.tmpdir, mode=0o700, exist_ok=True)

    def _err(self, key, msg):
        if msg:
            self.errors[key] = msg
        else:
            self.errors.pop(key, None)

    def _run(self, args, timeout=10):
        try:
            return subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        except Exception as e:
            class R:
                returncode = 127
                stdout = ""
                stderr = str(e)
            return R()

    def default_iface(self):
        best = None
        try:
            with open("/proc/net/route") as f:
                for line in f.readlines()[1:]:
                    parts = line.split()
                    if len(parts) < 8:
                        continue
                    dest, flags, metric, mask = parts[1], int(parts[3], 16), int(parts[6]), parts[7]
                    if dest == "00000000" and mask == "00000000" and (flags & 0x2):
                        if best is None or metric < best[0]:
                            best = (metric, parts[0])
            if best:
                return best[1]
        except OSError:
            pass
        if os.path.exists("/sys/class/net/eth0"):
            return "eth0"
        return None

    def wan_iface(self, state):
        want = (state.get("server", {}).get("wan_iface") or "auto")
        if want != "auto":
            return want
        return self.default_iface()

    def local_subnets(self):
        """IPv4 subnets assigned to host interfaces, to keep site LANs from clobbering them."""
        result = []
        r = self._run([self.ip_bin, "-4", "-o", "addr", "show"], timeout=5)
        for line in (r.stdout or "").splitlines():
            m = INET_RE.match(line)
            if not m:
                continue
            dev, addr = m.group(1), m.group(2)
            if dev == IFACE:
                continue
            try:
                net = ipaddress.ip_interface(addr).network
            except ValueError:
                continue
            if net.prefixlen > 0 and str(net) not in result:
                result.append(str(net))
        return result

    def _iface_exists(self):
        r = self._run([self.ip_bin, "link", "show", "dev", IFACE], timeout=5)
        return r.returncode == 0

    def _start_wg(self):
        if self.proc is not None and self.proc.poll() is None and os.path.exists(WG_SOCK):
            return True
        if self._iface_exists():
            if not os.path.exists(WG_SOCK):
                # existing stale link without a UAPI socket: try to remove it
                self._run([self.ip_bin, "link", "del", "dev", IFACE], timeout=5)
            else:
                return True
        if time.time() - self._spawn_failed_at < 3:
            return False
        if not os.path.exists("/dev/net/tun"):
            self._err("wg", "Немає /dev/net/tun — завантажте tun.ko і пробросьте пристрій у контейнер")
            return False
        env = os.environ.copy()
        env["WG_PROCESS_FOREGROUND"] = "1"
        try:
            self.proc = subprocess.Popen(
                [self.wireguard_go, IFACE],
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception as e:
            self._spawn_failed_at = time.time()
            self._err("wg", "Не вдалося запустити wireguard-go: %s" % e)
            return False
        deadline = time.time() + 5
        while time.time() < deadline:
            if self.proc.poll() is not None:
                self._spawn_failed_at = time.time()
                self._err("wg", "wireguard-go завершився (код %s)" % self.proc.returncode)
                self.proc = None
                return False
            if os.path.exists(WG_SOCK):
                self._err("wg", "")
                return True
            time.sleep(0.1)
        self._spawn_failed_at = time.time()
        self._err("wg", "wireguard-go не створив UAPI-сокет")
        return False

    def _set_ip_forward(self):
        try:
            with open("/proc/sys/net/ipv4/ip_forward") as f:
                if f.read().strip() == "1":
                    self._err("ip_forward", "")
                    return True
        except OSError as e:
            self._err("ip_forward", "Не читається ip_forward: %s" % e)
            return False
        try:
            with open("/proc/sys/net/ipv4/ip_forward", "w") as f:
                f.write("1\n")
        except OSError:
            pass
        try:
            with open("/proc/sys/net/ipv4/ip_forward") as f:
                if f.read().strip() == "1":
                    self._err("ip_forward", "")
                    return True
        except OSError:
            pass
        self._err("ip_forward", "ip_forward=0 — потрібен privileged: true або sysctl -w net.ipv4.ip_forward=1 на хості")
        return False

    def _ensure_chain(self, table, chain):
        base = [self.iptables, "-w", "-t", table]
        r = self._run(base + ["-S", chain], timeout=5)
        if r.returncode == 0:
            return base
        add = self._run(base + ["-N", chain], timeout=5)
        if add.returncode != 0:
            raise RuntimeError((add.stderr or add.stdout).strip())
        return base

    def _sync_chain_rules(self, table, chain, desired):
        """Fill our own chain with exactly the desired rules (no xt_comment needed)."""
        base = self._ensure_chain(table, chain)
        r = self._run(base + ["-S", chain], timeout=5)
        if r.returncode != 0:
            raise RuntimeError((r.stderr or r.stdout).strip())
        existing = []
        for line in (r.stdout or "").splitlines():
            toks = shlex.split(line)
            if len(toks) >= 2 and toks[0] == "-A" and toks[1] == chain:
                existing.append(toks[2:])
        desired_t = [tuple(x) for x in desired]
        seen = set()
        for spec in existing:
            key = tuple(spec)
            if key not in desired_t or key in seen:
                self._run(base + ["-D", chain] + spec, timeout=5)
            else:
                seen.add(key)
        for spec in desired:
            chk = self._run(base + ["-C", chain] + spec, timeout=5)
            if chk.returncode != 0:
                add = self._run(base + ["-A", chain] + spec, timeout=5)
                if add.returncode != 0:
                    raise RuntimeError((add.stderr or add.stdout).strip())

    def _sync_jump(self, table, parent, chain):
        base = [self.iptables, "-w", "-t", table]
        r = self._run(base + ["-S", parent], timeout=5)
        if r.returncode != 0:
            raise RuntimeError((r.stderr or r.stdout).strip())
        jumps = []
        for line in (r.stdout or "").splitlines():
            toks = shlex.split(line)
            if len(toks) >= 4 and toks[0] == "-A" and toks[1] == parent and "-j" in toks:
                if toks[toks.index("-j") + 1] == chain:
                    jumps.append(toks[2:])
        desired = ["-j", chain]
        if len(jumps) == 1 and jumps[0] == desired:
            return
        for spec in jumps:
            self._run(base + ["-D", parent] + spec, timeout=5)
        add = self._run(base + ["-I", parent, "1"] + desired, timeout=5)
        if add.returncode != 0:
            raise RuntimeError((add.stderr or add.stdout).strip())

    def _apply_rules(self, state, wan):
        if not os.path.exists(self.iptables):
            self._err("iptables", "iptables не знайдено в контейнері")
            return
        srv = state["server"]
        base = str(ipaddress.ip_network(srv["subnet"]))
        sources = [base]
        for c in state.get("clients", []):
            if c.get("type") == "mikrotik":
                for cidr in c.get("lans", []):
                    if cidr not in sources:
                        sources.append(cidr)
        post = [["-s", src, "!", "-o", IFACE, "-j", "MASQUERADE"] for src in sources]
        forward = [
            ["-i", IFACE, "-j", "ACCEPT"],
            ["-o", IFACE, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"],
        ]
        inp = [
            ["-i", IFACE, "-j", "ACCEPT"],
            ["-p", "udp", "--dport", str(int(srv["port"])), "-j", "ACCEPT"],
        ]
        try:
            for table, parent, chain, rules in (
                ("nat", "POSTROUTING", "SDOCKER-POST", post),
                ("filter", "FORWARD", "SDOCKER-FWD", forward),
                ("filter", "INPUT", "SDOCKER-IN", inp),
            ):
                self._sync_chain_rules(table, chain, rules)
                self._sync_jump(table, parent, chain)
            self._err("iptables", "")
        except Exception as e:
            self._err("iptables", str(e))

    def _sync_routes(self, state):
        """Route MikroTik LANs through the tunnel; the server's connected route covers the WG base."""
        desired = set()
        for c in state.get("clients", []):
            if c.get("enabled") and c.get("type") == "mikrotik":
                desired.update(c.get("lans", []))
        r = self._run([self.ip_bin, "-4", "route", "show", "dev", IFACE], timeout=5)
        if r.returncode != 0:
            self._err("routes", (r.stderr or r.stdout).strip())
            return
        current = set()
        for line in (r.stdout or "").splitlines():
            parts = line.split()
            if not parts or "proto" in parts and "kernel" in parts:
                continue
            current.add(parts[0])
        for dst in current - desired:
            self._run([self.ip_bin, "route", "del", dst, "dev", IFACE], timeout=5)
        for dst in desired:
            res = self._run([self.ip_bin, "route", "replace", dst, "dev", IFACE], timeout=5)
            if res.returncode != 0:
                self._err("routes", (res.stderr or res.stdout).strip())
                return
        self._err("routes", "")

    def _sync_peers(self, state):
        desired = {}
        for c in state.get("clients", []):
            if not c.get("enabled"):
                continue
            allowed = [c["ip"] + "/32"]
            if c.get("type") == "mikrotik":
                allowed.extend(c.get("lans", []))
            desired[c["public_key"]] = {
                "allowed": set(allowed),
                "psk": c["psk"],
            }
        r = self._run([self.wg_bin, "show", IFACE, "dump"], timeout=5)
        if r.returncode != 0:
            self._err("peers", (r.stderr or r.stdout).strip())
            return
        current = {}
        for line in (r.stdout or "").splitlines()[1:]:
            parts = line.split("\t")
            if len(parts) < 8:
                continue
            allowed = set(x for x in parts[3].split(",") if x)
            current[parts[0]] = {"allowed": allowed, "psk": parts[1]}
        for pub in set(current) - set(desired):
            res = self._run([self.wg_bin, "set", IFACE, "peer", pub, "remove"], timeout=5)
            if res.returncode != 0:
                self._err("peers", (res.stderr or res.stdout).strip())
                return
        psk_path = os.path.join(self.tmpdir, "psk.tmp")
        for pub, info in desired.items():
            cur = current.get(pub)
            if cur and cur["psk"] == info["psk"] and cur["allowed"] == info["allowed"]:
                continue
            fd = os.open(psk_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(info["psk"] + "\n")
            try:
                res = self._run([self.wg_bin, "set", IFACE, "peer", pub,
                                 "preshared-key", psk_path,
                                 "allowed-ips", ",".join(sorted(info["allowed"]))], timeout=5)
                if res.returncode != 0:
                    self._err("peers", (res.stderr or res.stdout).strip())
                    return
            finally:
                try:
                    os.unlink(psk_path)
                except OSError:
                    pass
        self._err("peers", "")

    def apply(self, state):
        """Idempotently bring interface, peers, routes and firewall rules to desired state."""
        if not state or not state.get("server"):
            return
        with self.lock:
            srv = state["server"]
            self._set_ip_forward()
            if not self._start_wg():
                return
            base = ipaddress.ip_network(srv["subnet"])
            addr = "%s/%d" % (srv["server_ip"], base.prefixlen)
            r = self._run([self.ip_bin, "-4", "addr", "show", "dev", IFACE], timeout=5)
            if addr not in (r.stdout or ""):
                add = self._run([self.ip_bin, "addr", "add", addr, "dev", IFACE], timeout=5)
                if add.returncode != 0 and "File exists" not in (add.stderr or ""):
                    self._err("addr", (add.stderr or add.stdout).strip())
                else:
                    self._err("addr", "")
            else:
                self._err("addr", "")
            self._run([self.ip_bin, "link", "set", "dev", IFACE, "mtu", "1420", "up"], timeout=5)
            priv_path = os.path.join(self.tmpdir, "private.key")
            fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(srv["private_key"] + "\n")
            try:
                res = self._run([self.wg_bin, "set", IFACE,
                                 "private-key", priv_path,
                                 "listen-port", str(int(srv["port"]))], timeout=5)
                if res.returncode != 0:
                    self._err("wg", (res.stderr or res.stdout).strip())
            finally:
                try:
                    os.unlink(priv_path)
                except OSError:
                    pass
            self._sync_peers(state)
            self._sync_routes(state)
            self._apply_rules(state, self.wan_iface(state))

    def peer_status(self):
        with self.lock:
            if not self._iface_exists():
                return {}
            r = self._run([self.wg_bin, "show", IFACE, "dump"], timeout=5)
            if r.returncode != 0:
                return {}
            out = {}
            for line in (r.stdout or "").splitlines()[1:]:
                parts = line.split("\t")
                if len(parts) < 8:
                    continue
                pub = parts[0]
                try:
                    out[pub] = {
                        "endpoint": parts[2],
                        "allowed": parts[3],
                        "last_handshake": int(parts[4] or 0),
                        "rx": int(parts[5] or 0),
                        "tx": int(parts[6] or 0),
                    }
                except ValueError:
                    continue
            return out

    def status(self, state):
        with self.lock:
            wan = self.wan_iface(state) if state and state.get("server") else self.default_iface()
            wg_running = bool(self._iface_exists())
            if self.proc is not None and self.proc.poll() is None:
                wg_running = True
            try:
                with open("/proc/sys/net/ipv4/ip_forward") as f:
                    ipf = f.read().strip()
            except OSError:
                ipf = "?"
            return {
                "tun": os.path.exists("/dev/net/tun"),
                "wg_running": wg_running,
                "ip_forward": ipf,
                "wan_iface": wan or "",
                "errors": dict(self.errors),
                "ok": not self.errors and wg_running and os.path.exists("/dev/net/tun") and ipf == "1",
            }

    def qr_svg(self, text):
        try:
            r = subprocess.run(["qrencode", "-t", "SVG", "-o", "-", "-m", "2", "-l", "L", text],
                               capture_output=True, timeout=5)
            if r.returncode == 0 and r.stdout:
                return r.stdout
        except Exception:
            pass
        return None

    def _delete_rules(self):
        if not os.path.exists(self.iptables):
            return
        for table, parent, chain in CHAINS:
            base = [self.iptables, "-w", "-t", table]
            r = self._run(base + ["-S", parent], timeout=5)
            for line in (r.stdout or "").splitlines():
                toks = shlex.split(line)
                if len(toks) >= 4 and toks[0] == "-A" and toks[1] == parent and "-j" in toks:
                    if toks[toks.index("-j") + 1] == chain:
                        self._run(base + ["-D", parent] + toks[2:], timeout=5)
            self._run(base + ["-F", chain], timeout=5)
            self._run(base + ["-X", chain], timeout=5)

    def cleanup(self):
        """Remove rules left behind by an ungracefully killed container."""
        with self.lock:
            self._delete_rules()

    def stop(self):
        with self.lock:
            self._delete_rules()
            if self.proc is not None and self.proc.poll() is None:
                try:
                    self.proc.terminate()
                    self.proc.wait(timeout=3)
                except Exception:
                    try:
                        self.proc.kill()
                    except Exception:
                        pass
            self.proc = None
            if self._iface_exists():
                self._run([self.ip_bin, "link", "del", "dev", IFACE], timeout=5)
