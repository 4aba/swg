"""Pure logic for S.docker: keys, addressing, permissions, config rendering."""
import base64
import hashlib
import hmac
import ipaddress
import os
import re
import secrets

PROFILES = ("both", "internet", "p2p")
POOL_OFFSETS = {"both": 10, "internet": 20, "p2p": 30}
PROFILE_TITLES = {
    "both": "Інтернет + клієнти",
    "internet": "Тільки інтернет",
    "p2p": "Тільки клієнти",
}
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]+$")

# --- X25519 (RFC 7748), stdlib only -----------------------------------------

_P = 2**255 - 19
_A24 = 121665


def _clamp(k):
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return bytes(k)


def x25519(private, public):
    k = int.from_bytes(_clamp(private), "little")
    u = int.from_bytes(public, "little") & ((1 << 255) - 1)
    x1 = u
    x2, z2, x3, z3 = 1, 0, u, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = pow(da + cb, 2, _P)
        z3 = x1 * pow(da - cb, 2, _P) % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def wg_keypair():
    raw = bytearray(os.urandom(32))
    raw[0] &= 248
    raw[31] &= 127
    raw[31] |= 64
    priv = bytes(raw)
    pub = x25519(priv, (9).to_bytes(32, "little"))
    enc = lambda b: base64.b64encode(b).decode()
    return enc(priv), enc(pub)


def wg_psk():
    return base64.b64encode(os.urandom(32)).decode()


# --- passwords ---------------------------------------------------------------

def hash_password(password, salt=None, iterations=200_000):
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return "pbkdf2_sha256$%d$%s$%s" % (
        iterations,
        base64.b64encode(salt).decode(),
        base64.b64encode(digest).decode(),
    )


def verify_password(password, stored):
    try:
        algo, iters, salt_b64, digest_b64 = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, int(iters))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


# --- validation --------------------------------------------------------------

def parse_base_subnet(value):
    try:
        net = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        raise ValueError("Некоректна підмережа VPN")
    if not isinstance(net, ipaddress.IPv4Network) or net.prefixlen != 16:
        raise ValueError("Базова підмережа має бути IPv4 /16, напр. 10.20.0.0/16")
    return net


def server_ip_for(base):
    return ipaddress.IPv4Address(int(base.network_address) + 1)


def profile_for(internet, p2p):
    if internet and p2p:
        return "both"
    if internet:
        return "internet"
    if p2p:
        return "p2p"
    raise ValueError("Оберіть хоча б один доступ: інтернет або клієнти")


def pool_for(base, profile):
    addr = int(base.network_address) + POOL_OFFSETS[profile] * 256
    return ipaddress.IPv4Network((ipaddress.IPv4Address(addr), 24))


def parse_ipv4(value, what="IP-адреса"):
    try:
        return ipaddress.IPv4Address(str(value).strip())
    except ValueError:
        raise ValueError("Некоректна %s" % what)


def validate_port(value):
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValueError("Некоректний порт")
    if not (1 <= port <= 65535):
        raise ValueError("Порт має бути 1–65535")
    return port


def validate_endpoint(value):
    host = str(value).strip()
    if not host or len(host) > 253 or not HOST_RE.match(host):
        raise ValueError("Вкажіть публічну адресу або DDNS-ім'я")
    return host


def validate_wan_iface(value):
    iface = str(value or "auto").strip()
    if iface != "auto" and not NAME_RE.match(iface):
        raise ValueError("Некоректна назва мережевого інтерфейсу")
    return iface


def parse_lan_list(value, base=None):
    if value is None:
        items = []
    elif isinstance(value, str):
        items = re.split(r"[\s,]+", value.strip())
    else:
        items = [str(v).strip() for v in value]
    result = []
    seen = set()
    for item in items:
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ValueError("Некоректна підмережа: %s" % item)
        if not isinstance(net, ipaddress.IPv4Network) or net.prefixlen == 0:
            raise ValueError("LAN-підмережа має бути IPv4, не 0.0.0.0/0: %s" % item)
        if base is not None and net.overlaps(base):
            raise ValueError("LAN-підмережа %s перетинається з VPN-підмережею %s" % (net, base))
        key = str(net)
        if key not in seen:
            seen.add(key)
            result.append(key)
    return result


def all_site_lans(clients, exclude_id=None):
    out = []
    for c in clients:
        if c.get("type") != "mikrotik" or c.get("id") == exclude_id:
            continue
        for cidr in c.get("lans", []):
            if cidr not in out:
                out.append(cidr)
    return sorted(out, key=lambda s: int(ipaddress.ip_network(s).network_address))


def validate_site_lans(clients, client_id, lans, base, reserved=None):
    for c in clients:
        if c.get("id") == client_id or c.get("type") != "mikrotik":
            continue
        for cidr in c.get("lans", []):
            other = ipaddress.ip_network(cidr)
            for mine in lans:
                if ipaddress.ip_network(mine).overlaps(other):
                    raise ValueError("LAN-підмережа %s перетинається з %s (%s)" % (mine, cidr, c.get("name")))
    for cidr in reserved or []:
        rnet = ipaddress.ip_network(cidr, strict=False)
        for mine in lans:
            if ipaddress.ip_network(mine).overlaps(rnet):
                raise ValueError("LAN-підмережа %s перетинається з локальною мережею сервера %s" % (mine, rnet))


def prune_p2p_lans(state):
    clients = state.get("clients", [])
    site_lans = set(all_site_lans(clients))
    for c in clients:
        own = set(c.get("lans", [])) if c.get("type") == "mikrotik" else set()
        c["p2p_lans"] = [x for x in c.get("p2p_lans", []) if x in site_lans and x not in own]


# --- allocation and configuration -------------------------------------------

def allocate_ip(base, profile, clients, exclude_id=None):
    pool = pool_for(base, profile)
    used = {c.get("ip") for c in clients if c.get("id") != exclude_id}
    for host in pool.hosts():
        s = str(host)
        if s.endswith(".1"):
            continue
        if s not in used:
            return s
    raise ValueError("Вільних IP у пулі %s немає" % pool)


def complement_cidrs(excluded):
    """Return minimal CIDR list covering all IPv4 except the excluded networks."""
    intervals = []
    for item in excluded:
        net = ipaddress.ip_network(item, strict=False)
        intervals.append((int(net.network_address), int(net.broadcast_address)))
    intervals.sort()
    merged = []
    for start, end in intervals:
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    out = []
    cur = 0
    limit = 2**32 - 1
    for start, end in merged:
        if start > cur:
            out.extend(ipaddress.summarize_address_range(
                ipaddress.IPv4Address(cur), ipaddress.IPv4Address(start - 1)))
        cur = max(cur, end + 1)
    if cur <= limit:
        out.extend(ipaddress.summarize_address_range(
            ipaddress.IPv4Address(cur), ipaddress.IPv4Address(limit)))
    return out


def srv_info(state):
    srv = state["server"]
    base = ipaddress.ip_network(srv["subnet"])
    return {
        "base": base,
        "server_ip": ipaddress.IPv4Address(srv["server_ip"]),
        "private_key": srv["private_key"],
        "public_key": srv["public_key"],
        "endpoint": srv["endpoint"],
        "port": int(srv["port"]),
        "dns": srv["dns"],
    }


def client_profile(client):
    return profile_for(bool(client.get("internet")), bool(client.get("p2p")))


def client_allowed_ips(state, client):
    info = srv_info(state)
    profile = client_profile(client)
    site_lans = all_site_lans(state.get("clients", []), exclude_id=client.get("id"))
    if profile == "both":
        return ["0.0.0.0/0"]
    if profile == "internet":
        excluded = [str(info["base"])] + site_lans
        nets = complement_cidrs(excluded)
        server_net = ipaddress.ip_network(str(info["server_ip"]) + "/32")
        if server_net not in nets:
            nets.append(server_net)
        nets.sort(key=lambda n: (int(n.network_address), n.prefixlen))
        return [str(n) for n in nets]
    # p2p
    own = set(client.get("lans", [])) if client.get("type") == "mikrotik" else set()
    selected = [s for s in client.get("p2p_lans", []) if s in site_lans and s not in own]
    return [str(info["base"])] + selected


def peer_allowed_ips(client):
    allowed = [client["ip"] + "/32"]
    if client.get("type") == "mikrotik":
        allowed.extend(client.get("lans", []))
    return allowed


def render_conf(state, client):
    info = srv_info(state)
    allowed = ", ".join(client_allowed_ips(state, client))
    lines = [
        "[Interface]",
        "PrivateKey = %s" % client["private_key"],
        "Address = %s/24" % client["ip"],
        "DNS = %s" % info["dns"],
        "",
        "[Peer]",
        "PublicKey = %s" % info["public_key"],
        "PresharedKey = %s" % client["psk"],
        "Endpoint = %s:%d" % (info["endpoint"], info["port"]),
        "AllowedIPs = %s" % allowed,
        "PersistentKeepalive = 25",
        "",
    ]
    return "\n".join(lines)


def render_mikrotik(state, client):
    info = srv_info(state)
    profile = client_profile(client)
    allowed_arg = ",".join(client_allowed_ips(state, client))
    endpoint = info["endpoint"]
    lans = list(client.get("lans", [])) if client.get("type") == "mikrotik" else []
    lines = [
        "# S.docker — MikroTik WireGuard (RouterOS 7)",
        "# Імпорт: /import file-name=%s.rsc" % ("sd-" + client["ip"].replace(".", "-")),
        "/interface wireguard",
        'add name="wg-sd" private-key="%s" comment="S.docker"' % client["private_key"],
        "",
        "/ip address",
        'add address=%s/24 interface="wg-sd" comment="S.docker"' % client["ip"],
        "",
        "/interface wireguard peers",
        ('add interface="wg-sd" public-key="%s" preshared-key="%s" '
         'endpoint-address="%s" endpoint-port=%d allowed-address="%s" '
         'persistent-keepalive=25s comment="S.docker"') % (
            info["public_key"], client["psk"], endpoint, info["port"], allowed_arg),
        "",
    ]
    if profile in ("both", "internet") and lans:
        lines += [
            "# Маршрутизація LAN через VPN (окрема таблиця, щоб не зламати доступ до самого роутера).",
            "/routing table",
            "add name=sd-wg fib",
            "",
            "/ip route",
            'add dst-address=0.0.0.0/0 gateway="wg-sd" routing-table=sd-wg comment="S.docker"',
            "",
            "/ip firewall address-list",
        ]
        for lan in lans:
            lines.append('add list=sd-local address=%s comment="S.docker"' % lan)
        lines += [
            "",
            "/ip firewall mangle",
            'add chain=output protocol=udp dst-port=%d action=accept comment="S.docker"' % info["port"],
            'add chain=prerouting src-address=%s dst-address-list=!sd-local action=mark-routing '
            'new-routing-mark=sd-wg passthrough=no comment="S.docker"' % ",".join(lans),
            'add chain=output dst-address-type=!local dst-address-list=!sd-local action=mark-routing '
            'new-routing-mark=sd-wg passthrough=no comment="S.docker"',
            "",
            "# Усі LAN-підмережі за цим MikroTik мають бути перелічені в полі LAN клієнта.",
        ]
    elif profile in ("both", "internet") and not lans:
        lines += [
            "# Повний тунель для трафіку самого роутера (без LAN).",
            "/routing table",
            "add name=sd-wg fib",
            "",
            "/ip route",
            'add dst-address=0.0.0.0/0 gateway="wg-sd" routing-table=sd-wg comment="S.docker"',
            "",
            "/ip firewall mangle",
            'add chain=output protocol=udp dst-port=%d action=accept comment="S.docker"' % info["port"],
            'add chain=output dst-address-type=!local action=mark-routing new-routing-mark=sd-wg '
            'passthrough=no comment="S.docker"',
            "",
            "# Якщо за цим MikroTik є LAN, додайте їх у картку клієнта й перегенеруйте .rsc.",
        ]
    elif profile == "p2p":
        routes = [str(ipaddress.ip_network(state["server"]["subnet"]))]
        for cidr in client_allowed_ips(state, client)[1:]:
            if cidr not in routes:
                routes.append(cidr)
        lines += [
            "/ip route",
        ]
        for dst in routes:
            lines.append('add dst-address=%s gateway="wg-sd" comment="S.docker"' % dst)
        lines.append("")
    lines += [
        "/ip firewall filter",
        'add chain=forward in-interface="wg-sd" action=accept place-before=0 comment="S.docker"',
        'add chain=forward out-interface="wg-sd" action=accept place-before=0 comment="S.docker"',
        "",
    ]
    return "\n".join(lines)


def config_text(state, client):
    if client.get("type") == "mikrotik":
        return render_mikrotik(state, client)
    return render_conf(state, client)


def config_hash(state, client):
    return hashlib.sha256(config_text(state, client).encode()).hexdigest()[:16]


def client_stale(state, client):
    return client.get("config_hash") != config_hash(state, client)


def default_time():
    import time
    return int(time.time())


def make_server_config(data):
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    if not (1 <= len(username) <= 64):
        raise ValueError("Вкажіть логін адміністратора")
    if len(password) < 8:
        raise ValueError("Пароль має бути не менше 8 символів")
    endpoint = validate_endpoint(data.get("endpoint"))
    port = validate_port(data.get("port", 51820))
    base = parse_base_subnet(data.get("subnet", "10.20.0.0/16"))
    dns = str(data.get("dns") or "8.8.8.8").strip()
    parse_ipv4(dns, "DNS-адреса")
    wan = validate_wan_iface(data.get("wan_iface", "auto"))
    priv, pub = wg_keypair()
    return {
        "version": 1,
        "server": {
            "endpoint": endpoint,
            "port": port,
            "subnet": str(base),
            "server_ip": str(server_ip_for(base)),
            "dns": dns,
            "wan_iface": wan,
            "admin_user": username,
            "password_hash": hash_password(password),
            "private_key": priv,
            "public_key": pub,
            "created": default_time(),
        },
        "clients": [],
    }


def create_client(state, data, reserved=None):
    clients = state["clients"]
    name = str(data.get("name", "")).strip()
    if not (1 <= len(name) <= 64):
        raise ValueError("Вкажіть ім'я клієнта (до 64 символів)")
    ctype = data.get("type", "device")
    if ctype not in ("device", "mikrotik"):
        raise ValueError("Некоректний тип клієнта")
    internet = bool(data.get("internet", False))
    p2p = bool(data.get("p2p", False))
    profile = profile_for(internet, p2p)
    base = ipaddress.ip_network(state["server"]["subnet"])
    lans = []
    if ctype == "mikrotik":
        lans = parse_lan_list(data.get("lans"), base=base)
        validate_site_lans(clients, None, lans, base, reserved)
        if lans and not p2p:
            raise ValueError("MikroTik із LAN-підмережами має мати доступ «Клієнти (P2P)»")
    p2p_lans = []
    if p2p:
        site_lans = all_site_lans(clients)
        for cidr in data.get("p2p_lans", []) or []:
            cidr = str(cidr).strip()
            if not cidr:
                continue
            try:
                norm = str(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                raise ValueError("Некоректна підмережа: %s" % cidr)
            if norm not in site_lans:
                raise ValueError("Підмережа %s не належить жодному MikroTik" % norm)
            if norm not in p2p_lans:
                p2p_lans.append(norm)
    ip = allocate_ip(base, profile, clients)
    priv, pub = wg_keypair()
    client = {
        "id": secrets.token_hex(6),
        "name": name,
        "type": ctype,
        "internet": internet,
        "p2p": p2p,
        "lans": lans,
        "p2p_lans": p2p_lans,
        "ip": ip,
        "private_key": priv,
        "public_key": pub,
        "psk": wg_psk(),
        "enabled": True,
        "config_hash": "",
        "created": default_time(),
    }
    clients.append(client)
    prune_p2p_lans(state)
    return client


def update_client(state, client_id, data, reserved=None):
    clients = state["clients"]
    client = next((c for c in clients if c.get("id") == client_id), None)
    if not client:
        raise ValueError("Клієнта не знайдено")
    name = str(data.get("name", client["name"])).strip()
    if not (1 <= len(name) <= 64):
        raise ValueError("Вкажіть ім'я клієнта (до 64 символів)")
    ctype = data.get("type", client["type"])
    if ctype not in ("device", "mikrotik"):
        raise ValueError("Некоректний тип клієнта")
    internet = bool(data.get("internet", client.get("internet", False)))
    p2p = bool(data.get("p2p", client.get("p2p", False)))
    profile = profile_for(internet, p2p)
    base = ipaddress.ip_network(state["server"]["subnet"])
    lans = []
    if ctype == "mikrotik":
        lans = parse_lan_list(data.get("lans", client.get("lans", [])), base=base)
        validate_site_lans(clients, client_id, lans, base, reserved)
        if lans and not p2p:
            raise ValueError("MikroTik із LAN-підмережами має мати доступ «Клієнти (P2P)»")
    own_lans = set(lans) if ctype == "mikrotik" else set()
    p2p_lans = []
    if p2p:
        site_lans = all_site_lans(clients)
        for cidr in data.get("p2p_lans", client.get("p2p_lans", [])) or []:
            cidr = str(cidr).strip()
            if not cidr:
                continue
            try:
                norm = str(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                raise ValueError("Некоректна підмережа: %s" % cidr)
            if norm not in site_lans or norm in own_lans:
                continue
            if norm not in p2p_lans:
                p2p_lans.append(norm)
    old_profile = client_profile(client)
    old_ip = client["ip"]
    if profile != old_profile:
        new_ip = allocate_ip(base, profile, clients, exclude_id=client_id)
    else:
        new_ip = old_ip
    client.update({
        "name": name,
        "type": ctype,
        "internet": internet,
        "p2p": p2p,
        "lans": lans,
        "p2p_lans": p2p_lans,
        "ip": new_ip,
    })
    if new_ip != old_ip or profile != old_profile:
        # keys stay; new address makes the old config invalid until re-download
        client["config_hash"] = ""
    prune_p2p_lans(state)
    return client


def sanitize_client(state, client, peer_status=None):
    h = config_hash(state, client)
    status = (peer_status or {}).get(client["public_key"], {})
    last = int(status.get("last_handshake") or 0)
    online = bool(client.get("enabled") and last and (default_time() - last) < 180)
    return {
        "id": client["id"],
        "name": client["name"],
        "type": client["type"],
        "internet": bool(client.get("internet")),
        "p2p": bool(client.get("p2p")),
        "profile": client_profile(client),
        "profile_title": PROFILE_TITLES[client_profile(client)],
        "ip": client["ip"],
        "enabled": bool(client.get("enabled")),
        "lans": list(client.get("lans", [])),
        "p2p_lans": list(client.get("p2p_lans", [])),
        "allowed_ips": client_allowed_ips(state, client),
        "stale": client.get("config_hash") != h,
        "configured": bool(client.get("config_hash")),
        "online": online,
        "last_handshake": last or None,
        "rx": int(status.get("rx") or 0),
        "tx": int(status.get("tx") or 0),
        "created": client.get("created"),
    }
