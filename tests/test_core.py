import ipaddress
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import sd_core as core  # noqa: E402


def make_state():
    return core.make_server_config({
        "username": "admin", "password": "password123",
        "endpoint": "vpn.example.com", "port": 51820,
        "subnet": "10.20.0.0/16", "dns": "8.8.8.8", "wan_iface": "auto",
    })


class KeyTests(unittest.TestCase):
    def test_x25519_rfc7748_vector(self):
        scalar = bytes.fromhex(
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
        u = bytes.fromhex(
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
        got = core.x25519(scalar, u).hex()
        self.assertEqual(
            got, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")

    def test_keypair_shape(self):
        priv, pub = core.wg_keypair()
        self.assertEqual(len(priv), 44)
        self.assertEqual(len(pub), 44)
        raw = core.base64.b64decode(priv)
        self.assertEqual(core.base64.b64encode(core.x25519(raw, (9).to_bytes(32, "little"))).decode(), pub)

    def test_password(self):
        h = core.hash_password("secret123")
        self.assertTrue(core.verify_password("secret123", h))
        self.assertFalse(core.verify_password("wrong", h))
        self.assertFalse(core.verify_password("secret123", "garbage"))


class AddressTests(unittest.TestCase):
    def test_subnet_and_pools(self):
        base = core.parse_base_subnet("10.20.0.0/16")
        self.assertEqual(str(core.server_ip_for(base)), "10.20.0.1")
        self.assertEqual(str(core.pool_for(base, "both")), "10.20.10.0/24")
        self.assertEqual(str(core.pool_for(base, "internet")), "10.20.20.0/24")
        self.assertEqual(str(core.pool_for(base, "p2p")), "10.20.30.0/24")
        with self.assertRaises(ValueError):
            core.parse_base_subnet("10.20.0.0/24")
        with self.assertRaises(ValueError):
            core.parse_base_subnet("::/16")

    def test_allocate_and_profile_change(self):
        st = make_state()
        a = core.create_client(st, {"name": "a", "type": "device", "internet": True, "p2p": False})
        b = core.create_client(st, {"name": "b", "type": "device", "internet": True, "p2p": False})
        c = core.create_client(st, {"name": "c", "type": "device", "internet": False, "p2p": True})
        d = core.create_client(st, {"name": "d", "type": "device", "internet": True, "p2p": True})
        self.assertEqual((a["ip"], b["ip"]), ("10.20.20.2", "10.20.20.3"))
        self.assertEqual(c["ip"], "10.20.30.2")
        self.assertEqual(d["ip"], "10.20.10.2")
        with self.assertRaises(ValueError):
            core.create_client(st, {"name": "x", "type": "device", "internet": False, "p2p": False})

        a["config_hash"] = core.config_hash(st, a)
        self.assertFalse(core.client_stale(st, a))
        core.update_client(st, a["id"], {"name": "a2", "internet": False, "p2p": True})
        self.assertEqual(a["ip"], "10.20.30.3")
        self.assertTrue(core.client_stale(st, a))
        # old IP is free again
        e = core.create_client(st, {"name": "e", "type": "device", "internet": True, "p2p": False})
        self.assertEqual(e["ip"], "10.20.20.2")
        # deleting frees IP
        st["clients"].remove(e)
        f = core.create_client(st, {"name": "f", "type": "device", "internet": True, "p2p": False})
        self.assertEqual(f["ip"], "10.20.20.2")

    def test_complement_partitions_ipv4(self):
        excluded = ["10.20.0.0/16", "192.168.88.0/24", "192.168.88.128/25", "172.16.5.0/24"]
        nets = core.complement_cidrs(excluded)
        total = sum(n.num_addresses for n in nets)
        self.assertEqual(total, 2**32 - (65536 + 256 + 256))
        for a in nets:
            for b in excluded:
                self.assertFalse(a.overlaps(ipaddress.ip_network(b)))
        self.assertTrue(any(ipaddress.ip_address("8.8.8.8") in n for n in nets))
        self.assertTrue(any(ipaddress.ip_address("192.168.4.1") in n for n in nets))


class ClientConfigTests(unittest.TestCase):
    def setUp(self):
        self.st = make_state()
        self.site = core.create_client(self.st, {
            "name": "office", "type": "mikrotik", "internet": False, "p2p": True,
            "lans": ["192.168.88.0/24", "192.168.89.0/24"],
        })
        self.dev_p2p = core.create_client(self.st, {
            "name": "laptop", "type": "device", "internet": False, "p2p": True,
            "p2p_lans": ["192.168.88.0/24"],
        })
        self.dev_int = core.create_client(self.st, {
            "name": "phone", "type": "device", "internet": True, "p2p": False,
        })
        self.dev_both = core.create_client(self.st, {
            "name": "admin", "type": "device", "internet": True, "p2p": True,
        })

    def test_mikrotik_lan_and_p2p(self):
        self.assertEqual(core.peer_allowed_ips(self.site),
                         ["10.20.30.2/32", "192.168.88.0/24", "192.168.89.0/24"])
        self.assertEqual(core.client_allowed_ips(self.st, self.dev_p2p),
                         ["10.20.0.0/16", "192.168.88.0/24"])
        self.assertEqual(core.client_allowed_ips(self.st, self.dev_both), ["0.0.0.0/0"])
        # internet-only excludes all WG pools and all site subnets, keeps server IP
        allowed = core.client_allowed_ips(self.st, self.dev_int)
        nets = [ipaddress.ip_network(x) for x in allowed]
        self.assertIn(ipaddress.ip_network("10.20.0.1/32"), nets)
        for x in ("10.20.30.2/32", "192.168.88.0/24", "192.168.89.0/24"):
            self.assertFalse(any(n.overlaps(ipaddress.ip_network(x)) for n in nets))
        # only the server's own /32 is kept inside the VPN base
        self.assertFalse(any(n.overlaps(ipaddress.ip_network("10.20.0.2/32")) for n in nets))
        self.assertTrue(any(ipaddress.ip_address("8.8.8.8") in n for n in nets))
        self.assertTrue(any(ipaddress.ip_address("192.168.4.10") in n for n in nets))

    def test_configs_and_mikrotik_script(self):
        conf = core.render_conf(self.st, self.dev_p2p)
        self.assertIn("[Interface]", conf)
        self.assertIn("Address = 10.20.30.3/24", conf)
        self.assertIn("DNS = 8.8.8.8", conf)
        self.assertIn("Endpoint = vpn.example.com:51820", conf)
        self.assertIn("AllowedIPs = 10.20.0.0/16, 192.168.88.0/24", conf)
        self.assertIn("PresharedKey = " + self.dev_p2p["psk"], conf)
        rsc = core.render_mikrotik(self.st, self.site)
        self.assertIn("/interface wireguard", rsc)
        self.assertIn('allowed-address="10.20.0.0/16"', rsc)
        self.assertNotIn("192.168.88.0/24", rsc.split("/interface wireguard peers")[1])
        self.assertIn("endpoint-address=\"vpn.example.com\"", rsc)
        self.assertIn('dst-address=10.20.0.0/16 gateway="wg-sd"', rsc)
        self.assertIn("chain=forward in-interface=\"wg-sd\"", rsc)
        site_allowed = core.client_allowed_ips(self.st, self.site)
        self.assertEqual(site_allowed, ["10.20.0.0/16"])

    def test_mikrotik_full_tunnel_script(self):
        site = core.create_client(self.st, {
            "name": "site-int", "type": "mikrotik", "internet": True, "p2p": True,
            "lans": ["192.168.91.0/24"],
        })
        rsc = core.render_mikrotik(self.st, site)
        self.assertIn('allowed-address="0.0.0.0/0"', rsc)
        self.assertIn('add list=sd-local address=192.168.91.0/24', rsc)
        self.assertIn('add dst-address=0.0.0.0/0 gateway="wg-sd" routing-table=sd-wg', rsc)
        self.assertIn("src-address=192.168.91.0/24 dst-address-list=!sd-local", rsc)
        self.assertIn('protocol=udp dst-port=51820 action=accept', rsc)
        # internet-only keeps the WG/site subnets out of its crypto-routing list
        site_only = core.create_client(self.st, {
            "name": "site-net-only", "type": "mikrotik", "internet": True, "p2p": False,
            "lans": [],
        })
        rsc2 = core.render_mikrotik(self.st, site_only)
        self.assertNotIn('allowed-address="0.0.0.0/0"', rsc2)
        self.assertIn('allowed-address="0.0.0.0/5,8.0.0.0/7', rsc2)
        self.assertNotIn("10.20.0.0/16,", rsc2)
        self.assertIn('add dst-address=0.0.0.0/0 gateway="wg-sd" routing-table=sd-wg', rsc2)
        self.assertIn("dst-address-type=!local", rsc2)

    def test_mikrotik_p2p_selected_route(self):
        site2 = core.create_client(self.st, {
            "name": "site2", "type": "mikrotik", "internet": False, "p2p": True,
            "lans": ["192.168.93.0/24"],
            "p2p_lans": ["192.168.88.0/24"],
        })
        rsc = core.render_mikrotik(self.st, site2)
        self.assertIn("allowed-address=\"10.20.0.0/16,192.168.88.0/24\"", rsc)
        self.assertIn('add dst-address=192.168.88.0/24 gateway="wg-sd"', rsc)
        self.assertNotIn("192.168.93.0/24", rsc.split("/interface wireguard peers")[1])

    def test_reserved_server_subnet_rejected(self):
        with self.assertRaises(ValueError):
            core.create_client(self.st, {
                "name": "clash", "type": "mikrotik", "internet": False, "p2p": True,
                "lans": ["192.168.4.0/24"],
            }, reserved=["192.168.4.0/24"])
        # once the site LAN disappears, stale P2P selections are pruned
        core.update_client(self.st, self.site["id"], {"lans": ["192.168.89.0/24"]})
        self.assertEqual(self.dev_p2p["p2p_lans"], [])

    def test_validation(self):
        with self.assertRaises(ValueError):
            core.create_client(self.st, {"name": "x", "type": "mikrotik",
                                         "internet": False, "p2p": False,
                                         "lans": ["192.168.90.0/24"]})
        with self.assertRaises(ValueError):
            core.create_client(self.st, {"name": "x", "type": "mikrotik",
                                         "internet": False, "p2p": True,
                                         "lans": ["10.20.5.0/24"]})
        with self.assertRaises(ValueError):
            core.create_client(self.st, {"name": "x", "type": "mikrotik",
                                         "internet": False, "p2p": True,
                                         "lans": ["192.168.88.0/25"]})
        with self.assertRaises(ValueError):
            core.create_client(self.st, {"name": "x", "type": "device",
                                         "internet": False, "p2p": True,
                                         "p2p_lans": ["192.168.77.0/24"]})
        # two subnets behind the same site must not overlap
        with self.assertRaises(ValueError):
            core.create_client(self.st, {"name": "x", "type": "mikrotik",
                                         "internet": False, "p2p": True,
                                         "lans": ["192.168.88.0/24"]})
        # site cannot select its own LAN
        core.update_client(self.st, self.site["id"], {
            "p2p_lans": ["192.168.88.0/24"],
        })
        self.assertNotIn("192.168.88.0/24", core.client_allowed_ips(self.st, self.site))

    def test_stale_when_site_lan_added(self):
        self.dev_int["config_hash"] = core.config_hash(self.st, self.dev_int)
        self.dev_p2p["config_hash"] = core.config_hash(self.st, self.dev_p2p)
        core.update_client(self.st, self.site["id"], {
            "lans": ["192.168.88.0/24", "192.168.89.0/24", "192.168.90.0/24"],
        })
        self.assertTrue(core.client_stale(self.st, self.dev_int))
        self.assertFalse(core.client_stale(self.st, self.dev_p2p))
        core.update_client(self.st, self.dev_p2p["id"], {
            "p2p_lans": ["192.168.88.0/24", "192.168.90.0/24"],
        })
        self.assertIn("192.168.90.0/24", core.client_allowed_ips(self.st, self.dev_p2p))

    def test_type_change_and_delete(self):
        old_ip = self.site["ip"]
        core.update_client(self.st, self.site["id"], {"type": "device", "internet": True, "p2p": False})
        site = next(c for c in self.st["clients"] if c["id"] == self.site["id"])
        self.assertEqual(site["lans"], [])
        # .20.2 is taken by dev_int; next free in the internet pool is .20.3
        self.assertEqual(site["ip"], "10.20.20.3")
        self.assertNotEqual(old_ip, site["ip"])
        self.assertEqual(core.sanitize_client(self.st, site)["profile"], "internet")


if __name__ == "__main__":
    unittest.main()
