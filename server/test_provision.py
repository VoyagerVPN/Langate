import ipaddress
import tempfile
import tomllib
import unittest
from pathlib import Path

from engine_config import configure
from provision import managed_file


class InstallationTest(unittest.TestCase):
    def test_repeated_install_preserves_unrelated_server_configuration(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "uplink.conf"
            self.assertTrue(managed_file(config, b"first\n", 0o644))
            self.assertFalse(managed_file(config, b"first\n", 0o644))
            config.write_bytes(b"operator configuration\n")
            with self.assertRaises(ValueError):
                managed_file(config, b"first\n", 0o644)
            self.assertEqual(config.read_bytes(), b"operator configuration\n")


class EngineConfigTest(unittest.TestCase):
    def test_configure_disables_p2p_for_groups_and_writes_valid_ingress(self):
        group_a = "11" * 16
        group_b = "22" * 16
        groups = [
            (group_b, ipaddress.IPv4Address("10.7.2.0")),
            (group_a, ipaddress.IPv4Address("10.7.1.0")),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            configure(state, groups, 9993)
            configs = state / "networks"
            for group, expected_ip in (
                (group_a, "10.7.1.1/24"),
                (group_b, "10.7.2.1/24"),
            ):
                raw = (configs / f"{group}.toml").read_text(encoding="ascii")
                expected_cred = f'credential_file = "{state}/{group}.credentials"'
                self.assertIn(expected_cred, raw.splitlines())
                # engine_config emits POSIX paths on Linux; avoid Windows backslash escapes in TOML basic strings.
                doc = tomllib.loads(
                    raw.replace(
                        expected_cred,
                        f'credential_file = "{state.as_posix()}/{group}.credentials"',
                        1,
                    )
                )
                self.assertEqual(doc["ipv4"], expected_ip)
                self.assertEqual(doc["listeners"], [])
                self.assertEqual(doc["stun_servers"], [])
                self.assertEqual(doc["peer"], [{"uri": "udp://127.0.0.1:9993"}])
                self.assertIs(doc["flags"]["private_mode"], True)
                self.assertIs(doc["flags"]["no_tun"], False)
                self.assertIs(doc["flags"]["disable_p2p"], True)
            ingress = tomllib.loads((configs / "ingress.toml").read_text(encoding="ascii"))
            self.assertEqual(ingress["instance_name"], "ingress")
            self.assertEqual(ingress["listeners"], ["udp://0.0.0.0:9993"])
            self.assertEqual(ingress["stun_servers"], [])
            self.assertIs(ingress["flags"]["no_tun"], True)
            self.assertIs(ingress["flags"]["relay_all_peer_rpc"], False)
            self.assertEqual(ingress["flags"]["relay_network_whitelist"], f"{group_a} {group_b}")
            self.assertNotIn("disable_p2p", ingress["flags"])

            configure(state, groups, 9993, host_tun=False)
            raw_a = (configs / f"{group_a}.toml").read_text(encoding="ascii")
            cred_a = f'credential_file = "{state}/{group_a}.credentials"'
            doc_a = tomllib.loads(
                raw_a.replace(
                    cred_a,
                    f'credential_file = "{state.as_posix()}/{group_a}.credentials"',
                    1,
                )
            )
            self.assertIs(doc_a["flags"]["no_tun"], True)
            self.assertIs(doc_a["flags"]["disable_p2p"], True)
