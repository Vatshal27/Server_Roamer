from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from serverroamer.site_inventory import inventory_sites


class SiteInventoryTests(unittest.TestCase):
    def test_counts_nginx_server_blocks_and_expands_includes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "nginx"
            (root / "conf.d").mkdir(parents=True)
            (root / "nginx.conf").write_text("http {\n include conf.d/*.conf;\n}\n", encoding="utf-8")
            (root / "conf.d" / "sites.conf").write_text("server {\n server_name example.test www.example.test;\n}\nserver {\n server_name api.example.test;\n}\n", encoding="utf-8")
            result = inventory_sites([root])
        self.assertEqual(result.total, 2)
        self.assertEqual(result.by_server["nginx"], 2)
        self.assertEqual(result.configured_hosts, ("api.example.test", "example.test", "www.example.test"))
        self.assertFalse(result.incomplete)

    def test_nginx_hostless_default_server_is_counted(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "nginx"
            root.mkdir()
            (root / "nginx.conf").write_text("http {\n server { listen 80 default_server; }\n server { server_name one.test; }\n}\n", encoding="utf-8")
            result = inventory_sites([root])
        self.assertEqual(result.total, 2)
        self.assertEqual(result.configured_hosts, ("one.test",))

    def test_counts_apache_virtual_hosts_once_each(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "sites.conf"
            config.write_text("<VirtualHost *:80>\n ServerName one.test\n ServerAlias www.one.test\n</VirtualHost>\n<VirtualHost *:443>\n ServerName two.test\n</VirtualHost>\n", encoding="utf-8")
            result = inventory_sites([config])
        self.assertEqual(result.total, 2)
        self.assertEqual(result.by_server["apache"], 2)
        self.assertEqual(result.configured_hosts, ("one.test", "two.test", "www.one.test"))

    def test_counts_caddy_site_blocks_and_hosts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "Caddyfile"
            config.write_text("one.test, www.one.test {\n root * /srv/www\n file_server\n}\ntwo.test {\n respond ok\n}\n", encoding="utf-8")
            result = inventory_sites([config])
        self.assertEqual(result.total, 2)
        self.assertEqual(result.by_server["caddy"], 2)
        self.assertEqual(result.configured_hosts, ("one.test", "two.test", "www.one.test"))

    def test_counts_caddy_listener_only_site_without_inventing_a_host(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "Caddyfile"
            config.write_text(":443 {\n respond ok\n}\n", encoding="utf-8")
            result = inventory_sites([config])
        self.assertEqual(result.total, 1)
        self.assertEqual(result.by_server["caddy"], 1)
        self.assertEqual(result.configured_hosts, ())

    def test_symlink_root_is_rejected_as_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            actual = Path(directory) / "actual.conf"
            actual.write_text("server { server_name site.test; }", encoding="utf-8")
            link = Path(directory) / "link.conf"
            link.symlink_to(actual)
            result = inventory_sites([link])
        self.assertEqual(result.total, 0)
        self.assertTrue(result.incomplete)

    def test_include_escape_and_symlink_include_are_reported_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "nginx"
            root.mkdir()
            outside = Path(directory) / "outside.conf"
            outside.write_text("server {\n server_name outside.test;\n}\n", encoding="utf-8")
            (root / "nginx.conf").write_text(f"include {outside};\ninclude *.link;\n", encoding="utf-8")
            (root / "bad.link").symlink_to(outside)
            result = inventory_sites([root])
        self.assertTrue(result.incomplete)
        self.assertEqual(result.total, 0)
        self.assertNotIn("outside.test", result.configured_hosts)

    def test_apache_sites_enabled_link_is_counted_but_external_link_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "apache"
            enabled = root / "sites-enabled"
            available = root / "sites-available"
            enabled.mkdir(parents=True)
            available.mkdir()
            conf = available / "sample"
            conf.write_text("<VirtualHost *:80>\n ServerName enabled.test\n</VirtualHost>\n", encoding="utf-8")
            os.symlink(conf, enabled / "sample")
            result = inventory_sites([enabled])
        self.assertEqual(result.total, 1)
        self.assertEqual(result.configured_hosts, ("enabled.test",))
        self.assertFalse(result.incomplete)

    def test_cli_config_requires_explicit_opt_in_and_absolute_roots(self) -> None:
        from serverroamer.config import ConfigError, load_config
        with tempfile.TemporaryDirectory() as directory:
            cfg = Path(directory) / "config.json"
            cfg.write_text(json.dumps({"site_inventory": {"enabled": True, "config_roots": ["relative/path"]}}), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(cfg)
            cfg.write_text(json.dumps({"site_inventory": {"enabled": True, "config_roots": [directory]}}), encoding="utf-8")
            loaded = load_config(cfg)
        self.assertTrue(loaded.site_inventory_enabled)
        self.assertEqual(loaded.site_inventory_roots, (Path(directory),))

    def test_cli_runs_inventory_from_explicit_config_without_host_probe(self) -> None:
        from serverroamer.cli import main
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "nginx.conf").write_text("server {\n server_name cli.test;\n}\n", encoding="utf-8")
            cfg = root / "serverroamer.json"
            cfg.write_text(json.dumps({"site_inventory": {"enabled": True, "config_roots": [str(root)]}}), encoding="utf-8")
            with mock.patch("sys.argv", ["serverroamer", "--config", str(cfg), "--inventory-sites"]), mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                code = main()
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout.getvalue())["configured_virtual_hosts"], 1)


if __name__ == "__main__":
    unittest.main()
