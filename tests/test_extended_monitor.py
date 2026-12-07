import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from serverroamer import cli
from serverroamer.config import ConfigError, load_config
from serverroamer.extended_monitor import inspect_files, inspect_network, inspect_processes, extended_cooldown
from serverroamer.store import Store


class ExtendedMonitorTests(unittest.TestCase):
    def test_files_and_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'example'
            p.write_bytes(b'known')
            p.chmod(0o600)
            policy = ((str(p), hashlib.sha256(b'known').hexdigest(), 0o600),)
            self.assertEqual(inspect_files(policy), [])
            p.write_bytes(b'changed')
            p.chmod(0o644)
            alerts = inspect_files(policy)
            self.assertEqual({a.kind for a in alerts}, {'file_integrity_changed','file_permissions_changed'})
            self.assertEqual(len(extended_cooldown(alerts, {}, 60)[0]), 2)
            _, state = extended_cooldown(alerts, {}, 60)
            self.assertFalse(extended_cooldown(alerts, state, 60)[0])
            p.unlink()
            p.symlink_to('/dev/null')
            self.assertEqual(inspect_files(policy)[0].kind, 'extended_collection_unavailable')

    def test_config_strict(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'config.json'
            for value in (True, -1, 10001, '5'):
                p.write_text(json.dumps({'extended_monitor': {'tcp_connection_limit':value}}))
                with self.assertRaises(ConfigError):
                    load_config(p)
            p.write_text('{}')
            self.assertFalse(load_config(p).extended_monitor.web_indicators)

    def test_network_and_process_readonly(self):
        with patch('serverroamer.extended_monitor._read_proc_table', return_value=['local_address','0: 00:00 00:00 01']):
            alerts, status = inspect_network(2)
        self.assertEqual(status['established_tcp'],2)
        self.assertEqual(alerts[0].kind,'tcp_connection_threshold')
        name = Path('/proc/self/comm').read_text().strip()
        alerts, status = inspect_processes((name,))
        self.assertTrue(any(a.attributes.get('process_name') == name for a in alerts))
        self.assertFalse(status['coverage_verified'])

    def test_integrated_monitor_and_audit(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            f = root/'fixture'; f.write_bytes(b'changed'); f.chmod(0o600)
            config = root/'config.json'
            config.write_text(json.dumps({'state_path':str(root/'state.json'), 'audit_path':str(root/'audit.jsonl'), 'log_sources':[{'type':'auth_log','enabled':False}], 'inventory':{'ports_enabled':False}, 'extended_monitor':{'files':[{'path':str(f),'sha256':hashlib.sha256(b'original').hexdigest(),'mode':'0600'}]}}))
            with patch.object(cli,'apply_automatic_response') as response:
                result = cli.run_once(config)
                second = cli.run_once(config)
            response.assert_not_called()
            self.assertIn('file_integrity_changed', {a['kind'] for a in result['alerts']})
            self.assertNotIn('file_integrity_changed', {a['kind'] for a in second['alerts']})
            self.assertEqual(result['firewall_changes'],0)
            self.assertTrue(Store(root/'state.json',root/'audit.jsonl').verify_audit()['valid'])
            self.assertIn('file_integrity_changed',(root/'audit_unique.jsonl').read_text())

    def test_web_collection_labels_privacy(self):
        from datetime import datetime, timezone
        from serverroamer.collectors import collect_access_requests
        from serverroamer.config import AccessLogConfig
        from serverroamer.web_detection import detect_web_indicators
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'access.log'
            stamp = datetime.now(timezone.utc).strftime('%d/%b/%Y:%H:%M:%S %z')
            p.write_text(f'127.0.0.1 - - [{stamp}] "GET /docs?example=%24%28&secret=fixture HTTP/1.1" 200 2\n')
            source = (AccessLogConfig('nginx_access', p),)
            plain = collect_access_requests(source, max_events=5)
            self.assertNotIn('web_indicators',plain[0].attributes)
            self.assertEqual(plain[0].attributes['path'],'/docs')
            events = collect_access_requests(source, max_events=5,include_web_indicators=True)
            self.assertIn('command_injection',events[0].attributes['web_indicators'])
            self.assertNotIn('secret=fixture',str(events[0].attributes))
            self.assertEqual(detect_web_indicators(events)[0].kind,'web_indicator_command_injection')

    def test_benign_http_live(self):
        from serverroamer.defensive_checks import http_collection
        passed, observation = http_collection()
        self.assertTrue(passed, observation)
        self.assertEqual(observation['requests_sent'],1)
        self.assertEqual(observation['records_collected'],1)

    def test_campaign_manifest_strict(self):
        from serverroamer.adversarial_lab import OBJECTIVES, load_campaign
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'campaign.json'
            value = {'project':'ServerRoamer','model':'WhiteRabbitNeo/WhiteRabbitNeo-7B-v1.5a', 'scope':'isolated_lab_only','objectives':list(OBJECTIVES),'assessment':'Ignored text'}
            p.write_text(json.dumps(value))
            self.assertEqual(load_campaign(p),OBJECTIVES)
            value['objectives'][-1] = 'unknown'
            p.write_text(json.dumps(value))
            with self.assertRaises(ValueError):
                load_campaign(p)

    def test_integrated_web_alert_with_privacy(self):
        from datetime import datetime, timezone
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            access = root/'access.log'
            stamp = datetime.now(timezone.utc).strftime('%d/%b/%Y:%H:%M:%S %z')
            access.write_text(f'127.0.0.1 - - [{stamp}] "GET /docs?example=%24%28&private=fixture HTTP/1.1" 200 2\n')
            config = root/'config.json'
            config.write_text(json.dumps({'state_path':str(root/'state.json'),'audit_path':str(root/'audit.jsonl'), 'log_sources':[{'type':'auth_log','enabled':False},{'type':'nginx_access','path':str(access),'enabled':True}], 'inventory':{'ports_enabled':False}, 'extended_monitor':{'web_indicators':True}}))
            result = cli.run_once(config)
            self.assertEqual(result['extended_monitor']['web']['request_records'],1)
            self.assertIn('web_indicator_command_injection',{a['kind'] for a in result['alerts']})
            self.assertNotIn('private=fixture',(root/'audit.jsonl').read_text())
            self.assertEqual(result['firewall_changes'],0)

    def test_caddy_query_labels(self):
        import time
        from serverroamer.collectors import collect_access_requests
        from serverroamer.config import AccessLogConfig
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'access.jsonl'
            path.write_text(json.dumps({'request':{'remote_ip':'127.0.0.1','method':'GET','uri':'/docs?example=%24%28'},'status':200,'ts':time.time()})+'\n')
            events=collect_access_requests((AccessLogConfig('caddy_json_access',path),),max_events=5,include_web_indicators=True)
            self.assertEqual(events[0].attributes['path'],'/docs')
            self.assertEqual(events[0].attributes['web_indicators'],['command_injection'])
