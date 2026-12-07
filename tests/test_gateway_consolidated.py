import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from serverroamer.gateway_config import render
from serverroamer.gateway_events import parse_gateway_line,fresh_denials
from serverroamer.host_inventory import sample,read_snapshot
from serverroamer.config import load_config
from serverroamer import cli
from serverroamer.unique_audit import UniqueAudit
from serverroamer.unique_checkpoint import verify
from serverroamer.models import SecurityEvent
from serverroamer.store import Store

class ConsolidatedTests(unittest.TestCase):
    def policy(self):return {'backend_socket':'/run/app/http.sock','routes':['/','/api/'],'methods':['GET','POST']}
    def test_policy_validation(self):
        p=self.policy();s=render(p)
        for fragment in ('server unix:/run/app/http.sock','proxy_pass_request_headers off','proxy_set_header Cookie $http_cookie','limit_req_zone','limit_conn_zone'):
            self.assertIn(fragment,s)
        for edit in ({'backend_socket':'/tmp/x.sock;evil'},{'port':True},{'listen':'0.0.0.0'},{'routes':['/../x']},{'methods':['CONNECT']},{'request_headers':['X-Original-URL']},{'hosts':['bad;directive']}):
            with self.assertRaises(ValueError):render({**p,**edit})
    def test_private_mtls_policy(self):
        p={'backend_tls':{'address':'192.168.50.10','port':8443,'server_name':'backend.example','ca':'/etc/ca.pem','certificate':'/etc/client.pem','key':'/etc/client.key'}}
        self.assertIn('proxy_ssl_verify on',render(p))
        for bad in ('8.8.8.8','0.0.0.0','fc00::1%foo;bad',True):
            with self.assertRaises(ValueError):render({**p,'backend_tls':{**p['backend_tls'],'address':bad}})
        q={**self.policy(),'tls_certificate':'/etc/server.pem','tls_key':'/etc/server.key','client_tls':{'ca':'/etc/client-ca.pem','allowed_peers':['192.168.50.20']}}
        out=render(q);self.assertIn('ssl_verify_client on',out);self.assertIn('allow 192.168.50.20; deny all;',out)
        with self.assertRaises(ValueError):render({**q,'client_tls':{'ca':'/etc/client-ca.pem','allowed_peers':[{}]}})
    def event(self,**edit):
        row={'id':'a'*32,'time':str(time.time()),'peer':'127.0.0.1','method':'GET','route':'none','status':'403','upstream':'-','rate':'-','connection':'-','reason':'route','indicators':'0000','mtls_required':'0','mtls':'none'};row.update(edit);return json.dumps(row)
    def test_denial_not_backend_error(self):
        e=parse_gateway_line(self.event());self.assertEqual(e.attributes['gateway_policy_denial'],'route')
        other=parse_gateway_line(self.event(upstream='403'));self.assertNotIn('gateway_policy_denial',other.attributes)
        self.assertIsNone(parse_gateway_line(self.event(method='BAD NAME')))
        rows,ids=fresh_denials([e,e],[]);self.assertEqual(len(rows),1);self.assertEqual(fresh_denials([e],ids)[0],[])
    def test_monitor_both_audits(self):
        with tempfile.TemporaryDirectory() as d:
            r=Path(d);log=r/'access.jsonl';log.write_text(self.event()+'\n');cfg=r/'config.json';cfg.write_text(json.dumps({'state_path':str(r/'state.json'),'audit_path':str(r/'audit.jsonl'),'log_sources':[{'type':'auth_log','enabled':False},{'type':'gateway_json_access','path':str(log),'enabled':True}],'inventory':{'ports_enabled':False}}))
            with patch.object(cli,'apply_automatic_response') as broker:
                cli.run_once(cfg);cli.run_once(cfg)
            broker.assert_not_called()
            for name in ('audit.jsonl','audit_unique.jsonl'):
                records=[json.loads(line) for line in (r/name).read_text().splitlines()];self.assertEqual(sum(x.get('kind')=='gateway_request_denied' for x in records),1)
            self.assertTrue(Store(r/'state.json',r/'audit.jsonl').verify_audit()['valid'])
    def test_snapshot_freshness(self):
        with tempfile.TemporaryDirectory() as d:
            r=Path(d);cfg=r/'c.json';cfg.write_text(json.dumps({'extended_monitor':{'process_names':['python'],'tcp_connection_limit':100,'host_snapshot':True}}));config=load_config(cfg);row=sample(config);p=r/'snapshot';p.write_text(json.dumps(row));p.chmod(0o640)
            result=read_snapshot(config.extended_monitor,p);self.assertEqual(result['names'],['python']);row['time']-=120;p.write_text(json.dumps(row))
            with self.assertRaises(ValueError):read_snapshot(config.extended_monitor,p)
    def test_unique_checkpoint(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'unique.jsonl';a=UniqueAudit(p);a.append([SecurityEvent.create(source='fixture',kind='a',severity='info',message='fixture')]);checkpoint=verify(p);a.append([SecurityEvent.create(source='fixture',kind='b',severity='info',message='fixture')]);self.assertTrue(verify(p,checkpoint['records'],checkpoint['head'])['external_checkpoint_verified'])
            p.write_text('');
            with self.assertRaises(ValueError):verify(p,checkpoint['records'],checkpoint['head'])
