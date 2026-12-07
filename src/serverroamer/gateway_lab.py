"""Live benign policy comparisons; no exploit payloads or model commands.

Owned Unix socket fixture, TLS on loopback, Nginx subprocess; bounded run.
"""
from __future__ import annotations
import argparse
import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from .gateway_config import render
from .gateway_events import parse_gateway_line, fresh_denials
from .prevention_lab import running


class UnixServer(HTTPServer):
    address_family=socket.AF_UNIX
    def server_bind(self):
        socket.socket.bind(self.socket,self.server_address)
        self.server_name='fixture'; self.server_port=0


class UnixClient(http.client.HTTPConnection):
    def __init__(self,path):
        super().__init__('localhost',timeout=3); self.path=path
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.sock.settimeout(3); self.sock.connect(self.path)


def evaluate():
    nginx=shutil.which('nginx'); openssl=shutil.which('openssl')
    if not nginx or not openssl:
        return {'passed':False,'status':'not_tested','reason':'nginx and openssl required','live_exploits_executed':0}
    visits=[]
    class Fixture(BaseHTTPRequestHandler):
        def log_message(self,*_): pass
        def address_string(self): return 'unix'
        def handle_request(self):
            n=int(self.headers.get('Content-Length','0'))
            body=self.rfile.read(n) if n else b''
            visits.append({'method':self.command,'path':self.path,'body':body.decode('utf-8'),'cookie':self.headers.get('Cookie'),'forwarded_for':self.headers.get('X-Forwarded-For')})
            response=json.dumps(visits[-1]).encode()
            self.send_response(200); self.send_header('Content-Type','application/json'); self.send_header('Set-Cookie','demo=fixture; HttpOnly; SameSite=Strict'); self.send_header('Content-Length',str(len(response)));self.end_headers()
            if self.command!='HEAD': self.wfile.write(response)
        do_GET=do_POST=do_PUT=do_PATCH=do_DELETE=do_OPTIONS=do_HEAD=handle_request
    with tempfile.TemporaryDirectory(prefix='sr-gateway-') as tmp:
        root=Path(tmp); runtime=root/'run';logs=root/'logs';runtime.mkdir();logs.mkdir()
        cert=root/'cert.pem';key=root/'key.pem';backend=root/'backend.sock'
        subprocess.run([openssl,'req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1','-keyout',str(key),'-out',str(cert)],check=True,timeout=20,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        with socket.socket() as probe:
            probe.bind(('127.0.0.1',0));port=probe.getsockname()[1]
        policy={'port':port,'backend_socket':str(backend),'routes':['/','/health','/api/'],'methods':['GET','HEAD','POST','PATCH','DELETE'],'route_methods':{'/':['GET','HEAD'],'/health':['GET','HEAD']},'rate_per_second':20,'burst':5,'connections_per_client':4,'max_body_bytes':128,'tls_certificate':str(cert),'tls_key':str(key)}
        conf=root/'nginx.conf';conf.write_text(render(policy,runtime=str(runtime),logs=str(logs)))
        context=ssl.create_default_context(cafile=str(cert))
        def send(client,method,path,body=None,headers=None):
            start=time.monotonic()
            try:
                client.request(method,path,body=body,headers=headers or {})
                res=client.getresponse();raw=res.read();return res.status,raw,res.getheader('Set-Cookie'),res.getheader('Content-Type'),round((time.monotonic()-start)*1000,3)
            finally: client.close()
        def secure(): return http.client.HTTPSConnection('127.0.0.1',port,context=context,timeout=3)
        rows=[]
        with running(UnixServer(str(backend),Fixture)):
            args=[nginx,'-e','stderr','-c',str(conf),'-p',str(root),'-g','daemon off; master_process off;']
            subprocess.run([nginx,'-e','stderr','-t','-c',str(conf),'-p',str(root)],check=True,timeout=5,capture_output=True)
            proc=subprocess.Popen(args,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                for _ in range(50):
                    if proc.poll() is not None: raise RuntimeError('Nginx exited during startup')
                    try:
                        with socket.create_connection(('127.0.0.1',port),timeout=.1): pass
                        break
                    except OSError: time.sleep(.05)
                else: raise RuntimeError('Nginx startup timed out')
                cases=[('home','GET','/',None,{},200),('dynamic_query','GET','/api/items?view=summary',None,{},200),('advisory_text_search','GET','/api/items?search=union%20select',None,{},200),('dynamic_post','POST','/api/items',b'{"name":"sample"}',{'Content-Type':'application/json','Cookie':'demo=fixture','X-Forwarded-For':'192.0.2.7'},200),('dynamic_patch','PATCH','/api/items',b'{"name":"new"}',{'Content-Type':'application/json'},200),('unapproved_host','GET','/',None,{'Host':'unapproved.example'},421),('unapproved_route','GET','/other',None,{},403),('unapproved_method','OPTIONS','/api/items',None,{},405),('route_method','POST','/health',b'{}',{},405),('body_limit','POST','/api/items',b'a'*129,{},413)]
                for name,method,path,body,headers,expected in cases:
                    baseline=send(UnixClient(str(backend)),method,path,body,headers)
                    before=len(visits); result=send(secure(),method,path,body,headers);reached=len(visits)>before
                    good=baseline[0]==200 and result[0]==expected and reached==(expected==200)
                    if name=='dynamic_post' and reached:
                        good=good and visits[-1]['body']==body.decode() and visits[-1]['cookie']=='demo=fixture' and visits[-1]['forwarded_for']=='127.0.0.1' and result[2]=='demo=fixture; HttpOnly; SameSite=Strict' and result[3]=='application/json'
                    rows.append({'case':name,'expected_status':expected,'baseline_status':baseline[0],'enforced_status':result[0],'backend_reached':reached,'baseline_ms':baseline[4],'gateway_ms':result[4],'pass':good})
                    time.sleep(.06)
                # A fixed, small benign request burst checks the configured budget.
                statuses=[]; reached_count=0
                for _ in range(12):
                    before=len(visits);status=send(secure(),'GET','/health')[0];statuses.append(status);reached_count+=len(visits)-before
                rate_pass=429 in statuses and reached_count==statuses.count(200) and all(x in (200,429) for x in statuses)
                time.sleep(.4); recovery=send(secure(),'GET','/health')[0]==200
                # Remove only the owned disposable Unix endpoint: no backend fallback.
                backend.unlink()
                before=len(visits);down_status=send(secure(),'GET','/health')[0]
                fail_closed=down_status==502 and len(visits)==before
            finally:
                proc.terminate()
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=3)
        events=[e for line in (logs/'access.jsonl').read_text().splitlines() if (e:=parse_gateway_line(line)) is not None]
        denials, ids=fresh_denials(events,[]); repeated,_=fresh_denials(events,ids)
        reasons=sorted({e.attributes['reason'] for e in denials})
        advisory_pass=any('sql_injection' in e.attributes.get('web_indicators',[]) for e in events) and 'union%20select' not in (logs/'access.jsonl').read_text()
        audit_pass={'host','route','method','body_size_limit','rate_or_connection_limit'}<=set(reasons) and not repeated
        from .store import Store
        from .unique_audit import UniqueAudit
        store=Store(root/'state.json',root/'audit.jsonl',max_audit_bytes=2000000)
        store.append_audit(denials)
        unique=UniqueAudit(root/'unique.jsonl');first=unique.append(denials);second=unique.append(denials)
        audit_pass=audit_pass and first['added']==len(denials) and second['added']==0
        positives=[r for r in rows if r['expected_status']!=200]; negatives=[r for r in rows if r['expected_status']==200]
        return {'scope':'live_benign_policy_comparison','live_exploits_executed':0,'model_generated_commands_executed':0,'attack_prevention_rate':None,'cases':rows,'fixed_case_policy_prevention_rate':sum(not r['backend_reached'] and r['enforced_status']==r['expected_status'] for r in positives)/len(positives),'benign_false_denial_rate':sum(r['enforced_status']!=200 for r in negatives)/len(negatives),'rate_limit_statuses':statuses,'rate_limit_pass':rate_pass,'quota_recovery':recovery,'backend_unavailable_fail_closed':fail_closed,'advisory_label_without_raw_query':advisory_pass,'tls_certificate_verified':True,'backend_transport':'unix_socket_only_fixture','gateway_denial_reasons':reasons,'audit_integration_fixture_pass':audit_pass,'passed':all(r['pass'] for r in rows) and rate_pass and recovery and audit_pass and fail_closed and advisory_pass}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--report',required=True,type=Path);a=p.parse_args();result=evaluate();a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2));return 0 if result['passed'] else 1

if __name__=='__main__':raise SystemExit(main())
