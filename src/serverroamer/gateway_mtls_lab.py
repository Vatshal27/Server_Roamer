"""Owned loopback two-hop mTLS policy experiment. No external target or exploits."""
from __future__ import annotations
import argparse
import http.client
import json
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from .gateway_config import render
from .gateway_lab import UnixServer
from .prevention_lab import running
from .gateway_events import parse_gateway_line,fresh_denials


def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));return s.getsockname()[1]


@contextmanager
def proxy(nginx,root,config):
    root.mkdir();runtime=root/'run';runtime.mkdir();logs=root/'logs';logs.mkdir()
    conf=root/'nginx.conf';conf.write_text(render(config,runtime=str(runtime),logs=str(logs)))
    args=[nginx,'-e','stderr','-p',str(root),'-c',str(conf)]
    subprocess.run(args+['-t'],check=True,timeout=5,capture_output=True)
    proc=subprocess.Popen(args+['-g','daemon off; master_process off;'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            if proc.poll() is not None:raise RuntimeError('Proxy exited')
            try:
                with socket.create_connection(('127.0.0.1',config['port']),timeout=.1):pass
                break
            except OSError:time.sleep(.05)
        else:raise RuntimeError('Proxy startup timed out')
        yield logs/'access.jsonl'
    finally:
        proc.terminate()
        try:proc.wait(timeout=5)
        except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=3)


def evaluate():
    nginx=shutil.which('nginx');openssl=shutil.which('openssl')
    if not nginx or not openssl:return {'passed':False,'status':'not_tested','reason':'nginx and openssl required'}
    visits=[]
    class Fixture(BaseHTTPRequestHandler):
        def address_string(self):return 'unix'
        def log_message(self,*_):pass
        def do_GET(self):
            visits.append(self.path);self.send_response(200);self.send_header('Content-Length','2');self.end_headers();self.wfile.write(b'OK')
    with tempfile.TemporaryDirectory(prefix='sr-mtls-') as tmp:
        root=Path(tmp);ca=root/'ca.pem';ca_key=root/'ca.key';backend=root/'app.sock'
        def sslcmd(*args):subprocess.run([openssl,*map(str,args)],check=True,timeout=20,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        sslcmd('req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=Disposable ServerRoamer fixture CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout',ca_key,'-out',ca)
        def issue(name,usage,ext):
            key=root/(name+'.key');req=root/(name+'.csr');cert=root/(name+'.pem');extensions=root/(name+'.ext')
            extensions.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage='+usage+'\n'+ext+'\n')
            sslcmd('req','-newkey','rsa:2048','-nodes','-subj','/CN='+name,'-keyout',key,'-out',req)
            sslcmd('x509','-req','-in',req,'-CA',ca,'-CAkey',ca_key,'-CAcreateserial','-days','1','-extfile',extensions,'-out',cert)
            return str(cert),str(key)
        server_cert,server_key=issue('backend.fixture','serverAuth','subjectAltName=DNS:backend.fixture,IP:127.0.0.1')
        client_cert,client_key=issue('gateway.fixture','clientAuth','')
        base={'hosts':['127.0.0.1'],'routes':['/health'],'methods':['GET'],'rate_per_second':20,'burst':10,'tls_certificate':server_cert,'tls_key':server_key}
        back={**base,'port':port(),'backend_socket':str(backend),'client_tls':{'ca':str(ca),'allowed_peers':['127.0.0.1']}}
        front={**base,'port':port(),'backend_tls':{'address':'127.0.0.1','port':back['port'],'server_name':'backend.fixture','ca':str(ca),'certificate':client_cert,'key':client_key}}
        while front['port']==back['port']:front['port']=port()
        context=ssl.create_default_context(cafile=str(ca));authenticated=ssl.create_default_context(cafile=str(ca));authenticated.load_cert_chain(client_cert,client_key)
        def request(p,ctx,source=None):
            client=http.client.HTTPSConnection('127.0.0.1',p,context=ctx,timeout=3,source_address=source)
            try:
                client.request('GET','/health');res=client.getresponse();res.read();return res.status
            except ssl.SSLError:return 'tls_rejected'
            finally:client.close()
        rows=[]
        with running(UnixServer(str(backend),Fixture)):
            with proxy(nginx,root/'backend',back) as blog:
                before=len(visits);status=request(back['port'],context);rows.append({'case':'direct_without_client_certificate','status':status,'backend_reached':len(visits)>before,'pass':status in (400,403,495,496,'tls_rejected') and len(visits)==before})
                before=len(visits);status=request(back['port'],authenticated,('127.0.0.2',0));rows.append({'case':'valid_certificate_wrong_peer','status':status,'backend_reached':len(visits)>before,'pass':status==403 and len(visits)==before})
                with proxy(nginx,root/'frontend',front):
                    before=len(visits);status=request(front['port'],context);rows.append({'case':'approved_gateway_mtls_forwarding','status':status,'backend_reached':len(visits)>before,'pass':status==200 and len(visits)==before+1})
                bad={**front,'backend_tls':{**front['backend_tls'],'server_name':'wrong.fixture'}}
                with proxy(nginx,root/'wrong-identity',bad):
                    before=len(visits);status=request(bad['port'],context);rows.append({'case':'wrong_backend_certificate_identity','status':status,'backend_reached':len(visits)>before,'pass':status==502 and len(visits)==before})
            events=[e for line in blog.read_text().splitlines() if (e:=parse_gateway_line(line)) is not None]
            denials,_=fresh_denials(events,[]);reasons=sorted({e.attributes['reason'] for e in denials})
            audit_ok={'client_certificate_required','gateway_peer_not_allowed'}<=set(reasons)
    return {'scope':'two_hop_loopback_mtls_policy_validation','live_exploits_executed':0,'physical_two_host_deployment_verified':False,'cases':rows,'backend_audit_reasons':reasons,'backend_audit_pass':audit_ok,'passed':all(r['pass'] for r in rows) and audit_ok}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--report',required=True,type=Path);a=p.parse_args();result=evaluate();a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2));return 0 if result['passed'] else 1

if __name__=='__main__':raise SystemExit(main())
