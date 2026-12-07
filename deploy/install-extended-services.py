#!/usr/bin/env python3
"""First-install transaction for opt-in gateway and separate host inventory.
Requires the installed core to be updated first; never changes SSH policies.
Refuses to replace existing service units. Does not migrate backend listeners.
"""
from __future__ import annotations
import argparse
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT=Path(__file__).resolve().parent
UNIT=Path('/etc/systemd/system')
CONFIG=Path('/etc/serverroamer/config.json')
GATEWAY_DIR=Path('/etc/serverroamer-gateway')
LOG_DIR=Path('/var/log/serverroamer-gateway')
ROTATE=Path('/etc/logrotate.d/serverroamer-gateway')


def run(*args,timeout=30):
    subprocess.run(args,check=True,timeout=timeout)


def atomic_config(raw, original, load_config):
    info=CONFIG.stat()
    with tempfile.NamedTemporaryFile('wb',dir=CONFIG.parent,delete=False) as f:
        tmp=Path(f.name);f.write(raw);f.flush();os.fsync(f.fileno())
    try:
        load_config(tmp)
        os.chown(tmp,info.st_uid,info.st_gid);os.chmod(tmp,stat.S_IMODE(info.st_mode));os.replace(tmp,CONFIG)
    finally:tmp.unlink(missing_ok=True)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--gateway-config',type=Path);p.add_argument('--inventory',action='store_true');p.add_argument('--health-path',default='/health');p.add_argument('--health-host');p.add_argument('--health-ca',type=Path);p.add_argument('--health-client-cert',type=Path);p.add_argument('--health-client-key',type=Path);p.add_argument('--allow-non-loopback',action='store_true');a=p.parse_args()
    if os.geteuid()!=0: p.error('Run as root after validation')
    if not a.gateway_config and not a.inventory: p.error('Choose --gateway-config and/or --inventory')
    if not re.fullmatch(r'/[A-Za-z0-9_./-]*',a.health_path): p.error('Simple health path required')
    sys.path.insert(0,'/opt/serverroamer/src')
    from serverroamer.config import load_config
    from serverroamer.gateway_config import render
    load_config(CONFIG)
    original=CONFIG.read_bytes();raw=json.loads(original)
    files=[];units=[];enable=[];created=[];started=[];updated=False;configured=None
    if a.gateway_config:
        if not all(shutil.which(cmd) for cmd in ('nginx','curl','logrotate')):p.error('nginx, curl and logrotate required')
        with a.gateway_config.open('rb') as stream: data=stream.read(65537)
        if len(data)>65536: p.error('Gateway config too large')
        configured=json.loads(data);nginx=render(configured)
        ip=ipaddress.ip_address(configured.get('listen','127.0.0.1'))
        if not ip.is_loopback and not a.allow_non_loopback:p.error('Non-loopback binding requires explicit approval')
        if not ip.is_loopback and (ip.is_unspecified or ip.is_multicast):p.error('Use a specific unicast listener address')
        backend=configured.get('backend_socket')
        if backend is not None and (Path(backend).is_symlink() or not Path(backend).is_socket()):p.error('Running non-symlink Unix socket backend required; migrate the backend before installation')
        if configured.get('client_tls') and not (a.health_client_cert and a.health_client_key):p.error('Backend ingress health requires an approved local mTLS client certificate and key')
        if bool(a.health_client_cert)!=bool(a.health_client_key):p.error('Health certificate and key must be paired')
        host=a.health_host or configured.get('hosts',['localhost','127.0.0.1'])[0]
        if host not in configured.get('hosts',['localhost','127.0.0.1']):p.error('Health host must be explicitly allowed')
        if configured.get('tls_certificate') and not a.health_ca:p.error('Supply --health-ca for TLS health verification')
        files.extend([(ROOT/'gateway/serverroamer-gateway.service',UNIT/'serverroamer-gateway.service'),(ROOT/'gateway/logrotate.conf',ROTATE)])
        units.append('serverroamer-gateway.service');enable.append('serverroamer-gateway.service')
        if (GATEWAY_DIR/'nginx.conf').exists() or (GATEWAY_DIR/'nginx.conf').is_symlink() or LOG_DIR.exists():p.error('Existing gateway config/log directory; first-install script refuses replacement')
        if GATEWAY_DIR.exists() and (GATEWAY_DIR.is_symlink() or not GATEWAY_DIR.is_dir() or GATEWAY_DIR.stat().st_uid!=0 or GATEWAY_DIR.stat().st_mode&0o022):p.error('Gateway certificate directory must be root-owned and not writable by group/others')
        sources=raw.setdefault('log_sources',[]);source={'type':'gateway_json_access','path':str(LOG_DIR/'access.jsonl'),'enabled':True}
        if any(s.get('path')==source['path'] for s in sources):p.error('Gateway log source already configured')
        sources.append(source)
    if a.inventory:
        for name in ('serverroamer-inventory.service','serverroamer-inventory.timer'):
            files.append((ROOT/'host-inventory'/name,UNIT/name));units.append(name)
        enable.append('serverroamer-inventory.timer')
        raw.setdefault('extended_monitor',{})['host_snapshot']=True
    if any(dest.exists() or dest.is_symlink() for _,dest in files):p.error('Existing unit or logrotate configuration; refusing overwrite')
    run('systemctl','is-active','--quiet','serverroamer.service')
    backup=Path(tempfile.mkdtemp(prefix='extended-services-',dir='/var/backups/serverroamer'))
    shutil.copy2(CONFIG,backup/'config.json')
    new=json.dumps(raw,indent=2).encode()+b'\n'
    # Validate candidate config before any service changes.
    with tempfile.NamedTemporaryFile('wb') as f:
        f.write(new);f.flush();load_config(Path(f.name))
    try:
        if a.gateway_config:
            try:pwd.getpwnam('serverroamer-gateway')
            except KeyError:run('useradd','--system','--user-group','--no-create-home','--shell','/usr/sbin/nologin','serverroamer-gateway')
            run('install','-d','-o','root','-g','serverroamer-gateway','-m','0750',str(GATEWAY_DIR))
            run('install','-d','-o','serverroamer-gateway','-g','serverroamer','-m','2750',str(LOG_DIR))
            run('install','-o','serverroamer-gateway','-g','serverroamer','-m','0640','/dev/null',str(LOG_DIR/'access.jsonl'))
            conf=GATEWAY_DIR/'nginx.conf';conf.write_text(nginx);run('chown','root:serverroamer-gateway',str(conf));conf.chmod(0o640)
            if backend is not None:run('runuser','-u','serverroamer-gateway','--','test','-w',backend)
            if configured.get('backend_tls'):
                for k in ('ca','certificate','key'):run('runuser','-u','serverroamer-gateway','--','test','-r',configured['backend_tls'][k])
            if configured.get('client_tls'):run('runuser','-u','serverroamer-gateway','--','test','-r',configured['client_tls']['ca'])
            if configured.get('tls_certificate'):
                for k in ('tls_certificate','tls_key'):run('runuser','-u','serverroamer-gateway','--','test','-r',configured[k])
        if a.inventory:
            try:pwd.getpwnam('serverroamer-inventory')
            except KeyError:run('useradd','--system','--user-group','--no-create-home','--shell','/usr/sbin/nologin','serverroamer-inventory')
        for src,dst in files:
            created.append(dst);run('install','-m','0644',str(src),str(dst))
        run('systemd-analyze','verify',*(str(UNIT/u) for u in units))
        if a.gateway_config:run('logrotate','--debug',str(ROTATE))
        run('systemctl','daemon-reload')
        if a.gateway_config:
            started.append('serverroamer-gateway.service');run('systemctl','start','serverroamer-gateway.service')
            scheme='https' if configured.get('tls_certificate') else 'http';port=configured.get('port',8443);addr=f'[{ip}]' if ip.version==6 else str(ip)
            curl=['curl','--noproxy','*','--silent','--show-error','--fail','--max-time','5','--resolve',f'{host}:{port}:{addr}','--output','/dev/null']
            if a.health_ca:curl+=['--cacert',str(a.health_ca)]
            if a.health_client_cert:curl+=['--cert',str(a.health_client_cert),'--key',str(a.health_client_key)]
            curl+=[f'{scheme}://{host}:{port}{a.health_path}']
            time.sleep(.5);run(*curl,timeout=10);run('runuser','-u','serverroamer','--','test','-r',str(LOG_DIR/'access.jsonl'))
        atomic_config(new,original,load_config);updated=True
        if a.inventory:
            started.append('serverroamer-inventory.service');run('systemctl','start','serverroamer-inventory.service')
            run('runuser','-u','serverroamer','--','test','-r','/run/serverroamer-inventory/snapshot.json')
        run('systemctl','restart','serverroamer.service')
        time.sleep(2);run('systemctl','is-active','--quiet','serverroamer.service')
        for unit in enable:
            started.append(unit);run('systemctl','enable','--now',unit)
        manifest={'installed_config_sha256':hashlib.sha256(CONFIG.read_bytes()).hexdigest(),
                  'files':{str(dst):hashlib.sha256(dst.read_bytes()).hexdigest() for _,dst in files},'enabled_units':enable}
        (backup/'extended-services.json').write_text(json.dumps(manifest,indent=2)+'\n')
        print('EXTENDED_SERVICES_INSTALLED backup='+str(backup))
        print('Health checks passed; actual coverage, reboot persistence and backend bypass still require operator verification.')
    except BaseException:
        print('Installation failed; restoring original monitor configuration and stopping added services.',file=sys.stderr)
        for unit in reversed(started):subprocess.run(['systemctl','disable','--now',unit],check=False,timeout=30)
        if updated:
            atomic_config(original,original,load_config)
            subprocess.run(['systemctl','restart','serverroamer.service'],check=False,timeout=30)
        for dst in reversed(created):dst.unlink(missing_ok=True)
        subprocess.run(['systemctl','daemon-reload'],check=False,timeout=30)
        print('Backup: '+str(backup)+'; newly created users and gateway logs/config directory retained for inspection.',file=sys.stderr)
        raise

if __name__=='__main__':main()
