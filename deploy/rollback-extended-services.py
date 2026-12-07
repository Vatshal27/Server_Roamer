#!/usr/bin/env python3
"""Restore an explicitly selected first-install backup, without changing audit files."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ALLOWED_FILES={'/etc/systemd/system/serverroamer-gateway.service','/etc/logrotate.d/serverroamer-gateway','/etc/systemd/system/serverroamer-inventory.service','/etc/systemd/system/serverroamer-inventory.timer'}
ALLOWED_UNITS={'serverroamer-gateway.service','serverroamer-inventory.timer'}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=Path);a=p.parse_args()
    if os.geteuid()!=0:p.error('Run as root')
    b=a.backup.resolve();base=Path('/var/backups/serverroamer')
    if b.parent!=base or not b.name.startswith('extended-services-') or b.stat().st_uid!=0 or b.stat().st_mode&0o077:p.error('Select a private root-owned extended-services backup')
    m=json.loads((b/'extended-services.json').read_text());cfg=Path('/etc/serverroamer/config.json')
    if set(m['files'])-ALLOWED_FILES or set(m['enabled_units'])-ALLOWED_UNITS:p.error('Unexpected manifest entries')
    if hashlib.sha256(cfg.read_bytes()).hexdigest()!=m['installed_config_sha256']:p.error('Configuration changed since installation; manual review required')
    for name,h in m['files'].items():
        path=Path(name)
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest()!=h:p.error('Service file changed; manual review required')
    sys.path.insert(0,'/opt/serverroamer/src');from serverroamer.config import load_config
    original=b/'config.json';load_config(original);info=cfg.stat()
    with tempfile.NamedTemporaryFile('wb',dir=cfg.parent,delete=False) as f:
        tmp=Path(f.name);f.write(original.read_bytes());f.flush();os.fsync(f.fileno())
    try:
        os.chown(tmp,info.st_uid,info.st_gid);os.chmod(tmp,stat.S_IMODE(info.st_mode));os.replace(tmp,cfg)
    finally:tmp.unlink(missing_ok=True)
    subprocess.run(['systemctl','restart','serverroamer.service'],check=True,timeout=30)
    for unit in m['enabled_units']:subprocess.run(['systemctl','disable','--now',unit],check=True,timeout=30)
    if 'serverroamer-inventory.timer' in m['enabled_units']:subprocess.run(['systemctl','stop','serverroamer-inventory.service'],check=True,timeout=30)
    for name in m['files']:Path(name).unlink()
    subprocess.run(['systemctl','daemon-reload'],check=True,timeout=30)
    print('Configuration restored; gateway and inventory additions stopped. Logs, audit files and service users retained.')

if __name__=='__main__':main()
