"""Read-only host metadata sampler for a separate least-privilege systemd unit.
No command lines, environment variables, packet contents or process actions.
"""
from __future__ import annotations
import argparse
import json
import os
import stat
import time
from pathlib import Path
from tempfile import NamedTemporaryFile

SNAPSHOT=Path('/run/serverroamer-inventory/snapshot.json')


def sample(config):
    from .extended_monitor import inspect_processes, inspect_network
    policy=config.extended_monitor
    pa,ps=inspect_processes(policy.process_names) if policy.process_names else ([],{})
    na,ns=inspect_network(policy.tcp_connection_limit) if policy.tcp_connection_limit else ([],{})
    return {'version':1,'time':time.time(),'names':list(policy.process_names),'limit':policy.tcp_connection_limit,
            'processes':ps,'network':ns,'matches':sorted({a.attributes['process_name'] for a in pa if a.kind=='watched_process_observed'})}


def read_snapshot(policy, path=SNAPSHOT):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_mode & 0o037 or st.st_size>16384:
            raise ValueError('Unsafe inventory snapshot')
        raw=f.read(16385)
    row=json.loads(raw)
    if not isinstance(row,dict) or set(row)!={'version','time','names','limit','processes','network','matches'} or type(row['version']) is not int or row['version']!=1:
        raise ValueError('Invalid inventory snapshot')
    if type(row['time']) not in (int,float) or not -5 <= time.time()-row['time'] <= 90 or row['names']!=list(policy.process_names) or row['limit']!=policy.tcp_connection_limit:
        raise ValueError('Stale or mismatched inventory snapshot')
    if not isinstance(row['matches'],list) or len(row['matches'])>32 or any(not isinstance(n,str) or n not in policy.process_names for n in row['matches']):
        raise ValueError('Invalid inventory matches')
    ps,ns=row['processes'],row['network']
    if policy.process_names:
        if not isinstance(ps,dict) or set(ps)!={'inspected','inaccessible','truncated','coverage_verified'} or any(type(ps[k]) is not int or not 0<=ps[k]<=4096 for k in ('inspected','inaccessible')) or type(ps['truncated']) is not bool or ps['coverage_verified'] is not False:
            raise ValueError('Invalid process summary')
    elif ps!={}: raise ValueError('Unexpected process summary')
    if policy.tcp_connection_limit:
        if not isinstance(ns,dict) or ns.get('coverage_verified') is not False or ns.get('status') not in ('ok','unavailable'):
            raise ValueError('Invalid TCP summary')
        if ns['status']=='ok' and (set(ns)!={'status','established_tcp','coverage_verified'} or type(ns['established_tcp']) is not int or not 0<=ns['established_tcp']<=20000):
            raise ValueError('Invalid TCP count')
        if ns['status']=='unavailable' and set(ns)!={'status','coverage_verified'}: raise ValueError('Unexpected TCP fields')
    elif ns!={}: raise ValueError('Unexpected TCP summary')
    return row


def main():
    from .config import load_config
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--config',type=Path,required=True);p.add_argument('--output',type=Path,default=SNAPSHOT);a=p.parse_args()
    row=sample(load_config(a.config))
    with NamedTemporaryFile('w',dir=a.output.parent,delete=False) as f:
        tmp=Path(f.name);os.fchmod(f.fileno(),0o640);json.dump(row,f,allow_nan=False);f.flush();os.fsync(f.fileno())
    try:os.replace(tmp,a.output)
    finally:tmp.unlink(missing_ok=True)

if __name__=='__main__':main()
