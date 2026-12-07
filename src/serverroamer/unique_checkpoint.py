"""Verify the unique audit chain; optional comparison with an externally saved head."""
from __future__ import annotations
import argparse
import fcntl
import json
import os
import stat
from pathlib import Path
from .unique_audit import GENESIS,digest,event_key


def verify(path,expected_count=None,expected_head=None):
    if (expected_count is None)!=(expected_head is None) or (expected_count is not None and (type(expected_count) is not int or expected_count<0)):
        raise ValueError('Provide checkpoint count and head together')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        info=os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=os.geteuid() or info.st_mode&0o077:
            raise PermissionError('Unsafe unique audit file')
        fcntl.flock(fd,fcntl.LOCK_SH)
        head=GENESIS;count=0;seen=set();prior=GENESIS if expected_count==0 else None
        while line:=f.readline(1_048_577):
            if len(line)>1_048_576 or not line.endswith(b'\n'):raise ValueError('Oversized or incomplete record')
            record=json.loads(line);integrity=record.pop('integrity');count+=1
            current=digest({'sequence':count,'previous':head,'record':record})
            if integrity!={'sequence':count,'previous':head,'hash':current}:raise ValueError('Unique audit chain mismatch')
            key=event_key(record)
            if key in seen:raise ValueError('Duplicate unique audit entry')
            seen.add(key);head=current
            if count==expected_count:prior=head
        if expected_count is not None and (count<expected_count or prior!=expected_head):raise ValueError('External checkpoint mismatch')
        return {'valid':True,'records':count,'head':head,'external_checkpoint_verified':expected_count is not None}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--file',required=True,type=Path);p.add_argument('--expected-count',type=int);p.add_argument('--expected-head');a=p.parse_args();print(json.dumps(verify(a.file,a.expected_count,a.expected_head),indent=2))

if __name__=='__main__':main()
