"""Parse bounded gateway telemetry. Never a source of SSH enforcement evidence."""
from __future__ import annotations
import ipaddress
import json
import re
from datetime import datetime, timezone
from .models import SecurityEvent


def parse_gateway_line(line):
    if len(line) > 2048:
        return None
    try:
        row=json.loads(line)
        if not isinstance(row,dict) or set(row) != {'id','time','peer','method','route','status','upstream','rate','connection','reason','indicators','mtls_required','mtls'} or any(not isinstance(v,str) for v in row.values()):
            return None
        if not re.fullmatch(r'[a-f0-9]{32}',row['id']) or not re.fullmatch(r'[A-Z]{1,12}',row['method']) or not re.fullmatch(r'(none|r[0-9]{1,2})?',row['route']):
            return None
        timestamp=datetime.fromtimestamp(float(row['time']),timezone.utc)
        age=(datetime.now(timezone.utc)-timestamp).total_seconds()
        if not -300 <= age <= 86400:
            return None
        peer=str(ipaddress.ip_address(row['peer']))
        status=int(row['status'])
        if not 100 <= status <= 599:
            return None
        if row['reason'] not in ('','none','target','method','route','host') or row['rate'] not in ('','-','PASSED','REJECTED','DELAYED') or row['connection'] not in ('','-','PASSED','REJECTED'):
            return None
        if row['upstream'] not in ('','-') and not re.fullmatch(r'[1-5][0-9]{2}',row['upstream']):
            return None
        if row['mtls_required'] not in ('0','1') or row['mtls'] not in ('unknown','ok','none','failed'):
            return None
        reason=None
        if row['upstream'] in ('','-'):
            if row['mtls_required']=='1' and row['mtls']!='ok' and status in (400,495,496):
                reason='client_certificate_required'
            elif row['mtls_required']=='1' and row['mtls']=='ok' and status==403 and row['reason']=='none':
                reason='gateway_peer_not_allowed'
            elif row['reason'] not in ('','none') and status == {'target':400,'method':405,'route':403,'host':421}[row['reason']]:
                reason=row['reason']
            elif status == 429 and ('REJECTED' in (row['rate'],row['connection'])):
                reason='rate_or_connection_limit'
            elif status == 413:
                reason='body_size_limit'
        if not re.fullmatch(r'[01]{4}',row['indicators']):
            return None
        attrs={'web_indicators':[name for name,flag in zip(('xss','sql_injection','command_injection','directory_traversal'),row['indicators']) if flag=='1'],'peer_ip':peer,'method':row['method'],'path':'/gateway/'+(row['route'] or 'none'),'status':status,'fingerprint':row['id']}
        if reason:
            attrs['gateway_policy_denial']=reason
        return SecurityEvent(timestamp.isoformat(),'gateway_access','http_request','info','HTTP gateway metadata observed.',attrs)
    except (ValueError,TypeError,OverflowError,OSError,KeyError,RecursionError):
        return None


def fresh_denials(events, previous):
    """Bounded recent IDs, best effort; does not certify completeness."""
    old = [v for v in previous if isinstance(v,str) and re.fullmatch(r'[a-f0-9]{32}',v)] if isinstance(previous,list) else []
    seen=set(old)
    new=[]
    for e in events:
        reason=e.attributes.get('gateway_policy_denial')
        key=e.attributes.get('fingerprint')
        if e.source!='gateway_access' or not reason or key in seen:
            continue
        seen.add(key); old.append(key)
        new.append(SecurityEvent(e.timestamp,'gateway.policy','gateway_request_denied','warning','Gateway recorded a policy rejection before upstream forwarding.',{'peer_ip':e.attributes['peer_ip'],'reason':reason,'status':e.attributes['status'],'fingerprint':key}))
    return new,old[-4096:]
