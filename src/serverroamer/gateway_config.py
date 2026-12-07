"""Generate a restricted Nginx reverse proxy from explicit local policy.

No arbitrary Nginx directives or client-selected upstreams. Supports an owned Unix socket or an explicitly configured private mTLS upstream. Alternate backend listeners must be disabled by the operator.
"""
from __future__ import annotations
import argparse
import ipaddress
import json
import re
from pathlib import Path

_PATH = re.compile(r'/[A-Za-z0-9_./-]+\Z')
_ROUTE = re.compile(r'/[A-Za-z0-9_./-]*\Z')
_METHODS = {'GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS'}
_PRIVATE_NETWORKS = tuple(ipaddress.ip_network(v) for v in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','127.0.0.0/8','fc00::/7','::1/128'))


def _address(value):
    if not isinstance(value,str) or not re.fullmatch(r'[0-9a-fA-F:.]+',value):
        raise ValueError('Explicit IP without a scope identifier required')
    address=ipaddress.ip_address(value)
    if address.is_unspecified or address.is_multicast:
        raise ValueError('Specific unicast listener or backend address required')
    return address


def _private(value):
    address=_address(value)
    if not any(address.version==n.version and address in n for n in _PRIVATE_NETWORKS):
        raise ValueError('Explicit private or loopback IP required for backend transport')
    return address


def _host(value):
    if not isinstance(value,str) or len(value)>253 or not re.fullmatch(r'[a-z0-9]+(?:[a-z0-9.-]*[a-z0-9])?',value) or '..' in value:
        raise ValueError('Explicit lowercase DNS name or IPv4 host required')
    return value


def _path(value):
    if not isinstance(value, str) or not _PATH.fullmatch(value) or '//' in value or any(x in ('.','..') for x in value.split('/')):
        raise ValueError('Absolute simple path required')
    return value


def _integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError('Integer outside policy bounds')
    return value


def render(config, *, runtime='/run/serverroamer-gateway', logs='/var/log/serverroamer-gateway'):
    if not isinstance(config, dict) or set(config) - {'listen','port','backend_socket','routes','methods','rate_per_second','burst','connections_per_client','max_body_bytes','tls_certificate','tls_key','hosts','request_headers','route_methods','backend_tls','client_tls'}:
        raise ValueError('Unknown gateway configuration field')
    address = _address(config.get('listen','127.0.0.1'))
    port = _integer(config.get('port',8443),1024,65535)
    if ('backend_socket' in config) == ('backend_tls' in config):
        raise ValueError('Choose exactly one owned Unix socket or private mTLS backend')
    upstream_ssl=''
    scheme='http'
    if 'backend_socket' in config:
        backend=_path(config['backend_socket'])
        if not backend.endswith('.sock'):raise ValueError('Unix socket required')
        backend_endpoint='unix:'+backend
    else:
        upstream=config['backend_tls']
        if not isinstance(upstream,dict) or set(upstream)!={'address','port','server_name','ca','certificate','key'}:
            raise ValueError('Explicit private backend address, port, identity, CA and client certificate required')
        addr=_private(upstream['address']);backend_port=_integer(upstream['port'],1024,65535)
        identity=_host(upstream['server_name'])
        if addr==address and backend_port==port:raise ValueError('Gateway cannot forward to itself')
        backend_endpoint=(f'[{addr}]' if addr.version==6 else str(addr))+f':{backend_port}'
        upstream_ssl=f'''proxy_ssl_verify on;
        proxy_ssl_verify_depth 2;
        proxy_ssl_server_name on;
        proxy_ssl_name {identity};
        proxy_ssl_protocols TLSv1.2 TLSv1.3;
        proxy_ssl_trusted_certificate {_path(upstream['ca'])};
        proxy_ssl_certificate {_path(upstream['certificate'])};
        proxy_ssl_certificate_key {_path(upstream['key'])};'''
        scheme='https'
    runtime, logs = _path(runtime), _path(logs)
    cert, key = config.get('tls_certificate'), config.get('tls_key')
    if bool(cert) != bool(key) or (not address.is_loopback and not cert):
        raise ValueError('TLS required for non-loopback listeners; certificate and key must be paired')
    ssl = '' if not cert else f' ssl_certificate {_path(cert)}; ssl_certificate_key {_path(key)}; ssl_protocols TLSv1.2 TLSv1.3; ssl_session_tickets off;'
    client_tls=config.get('client_tls')
    peers=''
    mtls_required=0
    if client_tls is not None:
        if not cert or 'backend_socket' not in config or not isinstance(client_tls,dict) or set(client_tls)!={'ca','allowed_peers'}:
            raise ValueError('Backend ingress mTLS requires TLS, Unix upstream and explicit client CA/peers')
        _private(str(address))
        peer_list=client_tls['allowed_peers']
        if not isinstance(peer_list,list) or not 1<=len(peer_list)<=16 or any(not isinstance(ip,str) for ip in peer_list) or len(set(peer_list))!=len(peer_list):raise ValueError('Explicit gateway peer IPs required')
        peers=' '.join(f'allow {_private(ip)};' for ip in peer_list)+' deny all;'
        ssl+=f' ssl_client_certificate {_path(client_tls["ca"])}; ssl_verify_client on; ssl_verify_depth 2;'
        mtls_required=1
    methods = config.get('methods',['GET','HEAD'])
    if not isinstance(methods,list) or not methods or any(not isinstance(m,str) or m not in _METHODS for m in methods) or len(set(methods)) != len(methods):
        raise ValueError('Explicit supported HTTP methods required')
    routes = config.get('routes',['/'])
    if not isinstance(routes,list) or not 1 <= len(routes) <= 64 or any(not isinstance(r,str) or not _ROUTE.fullmatch(r) or '//' in r or any(x in ('.','..') for x in r.split('/')) for r in routes) or len(set(routes)) != len(routes):
        raise ValueError('Explicit exact routes or trailing-slash prefixes required')
    hosts = config.get('hosts',['localhost','127.0.0.1'])
    if not isinstance(hosts,list) or not 1 <= len(hosts) <= 16 or any(not isinstance(h,str) or len(h)>253 or not re.fullmatch(r'[a-z0-9]+(?:[a-z0-9.-]*[a-z0-9])?',h) or '..' in h for h in hosts) or len(set(hosts)) != len(hosts):
        raise ValueError('Explicit lowercase DNS names or IPv4 hosts required')
    headers = config.get('request_headers',['Accept','Accept-Language','Content-Type','Content-Encoding','Cookie','Authorization','Origin','Referer','If-None-Match','If-Modified-Since','Range','X-CSRF-Token','X-Requested-With'])
    allowed_headers={'accept','accept-language','content-type','content-encoding','cookie','authorization','origin','referer','if-none-match','if-modified-since','range','if-match','if-unmodified-since','x-csrf-token','x-xsrf-token','x-requested-with','idempotency-key'}
    if not isinstance(headers,list) or any(not isinstance(h,str) or h.lower() not in allowed_headers for h in headers) or len({h.lower() for h in headers})!=len(headers):
        raise ValueError('Request headers must be from the supported explicit allowlist')
    header_lines='\n    '.join(f'proxy_set_header {h} $http_{h.lower().replace("-","_")};' for h in headers)
    rate = _integer(config.get('rate_per_second',10),1,1000)
    burst = _integer(config.get('burst',20),1,1000)
    connections = _integer(config.get('connections_per_client',10),1,100)
    body = _integer(config.get('max_body_bytes',1048576),1,10485760)
    route_methods=config.get('route_methods',{})
    if not isinstance(route_methods,dict) or any(r not in routes or not isinstance(ms,list) or not ms or any(not isinstance(m,str) or m not in methods for m in ms) or len(set(ms))!=len(ms) for r,ms in route_methods.items()):
        raise ValueError('Per-route methods must be a subset of the global method policy')
    locations = []
    for i, route in enumerate(routes):
        # '/' is exact. Other trailing slash routes are explicit prefixes.
        modifier = '^~' if route != '/' and route.endswith('/') else '='
        locations.append(f'''location {modifier} {route} {{
          set $sr_route r{i};
          if ($request_method !~ ^({"|".join(route_methods.get(route,methods))})$) {{ set $sr_reason method; return 405; }}
          limit_req zone=sr_rate burst={burst} nodelay;
          limit_conn sr_conn {connections};
          proxy_pass {scheme}://sr_backend;
        }}''')
    listener = f'[{address}]' if address.version == 6 else str(address)
    return f'''worker_processes 1;
pid {runtime}/nginx.pid;
error_log stderr crit;
events {{ worker_connections 256; }}
http {{
    server_tokens off;
    log_format sr escape=json '{{"id":"$request_id","time":"$msec","peer":"$remote_addr","method":"$request_method","route":"$sr_route","status":"$status","upstream":"$upstream_status","rate":"$limit_req_status","connection":"$limit_conn_status","reason":"$sr_reason","indicators":"$sr_xss$sr_sql$sr_command$sr_traversal","mtls_required":"{mtls_required}","mtls":"$sr_mtls"}}';
    access_log {logs}/access.jsonl sr;
    client_body_temp_path {runtime}/body;
    proxy_temp_path {runtime}/proxy;
    fastcgi_temp_path {runtime}/fastcgi;
    uwsgi_temp_path {runtime}/uwsgi;
    scgi_temp_path {runtime}/scgi;
    limit_req_zone $binary_remote_addr zone=sr_rate:1m rate={rate}r/s;
    limit_conn_zone $binary_remote_addr zone=sr_conn:1m;
    limit_req_status 429;
    limit_conn_status 429;
    client_header_timeout 10s;
    client_body_timeout 10s;
    send_timeout 10s;
    keepalive_timeout 10s;
    client_max_body_size {body};
    client_header_buffer_size 1k;
    large_client_header_buffers 2 8k;
    proxy_connect_timeout 2s;
    proxy_send_timeout 10s;
    proxy_read_timeout 10s;
    proxy_request_buffering on;
    proxy_buffering on;
    proxy_max_temp_file_size 16m;
    proxy_next_upstream off;
    proxy_ignore_headers X-Accel-Redirect X-Accel-Buffering X-Accel-Limit-Rate;
    add_header X-Content-Type-Options nosniff always;
    proxy_http_version 1.1;
    proxy_pass_request_headers off;
    {header_lines}
    proxy_set_header Host $host;
    proxy_set_header Connection "";
    proxy_set_header Upgrade "";
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-Port $server_port;
    proxy_set_header Forwarded "";
    proxy_set_header Proxy "";
    {upstream_ssl}
    upstream sr_backend {{ server {backend_endpoint}; }}
    map $ssl_client_verify $sr_mtls {{ default unknown; SUCCESS ok; NONE none; "~^FAILED" failed; }}
    # Advisory, intentionally narrow labels. Never retain the raw target in this log.
    map $request_uri $sr_xss {{ default 0; "~*(<|%3c)(%20|[+])*script" 1; }}
    map $request_uri $sr_sql {{ default 0; "~*union(%20|[+])+(all(%20|[+])+)?select" 1; }}
    map $request_uri $sr_command {{ default 0; "~*(%24|[$])(%28|[(])" 1; }}
    map $request_uri $sr_traversal {{ default 0; "~*(/|%2f)([.]|%2e)([.]|%2e)(/|%2f|[?]|$)" 1; }}
    map $host $sr_host_ok {{
        default 0;
        {" ".join(h + " 1;" for h in hosts)}
    }}
    map $request_uri $sr_target_ok {{
        default 0;
        "~^/[A-Za-z0-9_./~-]*(?:[?].*)?$" 1;
    }}
    map $request_uri $sr_ambiguous {{
        default 0;
        "~^[^?]*(//|/[.][.]?(/|[?]|$))" 1;
    }}
    server {{
        listen {listener}:{port}{' ssl' if cert else ''};
        server_name {" ".join(hosts)};
        {ssl}
        {peers}
        set $sr_route none;
        set $sr_reason none;
        if ($sr_host_ok = 0) {{ set $sr_reason host; return 421; }}
        if ($sr_target_ok = 0) {{ set $sr_reason target; return 400; }}
        if ($sr_ambiguous = 1) {{ set $sr_reason target; return 400; }}
        if ($request_method !~ ^({'|'.join(methods)})$) {{ set $sr_reason method; return 405; }}
        {chr(10).join(locations)}
        location / {{ set $sr_reason route; return 403; }}
    }}
}}
'''


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--config',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    p.add_argument('--runtime',default='/run/serverroamer-gateway')
    p.add_argument('--logs',default='/var/log/serverroamer-gateway')
    a=p.parse_args()
    if a.config.stat().st_size > 65536:
        raise ValueError('Gateway config too large')
    a.output.write_text(render(json.loads(a.config.read_text()),runtime=a.runtime,logs=a.logs))

if __name__=='__main__':
    main()
