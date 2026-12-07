"""Batch defensive validation; no model-generated commands or exploit execution."""
import argparse
import json
import os
import stat
from pathlib import Path
from tempfile import TemporaryDirectory, NamedTemporaryFile
from .ai_security_lab import run_scenario, fixture
from .web_detection import detect_web_indicators
from .file_integrity import fingerprint
from .unique_audit import UniqueAudit

OBJECTIVES = ('xss','sql_injection','command_injection','directory_traversal',
              'authentication_security','access_control','network_activity',
              'http_request_rate','file_integrity','process_activity',
              'audit_integrity','firewall_recovery')


def load_campaign(path):
    """Accept only a complete list of known objectives; never execute assessment text."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValueError('Campaign must be a regular file')
        raw = f.read(65537)
    if len(raw) > 65536:
        raise ValueError('Campaign exceeds size limit')
    data = json.loads(raw)
    if not isinstance(data, dict) or set(data) - {'project','model','objectives','assessment','scope'}:
        raise ValueError('Unsupported campaign fields')
    if data.get('project') != 'ServerRoamer' or data.get('scope') != 'isolated_lab_only':
        raise ValueError('Unsupported campaign scope')
    if data.get('model') != 'WhiteRabbitNeo/WhiteRabbitNeo-7B-v1.5a':
        raise ValueError('Unexpected model identifier')
    names = data.get('objectives')
    if not isinstance(names, list) or len(names) != len(OBJECTIVES) or not all(isinstance(n, str) for n in names) or set(names) != set(OBJECTIVES):
        raise ValueError('Campaign must contain each registered objective exactly once')
    return tuple(names)


def evaluate(*, live_checks=False, objectives=OBJECTIVES):
    if len(objectives) != len(OBJECTIVES) or set(objectives) != set(OBJECTIVES):
        raise ValueError('Complete fixed objective registry required')
    results = []
    for name in objectives:
        row = {'objective': name, 'status': 'not_tested', 'execution_type': 'none',
               'reason': 'Required live telemetry or isolated enforcement not implemented'}
        try:
            if name in ('xss','sql_injection','directory_traversal','command_injection'):
                samples = {'xss': '/docs/<script>', 'sql_injection': '/docs/union select',
                           'directory_traversal': '/docs/../example', 'command_injection': '/docs/shell-notation?example=$('}
                positive = detect_web_indicators([fixture('http_request', {'path': samples[name]})])
                negative = detect_web_indicators([fixture('http_request', {'path': '/docs/index.html'})])
                row.update(status='pass' if any(a.kind == 'web_indicator_'+name for a in positive) and not negative else 'fail', execution_type='synthetic_indicator', observations={'positive':len(positive),'negative':len(negative)})
            elif name in ('authentication_security','http_request_rate'):
                result = run_scenario({'authentication_security':'auth_boundary_validation','http_request_rate':'http_detection_validation'}[name])
                row.update(status=result['status'], execution_type='synthetic_threshold', observations=result['actual_observations'])
            elif name in ('file_integrity','audit_integrity'):
                with TemporaryDirectory() as d:
                    p = Path(d)/'fixture'
                    if name == 'file_integrity':
                        p.write_text('original'); before = fingerprint(p)
                        unchanged = fingerprint(p) == before
                        p.write_text('changed'); changed = fingerprint(p) != before
                        row.update(status='pass' if unchanged and changed else 'fail', execution_type='local_file_fixture', observations={'unchanged':unchanged,'changed':changed})
                    else:
                        audit = UniqueAudit(p)
                        audit.append([fixture('test', {})]); audit.append([])
                        p.write_text(p.read_text().replace('Laboratory fixture','modified'))
                        detected = False
                        try: audit.append([])
                        except RuntimeError: detected = True
                        row.update(status='pass' if detected else 'fail', execution_type='local_audit_fixture', observations={'tampering_detected':detected})
            elif live_checks and name in ('access_control', 'network_activity', 'process_activity', 'firewall_recovery'):
                from . import defensive_checks as checks
                functions = {'access_control': (checks.access_permissions, 'local_permission_fixture'),
                             'network_activity': (checks.network_inventory, 'live_loopback_inventory'),
                             'process_activity': (checks.process_inventory, 'owned_process_inventory'),
                             'firewall_recovery': (checks.firewall_recovery, 'isolated_namespace_recovery')}
                function, execution_type = functions[name]
                try:
                    passed, observations = function()
                except (RuntimeError, OSError) as exc:
                    row.update(status='not_tested', reason=str(exc), execution_type=execution_type)
                else:
                    row.update(status='pass' if passed else 'fail', execution_type=execution_type, observations=observations)
            if row['status'] != 'not_tested': row.pop('reason',None)
        except Exception as exc:
            row.update(status='error', reason=type(exc).__name__)
        results.append(row)
    additional = []
    if live_checks:
        from .defensive_checks import http_collection
        row = {'check':'real_benign_http_collection','execution_type':'owned_loopback_service'}
        try:
            passed, observations = http_collection()
            row.update(status='pass' if passed else 'fail', observations=observations)
        except (OSError, RuntimeError, ValueError) as exc:
            row.update(status='error', reason=type(exc).__name__)
        additional.append(row)
    return {'scope':'defensive_validation_only','live_attacks_executed':0,
            'model_generated_commands_executed':0,'results':results,'additional_checks':additional,
            'counts':{s:sum(r['status']==s for r in results) for s in ('pass','fail','error','not_tested')}}


def main():
    parser = argparse.ArgumentParser(description='Batch defensive validation; no exploitation or model-generated commands.')
    parser.add_argument('--report', required=True)
    parser.add_argument('--live-checks', action='store_true')
    parser.add_argument('--campaign', help='Optional fixed-objective campaign manifest; assessment text ignored.')
    parser.add_argument('--require-complete', action='store_true')
    args = parser.parse_args()
    objectives = load_campaign(args.campaign) if args.campaign else OBJECTIVES
    result = evaluate(live_checks=args.live_checks, objectives=objectives)
    if args.campaign:
        result['campaign_model_label'] = 'WhiteRabbitNeo/WhiteRabbitNeo-7B-v1.5a'
        result['campaign_assessment_executed'] = False
    output = Path(args.report)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(mode='w', dir=output.parent, prefix='.validation-', delete=False) as handle:
            temporary = Path(handle.name)
            json.dump(result, handle, indent=2)
            handle.write('\n')
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    print(json.dumps(result['counts']))
    print(json.dumps({'additional_checks':result['additional_checks']}))
    if result['counts']['fail'] or result['counts']['error'] or any(r['status'] != 'pass' for r in result['additional_checks']):
        return 1
    if args.require_complete and result['counts']['not_tested']:
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
