import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from serverroamer.trusted_evidence import journal_fingerprints
from serverroamer.response_ledger import ResponseLedger
from serverroamer.response import verify_structured_readback

class ResponseSecurityTests(unittest.TestCase):
    def test_journal_metadata_and_freshness(self):
        row = {'_UID':'0','_EXE':'/usr/sbin/sshd','_SYSTEMD_UNIT':'ssh.service','MESSAGE':'Failed password for test from 8.8.8.8 port 12345 ssh2','__CURSOR':'unique','__REALTIME_TIMESTAMP':'99000000'}
        def check(rows):
            return journal_fingerprints(rows,'8.8.8.8',now=100,window_seconds=60)
        self.assertEqual(len(check([row,row])),1)
        for changes in ({'_UID':'1000'},{'_EXE':'/usr/bin/logger'},{'__REALTIME_TIMESTAMP':'1000000'},{'MESSAGE':'unrelated'}):
            self.assertEqual(check([{**row,**changes}]),[])
    def test_persistent_replay(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'ledger.sqlite3'
            self.assertTrue(ResponseLedger(path).reserve(['a'*64]))
            self.assertFalse(ResponseLedger(path).reserve(['a'*64]))
            self.assertTrue(ResponseLedger(path).reserve(['b'*64]))
    def test_exact_readback(self):
        item=SimpleNamespace(address='8.8.8.8',set_name='temporary_sources_v4')
        data={'nftables':[{'table':{'family':'inet','name':'serverroamer','comment':'Managed by ServerRoamer'}},{'set':{'family':'inet','table':'serverroamer','name':item.set_name,'elem':[{'elem':{'val':item.address,'expires':1000}}]}}]}
        verify_structured_readback(json.dumps(data),[item],[])
        data['nftables'][1]['set']['elem'][0]['elem']['val']='8.8.8.80'
        with self.assertRaises(RuntimeError):
            verify_structured_readback(json.dumps(data),[item],[])
