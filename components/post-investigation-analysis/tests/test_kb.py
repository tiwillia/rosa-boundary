"""External KB boundary; no credentials, network, or deployed KB needed."""
import io
import unittest
from unittest.mock import Mock, patch


class KBTests(unittest.TestCase):
    def test_unconfigured_fails_before_transport_creation(self):
        import kb
        with patch.dict('os.environ', {}, clear=True), self.assertRaises(kb.Unconfigured):
            kb.KB.from_env()

    def test_confirmed_missing_is_not_unavailable(self):
        from kb import KB, KBError
        client = KB('https://kb.example/v1', 'us-east-1')
        with patch.object(client, '_send', return_value=(404, b'')):
            self.assertFalse(client.exists('P1', 'a1'))
        for status, body in [(503, b''), (403, b''), (200, b'{}')]:
            with patch.object(client, '_send', return_value=(status, body)), self.assertRaises(KBError):
                client.exists('P1', 'a1')

    def test_scoped_routes_and_retry_key(self):
        from kb import KB, KBError
        client = KB('https://kb.example/v1', 'us-west-2')
        with patch.object(client, '_send', return_value=(201,b'{"id":"s","revision":1}')) as send:
            self.assertEqual(client.publish({'title':'fixed'}, 'evidence', 'key')['revision'], 1)
            self.assertEqual(send.call_args.args, ('POST', '/solutions', {'solution':{'title':'fixed'},'reason':'evidence'}, 'key'))
        with self.assertRaises(KBError):
            client.exists('../another', 'analysis')

    def test_confirmed_analysis_identity(self):
        from kb import KB
        client=KB('https://kb.example/v1','us-east-1')
        with patch.object(client,'_send',return_value=(200,b'{"incidentId":"P1","analysisId":"a1"}')):
            self.assertTrue(client.exists('P1','a1'))
