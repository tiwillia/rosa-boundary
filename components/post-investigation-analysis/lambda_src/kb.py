"""SigV4 client for an independently deployed Boundary KB HTTP API."""
import http.client
import json
import os
import re
from urllib.parse import urlencode, urlsplit

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest


class KBError(RuntimeError):
    pass


class Unconfigured(KBError):
    pass


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', value):
        raise KBError('invalid KB identifier')
    return value


class KB:
    def __init__(self, url, region):
        self.url = urlsplit(url.rstrip('/'))
        if (self.url.scheme != 'https' or not self.url.hostname or self.url.username is not None
                or self.url.password is not None or self.url.query or self.url.fragment or not region):
            raise Unconfigured('HTTPS KB URL and signing region required')
        self.region = region

    @classmethod
    def from_env(cls):
        return cls(os.environ.get('KB_URL', ''), os.environ.get('KB_REGION', ''))

    def _send(self, method, route, payload=None, key=None):
        path = self.url.path + route
        data = json.dumps(payload, separators=(',', ':'), sort_keys=True).encode() if payload is not None else None
        headers = {'Accept': 'application/json'}
        if data is not None:
            headers['Content-Type'] = 'application/json'
        if key:
            headers['Idempotency-Key'] = key
        credentials = boto3.Session().get_credentials()
        if credentials is None:
            raise KBError('KB workload credentials unavailable')
        req = AWSRequest(method=method, url=f'https://{self.url.netloc}{path}', data=data, headers=headers)
        SigV4Auth(credentials.get_frozen_credentials(), 'execute-api', self.region).add_auth(req)
        conn = http.client.HTTPSConnection(self.url.hostname, self.url.port, timeout=10)
        try:
            conn.request(method, path, body=data, headers=dict(req.headers))
            response = conn.getresponse()
            body = response.read(1048577)
            if len(body) > 1048576:
                raise KBError('oversized KB response')
            return response.status, body
        finally:
            conn.close()

    @staticmethod
    def _object(response):
        status, body = response
        if status not in (200, 201):
            raise KBError(f'KB returned HTTP {status}')
        obj = json.loads(body)
        if not isinstance(obj, dict):
            raise KBError('invalid KB response')
        return obj

    def exists(self, incident_id, analysis_id):
        result = self._send('GET', f'/incidents/{identifier(incident_id)}/analyses/{identifier(analysis_id)}')
        if result[0] == 404:
            return False
        obj = self._object(result)
        if obj.get('incidentId') != incident_id or obj.get('analysisId') != analysis_id:
            raise KBError('KB returned a different analysis')
        return True

    def search(self, q):
        data = self._object(self._send('GET', '/solutions?' + urlencode({'q': q[:512], 'limit': 5})))
        if not isinstance(data.get('items'), list):
            raise KBError('invalid KB search result')
        return data['items'][:5]

    def get_solution(self, solution_id):
        obj = self._object(self._send('GET', '/solutions/' + identifier(solution_id)))
        if obj.get('id') != solution_id:
            raise KBError('KB returned a different solution')
        return obj

    def publish(self, solution, reason, key):
        return self._object(self._send('POST', '/solutions', {'solution': solution, 'reason': reason}, key))

    def record(self, incident_id, analysis, key):
        obj = self._object(self._send('POST', f'/incidents/{identifier(incident_id)}/analyses', analysis, key))
        if obj.get('incidentId') != incident_id or obj.get('analysisId') != analysis['analysisId']:
            raise KBError('KB did not confirm the submitted analysis')
        return obj
