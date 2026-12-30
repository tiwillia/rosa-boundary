"""Mode-specific completion lookup. A negative lookup is not an I/O failure."""
import os

import jobs


def report_only():
    value = os.environ.get('REPORT_ONLY', 'true').strip().lower()
    if value not in ('true', 'false'):
        raise ValueError('invalid REPORT_ONLY')
    return value == 'true'


def ledger():
    if report_only():
        return None
    from kb import KB
    client = KB.from_env()
    if client is None:
        raise RuntimeError('external KB required')
    return client


def object_exists(s3, bucket, key):
    # With prefix-conditioned ListBucket grants, an absent GET/HEAD can be a
    # 403 rather than a 404. List the exact key instead; never swallow denial.
    response = s3.list_objects_v2(Bucket=bucket, Prefix=key, MaxKeys=1)
    return any(obj['Key'] == key for obj in response.get('Contents', []))


def completed(client, s3, bucket, job):
    if client is not None:
        result = client.exists(job['incidentId'], job['analysisId'])
        if type(result) is not bool:
            raise RuntimeError('invalid KB lookup response')
        return result
    key = f"_boundary-analysis/reports/{job['analysisId']}.json"
    if not object_exists(s3, bucket, key):
        return False
    # Never acknowledge a misplaced/incomplete result just because a key exists.
    report = jobs.document(s3, bucket, key, 1 << 20)
    jobs.fields(report, analysisId=job['analysisId'], investigationId=job['investigationId'],
                pagerDutyRef='https://api.pagerduty.com/incidents/' + job['incidentId'],
                conclusion='no_confirmed_match')
    return True
