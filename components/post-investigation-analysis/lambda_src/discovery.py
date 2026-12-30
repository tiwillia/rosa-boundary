"""Process one bounded status page, checkpointing only after successful dispatch."""
import os
import re

import boto3
from botocore.config import Config

import completion
import jobs

CURSOR = '_boundary-analysis/cursor.json'
PAGE_SIZE = 32


def handler(event, context):
    client = completion.ledger()
    config = Config(connect_timeout=3, read_timeout=8, retries={'total_max_attempts': 2})
    s3 = boto3.client('s3', config=config)
    sqs = boto3.client('sqs', config=config)
    bucket, queue = os.environ['AUDIT_BUCKET'], os.environ['JOB_QUEUE_URL']
    after = ''
    if completion.object_exists(s3, bucket, CURSOR):
        after = jobs.document(s3, bucket, CURSOR)['after']
        if not isinstance(after, str) or (after and not after.startswith(jobs.STATUS)):
            raise ValueError('invalid discovery cursor')
    options = {'StartAfter': after} if after else {}
    page = s3.list_objects_v2(Bucket=bucket, Prefix=jobs.STATUS, MaxKeys=PAGE_SIZE, **options)
    checked = sent = skipped = 0
    objects = page.get('Contents', [])
    for entry in objects:
        if context is not None and context.get_remaining_time_in_millis() < 30000:
            return {'checked': checked, 'sent': sent, 'skipped': skipped}
        key = entry['Key']
        match = re.fullmatch(re.escape(jobs.STATUS) + rf'({jobs.SEGMENT})/({jobs.SEGMENT})\.json', key)
        if match:
            try:
                job, _ = jobs.resolve(s3, bucket, *match.groups())
            except jobs.Ineligible:
                skipped += 1
            else:
                if not completion.completed(client, s3, bucket, job):
                    response = sqs.send_message(QueueUrl=queue, MessageBody=jobs.canonical(job).decode())
                    if not response.get('MessageId') or response['ResponseMetadata']['HTTPStatusCode'] != 200:
                        raise RuntimeError('queue did not confirm dispatch')
                    sent += 1
        checked += 1
        # Crash before this write: duplicate. Crash after it: dispatch is durable.
        last = checked == len(objects) and not page['IsTruncated']
        s3.put_object(Bucket=bucket, Key=CURSOR, Body=jobs.canonical({'after': '' if last else key}))
    if not objects and after:
        s3.put_object(Bucket=bucket, Key=CURSOR, Body=jobs.canonical({'after': ''}))
    return {'checked': checked, 'sent': sent, 'skipped': skipped}
