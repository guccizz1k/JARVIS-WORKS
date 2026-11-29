"""Preserve Wave30 evidence; explicitly register the exact PG17 fixture chain.
New real queue rejection boundary; no scanner weakening or production writes.
"""
import os
import pytest
import psycopg
import test_wave30 as prior
from queue_bridge import ACK, process_review_job
from queue_integrity import BoundQueue, BoundStore, read_bound
from local_queue_store import FixtureStore
from scan_bound import ScanBound, sha
from review_gates import Blocked

# pytest resolves fixture names in the collecting module, not imported modules.
pg = prior.predecessor.pg
queue_db = prior.queue_db
old = prior.predecessor.old

def test_fixture_chain_and_bounded_pdf_preflight(monkeypatch):
    assert pg is prior.predecessor.pg
    assert queue_db is prior.predecessor.queue_db
    original = prior.predecessor.make_batch(2)
    assert sha(original) == 'ff53bf281360ade47cf798e3edd4ca20a69008d095ed0d5e3f29bd830fb97c13'
    for n in (2, 3):
        raw = prior.bounded_batch(n, monkeypatch)
        assert raw == prior.bounded_batch(n, monkeypatch)
        assert sha(raw) != sha(original)
    print('WAVE31_FIXTURE_CHAIN_AND_PDF_PREFLIGHT_PASS', flush=True)

def test_actual_queue_rejection_and_bounded_success(queue_db, tmp_path, monkeypatch):
    root, a, b = queue_db
    official = prior.official
    actual = official.main
    original = prior.predecessor.make_batch(2)
    receipts = []
    def main(*args, consumer):
        def run(scan, mp, cp, version):
            consumer(scan, mp, cp, version)
            # New actual queue rejection; no mock scanner, no parser invocation,
            # no financial posting or committed proposal on a rejected input.
            key = 'tenant/ci-a/' + 'e' * 32
            old.seed(tmp_path, 'ci-a', key, original)
            q = old.queue(a)
            job, created = old.submit(q, 'ci-a', key, original, 'wave31-reject', 'pdf', 'ci-ua')
            assert created
            fd = os.open(tmp_path, os.O_DIRECTORY | os.O_RDONLY)
            try:
                with FixtureStore(fd) as store:
                    bs = BoundStore(store)
                    bq = BoundQueue(q, lambda: psycopg.connect(a), bs)
                    def deny_parse(**kw):
                        pytest.fail('REJECTED_SOURCE_MUST_NOT_PARSE')
                    gate = ScanBound(scan=scan, parser=deny_parse, manifest_pin=mp, cert_pin=cp, version=version, ack=ACK)
                    assert process_review_job(bq, bs, ack=ACK, scan=gate.scan, parser=gate.parse) == 'RETRY_OR_FAILED'
                    assert gate.state == 'FAILED' and bs.binding is None
                    with psycopg.connect(a) as conn:
                        row = conn.execute('SELECT state,last_error_code,result_key,result_sha256,lease_token,lease_until FROM jw_dev.ocr_jobs_v112 WHERE id=%s', (job,)).fetchone()
                        assert row == ('queued','SCAN_REJECTED',None,None,None,None), row
                        with pytest.raises(Blocked, match='QUEUE_RESULT_NOT_COMMITTED'):
                            read_bound(conn.cursor(), store, tenant='ci-a', job_id=job)
                    with psycopg.connect(b) as conn:
                        assert conn.execute('SELECT count(*) FROM jw_dev.ocr_jobs_v112 WHERE id=%s', (job,)).fetchone() == (0,)
                    receipts.append(job)
            finally:
                os.close(fd)
            print('WAVE31_REAL_QUEUE_REJECTION_NO_COMMIT_TENANT_ISOLATION_PASS', flush=True)
        return actual(*args, consumer=run)
    monkeypatch.setattr(official, 'main', main)
    prior.test_original_rejected_and_bounded_actual_queue(queue_db, tmp_path, monkeypatch)
    assert len(receipts) == 1
