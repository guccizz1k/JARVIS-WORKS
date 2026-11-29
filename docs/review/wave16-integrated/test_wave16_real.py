"""New Wave16 integration only: actual PG17 and authenticated API, synthetic trust."""
import os,copy,json
from datetime import datetime,timezone,timedelta
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import pytest,psycopg
from fastapi.testclient import TestClient
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import test_wave15_real as prior
from scripts import ci_v90_postgres_browser as fixture
from app import naruv_draft_review as drafts,naruv_native_write_review as write,naruv_native_file_preview as preview,pg_v90_integrated_entry as v90
import adjustment_api as api
import trusted_index as idx
import independent_receipts as ev
import evidence_artifacts as artifacts
import deployment_inventory as inventory
from release_evidence import REQUIRED
from review_gates import Blocked

pg=prior.pg
paid=prior.paid
receipt=prior.receipt
adjustment=prior.adjustment
reviewer=prior.reviewer
signed=prior.signed
committed=prior.committed
RID=prior.RID

def put(path,data):
    path.write_bytes(data);path.chmod(0o600)

def test_actual_pg17_signed_index_http(committed,tmp_path,monkeypatch):
    from scripts.naruv_native_write_review_ci import NativeWrite
    r=prior.prior.read(fixture.TRADE_DSN,committed,rid=RID)
    assert r==committed
    tmp_path.chmod(0o700)
    key=Ed25519PrivateKey.generate();pub=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    now=datetime.now(timezone.utc)
    p=dict(schema='NARUV_ADJUSTMENT_INDEX_POLICY_V1',candidate_sha=os.environ['REVIEW_SHA'],environment='ISOLATED_SYNTHETIC_QA',signer_pin=idx.sha(pub),revision=1,max_age_seconds=300)
    pb=idx.canon(p);pp=idx.sha(pb)
    row={k:r[k] for k in ('tenant','worker','period','proposal_sha256')};row['request_id']=RID
    doc=dict(candidate_sha=p['candidate_sha'],environment=p['environment'],revision=1,issued_at=(now-timedelta(seconds=1)).isoformat(),expires_at=(now+timedelta(minutes=4)).isoformat(),rows=[row])
    fd=os.open(tmp_path,os.O_DIRECTORY|os.O_RDONLY)
    def install(d):
        b=idx.canon(d)
        put(tmp_path/'index.json',b);put(tmp_path/'index.sig',key.sign(b'NARUV_ADJUSTMENT_INDEX_V1\0'+bytes.fromhex(pp)+b))
        return idx.load(fd=fd,policy_bytes=pb,policy_pin=pp,expected_index_pin=idx.sha(b),public_key=pub,now=now)
    try:
        active=[install(doc)]
        for k in ('INVENTORY','TRADE','FINANCE','ACCOUNTING','BUNDLE','QUOTE_BUNDLE','PRODUCTION','VALUATION','DRAFT','HR'):
            monkeypatch.setenv(f'NARUV_{k}_REVIEW','ISOLATED_SYNTHETIC_ONLY')
        monkeypatch.setenv(drafts.KR_FLAG,'DISPOSABLE_FIXTURE_ONLY')
        monkeypatch.setenv('NARUV_ADJUSTMENT_API_CI','DISPOSABLE_FIXTURE_ONLY')
        v90._origins()
        NativeWrite.app.include_router(api.create_router(prefix=drafts.PREFIX,original_enabled=drafts.kr_enabled,request_scope=write._request,auth=write._auth,validated_cursor=v90._pg_validated_cursor,verify_identity=preview._verify_identity,resolve_pin=lambda **scope:active[0](**scope),db_error_type=psycopg.Error,db_error=write._db_error))
        url=drafts.PREFIX+'/payroll/'+r['worker']+'/'+r['period']+'/adjustment/'+RID+'/review'
        def request(who='A',suffix='',body=b''):
            with TestClient(NativeWrite.app,base_url='https://testserver') as client:
                client.cookies.set('__Host-jw_session',fixture.TOKENS[who])
                return client.post(url+suffix,headers={'origin':'https://testserver','x-csrf-token':fixture.CSRF[who]},content=body)
        good=request();assert good.status_code==200,good.text
        assert '환수 금지' in good.text and r['worker'] not in good.text and good.headers['cache-control']=='no-store'
        assert request('B').status_code==404
        assert request(suffix='?pin=bad').status_code==422
        assert request(body=b'{"pin":"fake"}').status_code==422
        # Actual DB rejects a validly signed but incorrect receipt selector.
        bad=copy.deepcopy(doc);bad['rows'][0]['proposal_sha256']='0'*64
        active[0]=install(bad)
        assert request().status_code==404
        active[0]=install(doc)
        # Signed resolver is a snapshot; tampered bytes cannot be reloaded.
        put(tmp_path/'index.json',b'{}')
        with pytest.raises(Blocked,match='INDEX_PIN'):
            idx.load(fd=fd,policy_bytes=pb,policy_pin=pp,expected_index_pin=idx.sha(idx.canon(doc)),public_key=pub,now=now)
        with ThreadPoolExecutor(max_workers=4) as pool:
            responses=list(pool.map(lambda _:request(),range(12)))
        assert all(x.status_code==200 and x.text==good.text for x in responses)
        class Clock:
            @staticmethod
            def now(tz):return now+timedelta(minutes=5)
        monkeypatch.setattr(idx,'datetime',Clock)
        assert request().status_code==409
        print('WAVE16_REAL_PG17_SIGNED_INDEX_API_12_CONCURRENT_PASS')
    finally:os.close(fd)

def test_actual_lab_artifact_binding(committed,tmp_path):
    now=datetime.now(timezone.utc);tmp_path.chmod(0o700)
    keys={k:Ed25519PrivateKey.generate() for k in REQUIRED}
    pubs={k:v.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw) for k,v in keys.items()}
    # One exact actual persisted synthetic proposal; other files are clearly lab placeholders.
    actual=prior.prior.read(fixture.TRADE_DSN,committed,rid=RID)
    for k in REQUIRED:
        put(tmp_path/(k+'.json'),ev.canonical(dict(kind=k,lab_only=True,proposal=actual if k=='payroll_expert_review' else None)))
    p=dict(candidate_sha=os.environ['REVIEW_SHA'],tenant='ci-a',requirements={k:dict(scope=s,environment='synthetic-ci',signer_pin=ev.sha(pubs[k]),artifact_pin=ev.sha((tmp_path/(k+'.json')).read_bytes()),max_age_hours=1) for k,s in REQUIRED.items()})
    pin=ev.sha(ev.canonical(p));receipts={}
    for k,s in p['requirements'].items():
        claim=dict(kind=k,scope=s['scope'],environment=s['environment'],candidate_sha=p['candidate_sha'],tenant='ci-a',artifact_sha256=s['artifact_pin'],observed_at=now.isoformat(),result='PASS')
        receipts[k]=dict(claim=claim,public_key=pubs[k],signature=keys[k].sign(b'NARUV_EXTERNAL_EVIDENCE_V1\0'+bytes.fromhex(pin)+ev.canonical(claim)))
    fd=os.open(tmp_path,os.O_DIRECTORY|os.O_RDONLY)
    try:
        args=dict(fd=fd,policy=p,policy_pin=pin,receipts=receipts,now=now)
        good=artifacts.check(**args)
        assert good['status']=='ARTIFACTS_REVIEW_REQUIRED' and not good['release_authorized'] and not good['statutory_validated']
        f=tmp_path/'payroll_expert_review.json';original=f.read_bytes()
        put(f,original+b' ')
        bad=artifacts.check(**args)
        assert bad['status']=='BLOCKED' and bad['findings']['payroll_expert_review']=='BLOCKED_ARTIFACT_HASH'
        put(f,original)
        assert artifacts.check(**args)==good
        print('WAVE16_REAL_LAB_ARTIFACT_BYTE_BINDING_PASS')
    finally:os.close(fd)

def test_hosted_target_not_compatible():
    # Actual service configuration observed read-only; do not change the existing perimeter.
    from app.owner_review_public_qa_guard_v223 import check_public_qa_runtime,PublicQAGateError
    env=dict(JW_PUBLIC_QA_MODE='1',JW_ENV='review',JW_ROOT_UI='owner-visual-review',JW_APPROVED_UI_REVIEW='ISOLATED_REVIEW_ONLY',JW_NO_EXTERNAL_DATABASE='1',DEMO_SEED='1',JARVIS_DB_PATH='/tmp/jw-v223-qa-wave16.sqlite3',JW_REVIEW_BASIC_USER='fixtureuser',JW_REVIEW_BASIC_PASSWORD='synthetic-fixture-only-long-password')
    assert check_public_qa_runtime(env)
    with pytest.raises(PublicQAGateError,match='EXTERNAL_CREDENTIALS_PRESENT'):
        check_public_qa_runtime(dict(env,JW_PG_STAGE_DSN='synthetic-dsn-not-used'))
    observed=[dict(service='srv-dc1b24eq1p3s73fng070',deployment='dep-dc21mj97kd5s73edglng',sha='0e4990b12048b0bff95a6a8351bfa8e239a5fea1',status='live',plan='free')]
    assert inventory.assess(candidate=os.environ['REVIEW_SHA'],services=observed)['status']=='BLOCKED_NO_LIVE_CANDIDATE'
    print('WAVE16_EXISTING_PUBLIC_QA_DB_BOUNDARY_PRESERVED')
