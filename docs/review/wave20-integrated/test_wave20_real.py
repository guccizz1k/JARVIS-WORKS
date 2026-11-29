"""New PG17 proxy, exact evidence leaves, and official scanner-to-OCR queue.
All rows, credentials, keys and policies in this runner are synthetic.
"""
import base64,hashlib,http.client,json,os,secrets,socket,threading,time
from datetime import datetime,timezone,timedelta
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import pytest,psycopg,uvicorn
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import test_wave17_real as prior
import test_wave11_db as old
from scripts import ci_v90_postgres_browser as fixture
from app import naruv_native_write_review as write,naruv_native_file_preview as preview,pg_v90_integrated_entry as v90
import qa_readonly as qa,ingress_boundary as ib,ingress_binding as binding
import review_intake as ri,leaf_evidence as le,independent_receipts as ev
from release_evidence import REQUIRED
from review_gates import Blocked
from queue_bridge import process_review_job,ACK
from queue_integrity import BoundStore,BoundQueue,read_bound
from local_queue_store import FixtureStore,filename
from isolated_document import review as ocr
from scan_bound import ScanBound,sha,canon

pg=prior.pg
paid=prior.paid
receipt=prior.receipt
adjustment=prior.adjustment
reviewer=prior.reviewer
signed=prior.signed
committed=prior.committed
queue_db=old.queue_db
RID=prior.RID
HERE=Path(__file__).resolve().parent

def signed_ingress(host,candidate):
    now=datetime.now(timezone.utc);key=Ed25519PrivateKey.generate();pub=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    art=b'{"fixture":"LOCAL_RAW_PROXY_ONLY"}'
    p=dict(schema='NARUV_INGRESS_V1',scope='LOCAL_PROXY_FIXTURE',candidate_sha=candidate,service='ci-fixture',deployment='ci-fixture',host=host,peers=['127.0.0.1'],signer_pin=ib.sha(pub),max_age_seconds=300,probe_artifact_pin=ib.sha(art))
    pin=ib.sha(ib.canonical(p));claim=dict(policy_pin=pin,observed_at=(now-timedelta(seconds=1)).isoformat(),expires_at=(now+timedelta(minutes=4)).isoformat(),tls_redirect_verified=True,proto_overwrite_verified=True,direct_bypass_denied=True,probe_artifact_sha256=ib.sha(art))
    return dict(policy=p,policy_pin=pin,claim=claim,public_key=pub,signature=key.sign(b'NARUV_INGRESS_PROBE_V1\0'+bytes.fromhex(pin)+ib.canonical(claim)),probe_artifact=art,now=now,environment='LOCAL_PROXY_FIXTURE')

def test_actual_pg17_proxy_signed_review(committed,tmp_path):
    r=committed;candidate=os.environ['REVIEW_SHA'];args=prior.index(tmp_path/'index',r,candidate)
    sock=socket.socket();sock.bind(('127.0.0.1',0));port=sock.getsockname()[1];host=f'localhost:{port}'
    p=dict(schema='NARUV_NARROW_QA_V1',candidate_sha=candidate,environment='LOCAL_TLS_FIXTURE',host=host,tenant=r['tenant'],worker=r['worker'],period=r['period'],request_id=RID)
    env=dict(os.environ,NARUV_NARROW_QA='SYNTHETIC_READ_ONLY',NARUV_QA_SHA=candidate)
    pwd=secrets.token_urlsafe(48);user='fixtureuser'
    def token_hash(t):return hashlib.sha256(t.encode('ascii')).hexdigest()
    try:
        narrow=qa.create_app(policy=p,policy_pin=qa.pin(p),env=env,basic_user=user,basic_password=pwd,index_args=args,auth=lambda t,c:write._auth(token_hash(t),c),validated_cursor=lambda t:v90._pg_validated_cursor(token_hash(t)),verify_identity=preview._verify_identity)
    finally:os.close(args['fd'])
    ingress=signed_ingress(host,candidate)
    app=binding.compose(narrow,qa_policy=p,qa_pin=qa.pin(p),ingress=ingress,proxy_headers_disabled=True)
    with pytest.raises(Blocked,match='INGRESS_QA_BINDING'):
        binding.compose(narrow,qa_policy=dict(p,candidate_sha='a'*40),qa_pin=qa.pin(dict(p,candidate_sha='a'*40)),ingress=ingress,proxy_headers_disabled=True)
    server=uvicorn.Server(uvicorn.Config(app,host='127.0.0.1',port=port,proxy_headers=False,ws='none',access_log=False,log_level='error'))
    th=threading.Thread(target=server.run,kwargs={'sockets':[sock]},daemon=True);th.start()
    try:
        end=time.monotonic()+8
        while not server.started and time.monotonic()<end:time.sleep(.02)
        assert server.started
        path='/qa/payroll/'+r['worker']+'/'+r['period']+'/adjustment/'+RID+'/review'
        def request(who='A',extra=None,target=path,source='127.0.0.1'):
            headers={'Host':host,'X-Forwarded-Proto':'https','Authorization':'Basic '+base64.b64encode((user+':'+pwd).encode()).decode(),'Origin':'https://'+host,'User-Agent':'Desktop QA','Cookie':'__Host-jw_session='+fixture.TOKENS[who],'X-CSRF-Token':fixture.CSRF[who]}
            headers.update(extra or {})
            c=http.client.HTTPConnection('127.0.0.1',port,timeout=10,source_address=(source,0));start=time.perf_counter()
            try:
                c.request('POST',target,body=b'',headers=headers);res=c.getresponse();payload=res.read()
                return res.status,payload,round((time.perf_counter()-start)*1000,3)
            finally:c.close()
        baseline=request();assert baseline[0]==200 and '환수 금지' in baseline[1].decode() and r['worker'] not in baseline[1].decode()
        assert request(who='B')[0]==403
        assert request(extra={'X-Forwarded-For':'127.0.0.1'},source='127.0.0.2')[0]==403
        assert request(extra={'X-Forwarded-Proto':'http'})[0]==403
        assert request(extra={'Forwarded':'proto=https'})[0]==403
        assert request(extra={'X-CSRF-Token':'wrong'})[0]==403
        assert request(target='/api/payroll/write')[0]==404
        with ThreadPoolExecutor(max_workers=4) as pool:rows=list(pool.map(lambda _:request(),range(24)))
        assert all(x[0]==200 and x[1]==baseline[1] for x in rows)
        print('WAVE20_REAL_PG17_RAW_PROXY_24_PASS '+json.dumps({'requests':24,'p95_ms':sorted(x[2] for x in rows)[22],'hosted_verified':False}),flush=True)
    finally:
        server.should_exit=True;th.join(10);sock.close();assert not th.is_alive()

def test_actual_proposal_external_leaf_binding(committed,tmp_path):
    parent=tmp_path/'parents';leaf=tmp_path/'leaves';parent.mkdir(mode=0o700);leaf.mkdir(mode=0o700)
    def file(name,data=None):
        b=data if type(data) is bytes else ev.canonical({'lab_only':True,'kind':name} if data is None else data);h=ev.sha(b);p=leaf/(h+'.json');p.write_bytes(b);p.chmod(0o600);return h
    actual=prior.prior.prior.read(fixture.TRADE_DSN,committed,rid=RID)
    assert actual==committed
    core={k:v for k,v in actual.items() if k not in ('proposal_sha256','status','payment_authorized','recovery_authorized','statutory_validated','production_authorized')}
    proposal_pin=file('proposal',core);assert proposal_pin==actual['proposal_sha256']
    with psycopg.connect(fixture.root_dsn) as c:
        preimage=c.execute("SELECT convert_to(jsonb_build_array('NARUV_PG_REVIEW_RECEIPT_V1',org_id,worker_id,period,confirmation_sha256,assessment_sha256,review_sha256,monthly_sha256)::text,'UTF8') FROM naruv_draft.payroll_review_receipts WHERE org_id=%s AND worker_id=%s AND period=%s",(actual['tenant'],actual['worker'],actual['period'])).fetchone()[0]
    receipt_pin=file('original-receipt',bytes(preimage));assert receipt_pin==actual['original_receipt_sha256']
    a=dict(candidate_sha=os.environ['REVIEW_SHA'],tenant=actual['tenant'],worker_ref=actual['worker'],period=actual['period'],proposal_sha256=proposal_pin,original_receipt_sha256=receipt_pin,backup_inventory_sha256=file('inventory'),backup_count=22,key_refs=['4'*64,'5'*64],independent_site_ref='synthetic-independent',challenge_sha256=file('challenge'),acl_reference_sha256=file('acl'),historical_receipt_sha256=file('history'),provider_mapping_sha256=file('mapping'),provider_test_channel_ref='synthetic-provider',provider_test_case_count=4)
    ap=ev.sha(ev.canonical(a));docs=ri.templates(a,ap)
    for n,c in docs['payroll_expert_review']['checks'].items():c.update(result='PASS',basis_sha256=file(n))
    docs['payroll_expert_review']['qualification_sha256']=file('qualification')
    docs['payroll_provider_mapping'].update(mapping_result='PASS',provider_receipt_sha256=file('provider'))
    docs['offline_key_access'].update(access_assertion='PASS',offline_evidence_sha256=file('offline'))
    docs['recovery_acl_baseline'].update(restoration='PASS',acl_comparison='PASS',restore_evidence_sha256=file('restore'))
    docs['historical_provenance'].update(historical_scope='HISTORICAL_SOURCE_ATTESTED',provenance_evidence_sha256=file('provenance'))
    raw={k:ev.canonical(v) for k,v in docs.items()};keys={k:Ed25519PrivateKey.generate() for k in REQUIRED};pubs={k:v.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw) for k,v in keys.items()};now=datetime.now(timezone.utc)
    for k,b in raw.items():f=parent/(k+'.json');f.write_bytes(b);f.chmod(0o600)
    p=dict(candidate_sha=a['candidate_sha'],tenant=a['tenant'],requirements={k:dict(scope=s,environment='synthetic-ci',signer_pin=ev.sha(pubs[k]),artifact_pin=ev.sha(raw[k]) if k in raw else 'b'*64,max_age_hours=1) for k,s in REQUIRED.items()});pp=ev.sha(ev.canonical(p));receipts={}
    for k in raw:
        c=dict(kind=k,scope=REQUIRED[k],environment='synthetic-ci',candidate_sha=a['candidate_sha'],tenant=a['tenant'],artifact_sha256=p['requirements'][k]['artifact_pin'],observed_at=now.isoformat(),result='PASS');receipts[k]=dict(claim=c,public_key=pubs[k],signature=keys[k].sign(b'NARUV_EXTERNAL_EVIDENCE_V1\0'+bytes.fromhex(pp)+ev.canonical(c)))
    fd=os.open(parent,os.O_DIRECTORY|os.O_RDONLY);lf=os.open(leaf,os.O_DIRECTORY|os.O_RDONLY)
    try:
        kw=dict(artifact_fd=fd,leaf_fd=lf,anchor=a,anchor_pin=ap,policy=p,policy_pin=pp,receipts=receipts,now=now)
        good=le.check(**kw);assert good['status']=='EXTERNAL_REVIEW_REQUIRED' and not good['statutory_validated'] and not good['physical_custody_verified']
        f=leaf/(a['proposal_sha256']+'.json');f.write_bytes(b'changed')
        out=le.check(**kw);assert out['status']=='BLOCKED' and out['findings']['payroll_expert_review']['proposal']=='BLOCKED_HASH'
        print('WAVE20_ACTUAL_PG17_PROPOSAL_LEAF_BYTE_BINDING_PASS',flush=True)
    finally:os.close(fd);os.close(lf)

def test_official_scanner_actual_ocr_queue(queue_db,tmp_path):
    from official_queue_ci import main
    root,a,b=queue_db
    with psycopg.connect(root) as c:old.install(c,HERE.parent/'wave12-integrated'/'queue_result_digest_ci.sql','naruv.ocr_digest_ci')
    tmp_path.chmod(0o700);fd=os.open(tmp_path,os.O_DIRECTORY|os.O_RDONLY)
    result=[]
    def consumer(scan,manifest_pin,cert_pin,version):
        raw=old.image(old.TEXT,'PNG');key='tenant/ci-a/'+'7'*32
        q=old.queue(a)
        with FixtureStore(fd) as store:
            old.seed(tmp_path,'ci-a',key,raw);job,created=old.submit(q,'ci-a',key,raw,'wave20-official-ocr','png','ci-ua');assert created
            bs=BoundStore(store);bq=BoundQueue(q,lambda:psycopg.connect(a),bs)
            gate=ScanBound(scan=scan,parser=ocr,manifest_pin=manifest_pin,cert_pin=cert_pin,version=version,ack=ACK)
            assert process_review_job(bq,bs,ack=ACK,scan=gate.scan,parser=gate.parse)=='NEEDS_REVIEW'
            with psycopg.connect(a) as c:r=read_bound(c.cursor(),store,tenant='ci-a',job_id=job)
            assert r['source_sha256']==sha(raw) and r['scan_receipt']['input_sha256']==sha(raw) and r['scan_receipt_sha256']==sha(canon(r['scan_receipt'])) and r['scan_receipt']['manifest_sha256']==manifest_pin
            assert r['requires_human_review'] and not r['posting_authorized'] and r['network_fence']=='SOCKET_SYSCALL_DENIAL_ONLY'
            expected=old.review_document(tenant='ci-a',source_bytes=raw,registered_sha256=sha(raw),observations=old.observations(['\n'.join(old.TEXT)]))
            assert expected['field_count']==7 and (r['review_sha256']==expected['review_sha256'] or r.get('id_preview',{}).get('review_sha256')==expected['review_sha256'])
            assert r['field_count']>=5
            with psycopg.connect(b) as c:assert c.execute('SELECT count(*) FROM jw_dev.ocr_jobs_v112 WHERE id=%s',(job,)).fetchone()==(0,)
            # Use the real successful scan receipt, alter only its input pin;
            # this tests binding failure without downloading or rescanning again.
            rejected=ScanBound(scan=lambda _:r['scan_receipt'],parser=lambda **kw:pytest.fail('OCR must not run'),manifest_pin=manifest_pin,cert_pin=cert_pin,version=version,ack=ACK)
            with pytest.raises(Blocked):rejected.scan(raw+b'x')
            result.append(r['field_count'])
            print('WAVE20_OFFICIAL_SCAN_ACTUAL_TESSERACT_PG17_QUEUE_PASS '+json.dumps({'field_count':r['field_count'],'source_sha256':r['source_sha256'],'scan_receipt_sha256':r['scan_receipt_sha256'],'production_authorized':False}),flush=True)
    try:
        main(*os.environ['WAVE20_SCANNER_PATHS'].split('|'),consumer=consumer)
        assert len(result)==1,'OFFICIAL_SCANNER_INTEGRATION_BLOCKED'
    finally:os.close(fd)
