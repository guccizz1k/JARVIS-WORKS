"""Real nonroot PG17 lifecycle, predecessor synthetic fixtures, narrow HTTPS app.
No Render deployment, hosted mode remains blocked, no external data or credentials.
"""
import base64,hashlib,http.client,json,os,secrets,socket,ssl,threading,time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime,timezone,timedelta
from pathlib import Path
import pytest,psycopg,uvicorn
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import test_wave15_real as prior
from scripts import ci_v90_postgres_browser as fixture
from app import naruv_native_write_review as write,naruv_native_file_preview as preview,pg_v90_integrated_entry as v90
import pg17_lifecycle as pg17
import qa_readonly as qa
import trusted_index as ix
from review_gates import Blocked

paid=prior.paid
receipt=prior.receipt
adjustment=prior.adjustment
reviewer=prior.reviewer
signed=prior.signed
committed=prior.committed
RID=prior.RID

def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

@pytest.fixture(scope='module')
def pg():
    assert os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('JW_ENV')=='review'
    candidate=os.environ['REVIEW_SHA'];d=Path('/usr/lib/postgresql/17/bin')
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    p=dict(schema='NARUV_LOCAL_PG17_QA_V1',candidate_sha=candidate,port=port,binary_dir=str(d),hashes={n:sha(d/n) for n in pg17.NAMES})
    env=dict(os.environ,NARUV_LOCAL_PG17_QA='DISPOSABLE_SYNTHETIC_ONLY',NARUV_QA_SHA=candidate)
    assert not any(env.get(k) for k in pg17.DENY)
    data=None
    with pg17.instance(policy=p,expected_pin=pg17.pin(p),env=env) as dsn:
        fixture.root_dsn=dsn
        with psycopg.connect(dsn,connect_timeout=5) as c:
            row=c.execute("SELECT current_setting('server_version_num'),current_setting('listen_addresses'),current_setting('unix_socket_directories'),current_setting('password_encryption'),current_setting('data_directory')").fetchone()
            assert int(row[0])//10000==17 and row[1:4]==('127.0.0.1','','scram-sha-256')
            data=Path(row[4]);assert data.parent.name.startswith('naruv-pg17-qa-') and not (data.parent/'pw').exists()
            assert c.execute("SELECT rolpassword LIKE 'SCRAM-SHA-256$%' FROM pg_authid WHERE rolname='postgres'").fetchone()==(True,)
        with pytest.raises(psycopg.OperationalError):
            with psycopg.connect(dsn,password=secrets.token_urlsafe(48),connect_timeout=3):pass
        print('WAVE17_REAL_NONROOT_PG17_LOOPBACK_SCRAM_PASS',flush=True)
        # Reuse existing exact bootstrap fixture; no predecessor test collection.
        yield prior.pg.__wrapped__()
    assert data is not None and not data.parent.exists()
    with socket.socket() as s:
        s.settimeout(2);assert s.connect_ex(('127.0.0.1',port))!=0
    print('WAVE17_REAL_PG17_STOP_AND_PRIVATE_DIRECTORY_REMOVAL_PASS',flush=True)

def index(path,r,candidate):
    path.mkdir(mode=0o700)
    key=Ed25519PrivateKey.generate();pub=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    now=datetime.now(timezone.utc)
    p=dict(schema='NARUV_ADJUSTMENT_INDEX_POLICY_V1',candidate_sha=candidate,environment='ISOLATED_SYNTHETIC_QA',signer_pin=ix.sha(pub),revision=1,max_age_seconds=300)
    pb=ix.canon(p);pp=ix.sha(pb)
    doc=dict(candidate_sha=candidate,environment=p['environment'],revision=1,issued_at=(now-timedelta(seconds=1)).isoformat(),expires_at=(now+timedelta(minutes=4)).isoformat(),rows=[dict(tenant=r['tenant'],worker=r['worker'],period=r['period'],request_id=RID,proposal_sha256=r['proposal_sha256'])])
    b=ix.canon(doc)
    for n,v in [('index.json',b),('index.sig',key.sign(b'NARUV_ADJUSTMENT_INDEX_V1\0'+bytes.fromhex(pp)+b))]:
        f=path/n;f.write_bytes(v);f.chmod(0o600)
    return dict(fd=os.open(path,os.O_DIRECTORY|os.O_RDONLY),policy_bytes=pb,policy_pin=pp,expected_index_pin=ix.sha(b),public_key=pub)

def test_actual_pg17_narrow_tls(committed,tmp_path):
    r=committed;candidate=os.environ['REVIEW_SHA'];args=index(tmp_path/'index',r,candidate)
    now=datetime.now(timezone.utc);key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'localhost')])
    cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(minutes=10)).add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]),critical=False).sign(key,hashes.SHA256())
    crt=tmp_path/'cert.pem';pem=tmp_path/'key.pem';crt.write_bytes(cert.public_bytes(Encoding.PEM));pem.write_bytes(key.private_bytes(Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()));pem.chmod(0o600)
    sock=socket.socket();sock.bind(('127.0.0.1',0));port=sock.getsockname()[1];host=f'localhost:{port}'
    p=dict(schema='NARUV_NARROW_QA_V1',candidate_sha=candidate,environment='LOCAL_TLS_FIXTURE',host=host,tenant=r['tenant'],worker=r['worker'],period=r['period'],request_id=RID)
    env=dict(os.environ,NARUV_NARROW_QA='SYNTHETIC_READ_ONLY',NARUV_QA_SHA=candidate)
    pwd=secrets.token_urlsafe(48);user='fixtureuser'
    # Existing callbacks require SHA-256 of the raw cookie, not the cookie itself.
    def token_hash(t):return hashlib.sha256(t.encode('ascii')).hexdigest()
    kw=dict(policy=p,policy_pin=qa.pin(p),env=env,basic_user=user,basic_password=pwd,index_args=args,auth=lambda t,c:write._auth(token_hash(t),c),validated_cursor=lambda t:v90._pg_validated_cursor(token_hash(t)),verify_identity=preview._verify_identity)
    app=qa.create_app(**kw)
    os.close(args['fd'])
    server=uvicorn.Server(uvicorn.Config(app,host='127.0.0.1',port=port,ssl_certfile=str(crt),ssl_keyfile=str(pem),proxy_headers=False,ws='none',access_log=False,log_level='error'))
    th=threading.Thread(target=server.run,kwargs={'sockets':[sock]},daemon=True);th.start()
    try:
        deadline=time.monotonic()+8
        while not server.started and time.monotonic()<deadline:time.sleep(.02)
        assert server.started
        ctx=ssl.create_default_context(cafile=str(crt))
        path='/qa/payroll/'+r['worker']+'/'+r['period']+'/adjustment/'+RID+'/review'
        def request(who='A',extra=None,target=path,method='POST',body=b''):
            headers={'Authorization':'Basic '+base64.b64encode((user+':'+pwd).encode()).decode(),'Origin':'https://'+host,'User-Agent':'Desktop QA','Cookie':'__Host-jw_session='+fixture.TOKENS[who],'X-CSRF-Token':fixture.CSRF[who]}
            headers.update(extra or {})
            c=http.client.HTTPSConnection('localhost',port,context=ctx,timeout=10)
            start=time.perf_counter()
            try:
                c.request(method,target,body=body,headers=headers);res=c.getresponse();payload=res.read()
                return res.status,payload,dict((k.lower(),v) for k,v in res.getheaders()),(time.perf_counter()-start)*1000
            finally:c.close()
        baseline=request();assert baseline[0]==200,baseline[0]
        assert '환수 금지' in baseline[1].decode() and '<button' not in baseline[1].decode() and r['worker'] not in baseline[1].decode()
        assert baseline[2]['cache-control']=='no-store'
        for kwargs,code in [(dict(who='B'),403),(dict(extra={'Cookie':'__Host-jw_session='+'x'*48}),401),(dict(extra={'X-CSRF-Token':'wrong'}),403),(dict(extra={'Origin':'https://other.invalid'}),403),(dict(extra={'User-Agent':'iPhone'}),403),(dict(extra={'Authorization':'Basic invalid'}),401),(dict(target='/docs'),404),(dict(target=path+'?pin=x'),422),(dict(body=b'{}'),422)]:
            x=request(**kwargs);assert x[0]==code,(kwargs,x[0])
        with ThreadPoolExecutor(max_workers=4) as pool:rows=list(pool.map(lambda _:request(),range(24)))
        assert all(x[0]==200 and x[1]==baseline[1] for x in rows)
        with psycopg.connect(fixture.root_dsn) as c:
            assert c.execute('SELECT count(*) FROM naruv_draft.postconfirm_adjustment_proposals').fetchone()==(1,)
            c.execute("UPDATE jw_dev.sessions SET expires_at=(now()-interval '1 minute')::text WHERE id='A'")
        assert request()[0]==401
        print('WAVE17_REAL_PG17_NARROW_HTTPS_24_PASS '+json.dumps({'requests':24,'p95_ms':round(sorted(x[3] for x in rows)[22],3),'hosted_verified':False}),flush=True)
    finally:
        server.should_exit=True;th.join(10);sock.close();assert not th.is_alive()

def test_scanner_historical_evidence_still_blocked():
    import scanner_engine_gate as sg
    p=dict(schema='NARUV_SCANNER_ENGINE_POLICY_V1',approved_version='1.5.5',engine_sha256='a'*64)
    out=sg.assess(policy=p,policy_pin=sg.pin(p),version_output='ClamAV 1.5.4',engine_sha='b'*64,available=list(sg.NAMES),verified={})
    assert out['status']=='BLOCKED' and {'ENGINE_PATCH_NOT_APPROVED','SIGNATURE_ASSET_MISSING','DETACHED_SIGNATURE_NOT_VERIFIED'}<=set(out['reasons']) and not out['scan_authorized']
    print('WAVE17_SCANNER_HISTORICAL_NEGATIVE_CONTROL_PASS',flush=True)
