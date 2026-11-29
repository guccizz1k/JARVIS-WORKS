"""Exact Wave28 page-isolated proofs through actual official scanner and real PG17 queue."""
import copy,io,json,os
from pathlib import Path
import pytest,psycopg
from pypdf import PdfWriter,PdfReader
from PIL import Image
from reportlab.pdfgen import canvas
from reportlab.lib.utils import ImageReader
import test_wave11_db as old
import test_wave17_real as prior
from test_wave27_ubuntu import fixture,VALS
from queue_bridge import process_review_job,ACK
from queue_integrity import BoundStore,BoundQueue,read_bound
from local_queue_store import FixtureStore
from scan_bound import ScanBound,sha,canon
from review_gates import Blocked
from page_batch import review,validate,ISSUE
from korean_observations import value
from pinned.naruv_document_review import review_document
pg=prior.pg
queue_db=old.queue_db

def make_batch(n):
    a,_=fixture('mixed');b,_=fixture('conflict')
    assert sha(a)=='e0b560f4a2b4759cf50f14811c08e28d0386856c79c613bd02210c710efd16ad'
    assert sha(b)=='359132eed8d277748ae7321d71e2b682fef188c18e06f92ba4c8a495779ff5d9'
    w=PdfWriter()
    for raw in ([a,b] if n==2 else [a,b,a]):w.append(io.BytesIO(raw))
    f=io.BytesIO();w.write(f);w.close();out=f.getvalue()
    assert sha(out)=={2:'ff53bf281360ade47cf798e3edd4ca20a69008d095ed0d5e3f29bd830fb97c13',3:'d97f40fde72a0f21b7424b142800105e2c65f5e203ac0f7f7f6afe5fe7f49173'}[n],'EXACT_BATCH_SOURCE_PIN'
    return out

def reference(raw,n):
    return review_document(tenant='ci-a',source_bytes=raw,registered_sha256=sha(raw),observations=[dict(field=k,value=value(k,v),page=n) for k,v in VALS.items()])['review_sha256']

def check(raw,r,n):
    a,b,*others=r['pdf_page_reviews']
    assert a['combined']['field_count']==7 and a['combined']['review_sha256']==reference(raw,1)
    assert b['combined']['field_count']==6 and b['combined']['issues']==['CONFLICT_COUNTERPARTY_ID']
    assert b['raster_line']['field_count']==7 and b['raster_line']['review_sha256']==reference(raw,2) and not b['raster_line']['issues']
    if n==3:
        assert len(others)==1 and others[0]['combined']['review_sha256']==reference(raw,3) and others[0]['combined']['review_sha256']!=a['combined']['review_sha256']
    assert r['pdf_page_count']==n and r['field_count']==0 and r['issues']==[ISSUE] and r['requires_human_review'] is True
    assert all(r[k] is False for k in ('posting_authorized','recognition_authorized','automatic_resolution_authorized','production_authorized'))

def test_actual_official_page_batch_queue(queue_db,tmp_path):
    from official_pdf_limit_ci import main
    root,a,b=queue_db
    with psycopg.connect(root) as c:old.install(c,Path(os.environ['WAVE29_REVIEW_ROOT'])/'wave12-integrated'/'queue_result_digest_ci.sql','naruv.ocr_digest_ci')
    tmp_path.chmod(0o700);fd=os.open(tmp_path,os.O_DIRECTORY|os.O_RDONLY);result=[]
    def consumer(scan,manifest_pin,cert_pin,version):
        # Fixed, harmless image whose decoded size exceeds the proposed 4 MiB cap.
        im=Image.new('RGB',(1800,1000),(225,230,235));f=io.BytesIO();c=canvas.Canvas(f,pagesize=(648,792),invariant=1)
        c.drawImage(ImageReader(im),15,350,width=600,height=im.height/3);c.showPage();c.save();negative=f.getvalue()
        assert sha(negative)=='3206c8c5626d1e101a43feae0c1bc785bf9dd7533a0d08500b1fc98b863ef2f2'
        assert len(negative)<2*1024*1024 and [len(x.get_object().get_data()) for x in PdfReader(io.BytesIO(negative)).pages[0]['/Resources']['/XObject'].values()]==[5400000]
        receipt=scan(negative)
        assert receipt['status']=='DETECTED_REVIEW_ONLY' and receipt['engine_exit']==1 and receipt['input_sha256']==sha(negative)
        denied=ScanBound(scan=lambda _:receipt,parser=lambda **kw:pytest.fail('LIMIT_EXCEEDED_MUST_NOT_PARSE'),manifest_pin=manifest_pin,cert_pin=cert_pin,version=version,ack=ACK)
        with pytest.raises(Blocked,match='SCAN_BIND_REJECTED'):denied.scan(negative)
        print('WAVE29_EXPANDED_LIMIT_NEGATIVE_CONTROL_PASS',flush=True)
        q=old.queue(a)
        with FixtureStore(fd) as store:
            for n in (2,3):
                raw=make_batch(n);key='tenant/ci-a/'+str(n)*32
                old.seed(tmp_path,'ci-a',key,raw);job,created=old.submit(q,'ci-a',key,raw,'wave29-page-batch-'+str(n),'pdf','ci-ua');assert created
                bs=BoundStore(store);bq=BoundQueue(q,lambda:psycopg.connect(a),bs)
                gate=ScanBound(scan=scan,parser=review,manifest_pin=manifest_pin,cert_pin=cert_pin,version=version,ack=ACK)
                state=process_review_job(bq,bs,ack=ACK,scan=gate.scan,parser=gate.parse)
                if state!='NEEDS_REVIEW':
                    with psycopg.connect(a) as c:detail=c.execute('SELECT state,last_error_code FROM jw_dev.ocr_jobs_v112 WHERE id=%s',(job,)).fetchone()
                    pytest.fail('BATCH_QUEUE_'+str(n)+' '+str(detail))
                with psycopg.connect(a) as c:r=read_bound(c.cursor(),store,tenant='ci-a',job_id=job)
                assert r['scan_receipt']['input_sha256']==sha(raw) and r['source_sha256']==sha(raw) and r['scan_receipt_sha256']==sha(canon(r['scan_receipt'])) and r['scan_receipt']['manifest_sha256']==manifest_pin
                bare={k:v for k,v in r.items() if k not in ('scan_receipt','scan_receipt_sha256','scan_binding_scope')}
                validate(bare,sha(raw),'ci-a');check(raw,bare,n)
                for flag in ('production_authorized','posting_authorized'):
                    bad=copy.deepcopy(bare);bad[flag]=0
                    with pytest.raises(Blocked):validate(bad,sha(raw),'ci-a')
                bad=copy.deepcopy(bare);bad['pdf_page_reviews'].reverse()
                with pytest.raises(Blocked):validate(bad,sha(raw),'ci-a')
                with psycopg.connect(b) as c:assert c.execute('SELECT count(*) FROM jw_dev.ocr_jobs_v112 WHERE id=%s',(job,)).fetchone()==(0,)
                rejected=ScanBound(scan=lambda _:r['scan_receipt'],parser=lambda **kw:pytest.fail('OCR must not run'),manifest_pin=manifest_pin,cert_pin=cert_pin,version=version,ack=ACK)
                with pytest.raises(Blocked):rejected.scan(raw+b'x')
                result.append(n)
                print('WAVE29_ACTUAL_OFFICIAL_PG17_PAGE_BATCH_PASS '+json.dumps(dict(pages=n,source_sha256=sha(raw),receipt_sha256=r['scan_receipt_sha256'],review_sha256=r['review_sha256'],page_fields=[x['combined']['field_count'] for x in r['pdf_page_reviews']],line_reference_match=True,production_authorized=False)),flush=True)
    try:
        main(*os.environ['WAVE20_SCANNER_PATHS'].split('|'),consumer=consumer)
        assert result==[2,3],'OFFICIAL_BATCH_QUEUE_BLOCKED'
    finally:os.close(fd)
