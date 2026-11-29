"""Actual official engine + registered glyph candidate + PostgreSQL queue.
Only synthetic fixture authority; no real document or production permission.
"""
import io,os,json,hashlib,copy
from pathlib import Path
import pytest,psycopg
from PIL import Image,ImageDraw,ImageFont
import test_wave11_db as old
import test_wave17_real as prior
from queue_bridge import process_review_job,ACK
from queue_integrity import BoundStore,BoundQueue,read_bound
from local_queue_store import FixtureStore,filename
from scan_bound import ScanBound,sha,canon
from review_gates import Blocked
import form_route as fr
import glyph_verify as gv
from profile_catalog import Catalog
from korean_observations import value
from pinned.naruv_document_review import review_document
pg=prior.pg
queue_db=old.queue_db
LABELS=['문서종류','거래처코드','작성일','문서번호','공급가액','부가세','합계금액']
CASES=[('발주서',0,72,'S582','J246'),('청구서',1,68,'Z741','Y395'),('발주서',0,72,'$582','Z/41')]

def document(kind,layout,quality,a,b):
    # Exact Wave23/24 synthetic generator; expected labels never enter OCR.
    im=Image.new('RGB',(1200,800),'white');d=ImageDraw.Draw(im);font=ImageFont.truetype(str(gv.FONT),52);cells={}
    vals=dict(document_kind=kind,counterparty_id=a,document_date='2026-11-28',reference_number=b,subtotal='100000',vat='10000',gross_amount='110000')
    for i,(field,val) in enumerate(vals.items()):
        y=30+i*105;left=420 if layout==0 else 490
        d.rectangle((20,y,1170,y+92),outline='black',width=2);d.line((left,y,left,y+92),fill='black',width=2)
        d.text((40,y+14),LABELS[i]+':',font=font,fill='black');d.text((left+30,y+14),val,font=font,fill='black');cells[field]=[left+10,y+4,1160,y+88]
    f=io.BytesIO();im.save(f,format='JPEG',quality=quality);raw=f.getvalue();t=dict(width=1200,height=800,cells=cells)
    r=dict(schema='NARUV_REGISTERED_FORM_V1',tenant='ci-a',source_sha256=fr.sha(raw),format='jpeg',template=t,template_sha256=fr.pin(t))
    g=dict(schema='NARUV_GLYPH_PROFILE_V1',scope='SYNTHETIC_REGISTERED_FONT_ONLY',source_sha256=r['source_sha256'],template_sha256=r['template_sha256'],tenant=r['tenant'],font_sha256=gv.FONT_SHA,font_size_px=52)
    ref=review_document(tenant='ci-a',source_bytes=raw,registered_sha256=fr.sha(raw),observations=[dict(field=k,value=value(k,v),page=1) for k,v in vals.items()])
    return raw,dict(registration=r,glyph_profile=g,reference_review_sha256=ref['review_sha256'] if a in ('S582','Z741') else None)

def test_official_pg17_glyph_queue(queue_db,tmp_path):
    from official_queue_ci import main
    root,a,b=queue_db
    previous=Path(os.environ['WAVE25_REVIEW_ROOT'])/'wave12-integrated'/'queue_result_digest_ci.sql'
    with psycopg.connect(root) as c:old.install(c,previous,'naruv.ocr_digest_ci')
    assert hashlib.sha256(gv.FONT.read_bytes()).hexdigest()==gv.FONT_SHA
    samples=[document(*x) for x in CASES]
    rows=[x[1] for x in samples];pin=fr.sha(fr.canonical(rows));catalog=Catalog(rows,pin)
    assert len({sha(x[0]) for x in samples})==3
    with pytest.raises(Blocked,match='FORM_CATALOG_UNKNOWN'):
        catalog.select(tenant='ci-b',registered=sha(samples[0][0]),format='jpeg')
    with pytest.raises(Blocked,match='FORM_CATALOG_PIN'):Catalog(rows,'0'*64)
    changed=copy.deepcopy(rows);changed[0]['glyph_profile']['tenant']='ci-b'
    with pytest.raises(Blocked,match='FORM_CATALOG_SCOPE'):Catalog(changed,fr.sha(fr.canonical(changed)))
    tmp_path.chmod(0o700);fd=os.open(tmp_path,os.O_DIRECTORY|os.O_RDONLY);results=[]
    def consumer(scan,manifest_pin,cert_pin,version):
        q=old.queue(a)
        with FixtureStore(fd) as store:
            for i,(raw,row) in enumerate(samples):
                key='tenant/ci-a/'+str(i+1)*32
                old.seed(tmp_path,'ci-a',key,raw);job,created=old.submit(q,'ci-a',key,raw,'wave25-glyph-case-'+str(i),'jpeg','ci-ua');assert created
                bs=BoundStore(store);bq=BoundQueue(q,lambda:psycopg.connect(a),bs)
                gate=ScanBound(scan=scan,parser=catalog.parse,manifest_pin=manifest_pin,cert_pin=cert_pin,version=version,ack=ACK)
                state=process_review_job(bq,bs,ack=ACK,scan=gate.scan,parser=gate.parse)
                if state!='NEEDS_REVIEW':
                    with psycopg.connect(a) as c:detail=c.execute('SELECT state,last_error_code FROM jw_dev.ocr_jobs_v112 WHERE id=%s',(job,)).fetchone()
                    pytest.fail('QUEUE_CASE_'+str(i)+' '+str(detail))
                with psycopg.connect(a) as c:r=read_bound(c.cursor(),store,tenant='ci-a',job_id=job)
                assert r['source_sha256']==sha(raw) and r['scan_receipt']['input_sha256']==sha(raw) and r['scan_receipt_sha256']==sha(canon(r['scan_receipt'])) and r['scan_receipt']['manifest_sha256']==manifest_pin
                assert r['requires_human_review'] and all(r[k] is False for k in ('posting_authorized','recognition_authorized','automatic_resolution_authorized','production_authorized'))
                assert r['glyph_profile_sha256']==gv.pin(row['glyph_profile']) and r['registration_sha256']==fr.sha(fr.canonical(row['registration']))
                before=r['registered_form_before_glyph_review'];g=r['registered_form_review']
                if i<2:
                    assert r['glyph_status']=='GLYPH_CANDIDATE_REVIEW_ONLY' and g['field_count']==7 and not g['issues'] and g['review_sha256']==row['reference_review_sha256']
                    # Original evidence must remain even if the CI engine already reads it correctly.
                    assert isinstance(before['issues'],list) and len(before['review_sha256'])==64
                else:
                    assert r['glyph_status']=='GLYPH_UNRESOLVED' and g['review_sha256']==before['review_sha256']
                with psycopg.connect(b) as c:assert c.execute('SELECT count(*) FROM jw_dev.ocr_jobs_v112 WHERE id=%s',(job,)).fetchone()==(0,)
                rejected=ScanBound(scan=lambda _:r['scan_receipt'],parser=lambda **kw:pytest.fail('OCR must not run'),manifest_pin=manifest_pin,cert_pin=cert_pin,version=version,ack=ACK)
                with pytest.raises(Blocked):rejected.scan(raw+b'x')
                results.append(dict(case=i,fields=g['field_count'],glyph_status=r['glyph_status'],before_status=before['status'],reference_match=g['review_sha256']==row['reference_review_sha256'],source_sha256=sha(raw),receipt_sha256=r['scan_receipt_sha256']))
                print('WAVE25_ACTUAL_OFFICIAL_PG17_GLYPH_CASE '+json.dumps(results[-1]),flush=True)
    try:
        main(*os.environ['WAVE20_SCANNER_PATHS'].split('|'),consumer=consumer)
        assert len(results)==3,'OFFICIAL_GLYPH_QUEUE_BLOCKED'
        print('WAVE25_TWO_EXACT_AND_LITERAL_PUNCTUATION_PASS',flush=True)
    finally:os.close(fd)
