"""Actual signed scanner + single-page PDF dual-channel/line candidate + PG17 queue.
Synthetic documents only. No authority to post or replace original observations."""
import io,os,json,hashlib
from pathlib import Path
import pytest,psycopg
from PIL import Image,ImageDraw,ImageFont
from reportlab.pdfgen import canvas
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib.utils import ImageReader
import test_wave11_db as old
import test_wave17_real as prior
from queue_bridge import process_review_job,ACK
from queue_integrity import BoundStore,BoundQueue,read_bound
from local_queue_store import FixtureStore
from scan_bound import ScanBound,sha,canon
from korean_observations import value
from pinned.naruv_document_review import review_document
from review_gates import Blocked
from line_pdf import review
pg=prior.pg
queue_db=old.queue_db
FONT='/usr/share/fonts/truetype/nanum/NanumGothic.ttf'
ALT=str(Path(os.environ['WAVE27_UBUNTU_FONT_ROOT'])/'UnDotum.ttf')
BATANG=str(Path(os.environ['WAVE27_UBUNTU_FONT_ROOT'])/'UnBatang.ttf')
LABELS=['문서종류','거래처코드','작성일','문서번호','공급가액','부가세','합계금액']
VALS=dict(document_kind='견적서',counterparty_id='K527',document_date='2026-11-28',reference_number='M938',subtotal='100000',vat='10000',gross_amount='110000')
def raster(text,font):
    im=Image.new('RGB',(1800,max(180,len(text)*100+40)),'white');d=ImageDraw.Draw(im);f=ImageFont.truetype(font,64)
    for i,l in enumerate(text):d.text((45,20+i*100),l,font=f,fill='black')
    return im
def fixture(mode):
    vals=dict(VALS)
    if mode=='batang':vals.update(document_kind='납품서',counterparty_id='D637',reference_number='T284')
    ls=[k+': '+v for k,v in zip(LABELS,vals.values())]
    b=io.BytesIO();c=canvas.Canvas(b,pagesize=(648,792),invariant=1)
    pdfmetrics.registerFont(TTFont('fixture',FONT));c.setFont('fixture',23)
    if mode=='mixed':
        for i,l in enumerate(ls[:3]):c.drawString(25,735-36*i,l)
        im=raster(ls[3:],ALT);c.drawImage(ImageReader(im),15,360,width=600,height=im.height/3)
    else:
        im=raster(ls,BATANG if mode=='batang' else ALT);c.drawImage(ImageReader(im),15,420,width=600,height=im.height/3)
        if mode=='conflict':
            t=c.beginText(25,735);t.setFont('fixture',23);t.setTextRenderMode(3);t.textLine('거래처코드: X728');c.drawText(t)
    c.showPage();c.save();raw=b.getvalue()
    ref=review_document(tenant='ci-a',source_bytes=raw,registered_sha256=sha(raw),observations=[dict(field=k,value=value(k,v),page=1) for k,v in vals.items()])
    return raw,ref['review_sha256']
def test_official_pg17_pdf_queue(queue_db,tmp_path):
    from official_pdf_ci import main
    root,a,b=queue_db
    previous=Path(os.environ['WAVE27_REVIEW_ROOT'])/'wave12-integrated'/'queue_result_digest_ci.sql'
    with psycopg.connect(root) as c:old.install(c,previous,'naruv.ocr_digest_ci')
    for p,h in ((FONT,'48a28e97b34fc8e5b157657633670cd1b7de126cfc414da65ce9c3d5bc8be733'),(ALT,'153b3310eb14a6ad51b3eae2d76f2cb8336dd9387dd9080a4755e9a7f532728e'),(BATANG,os.environ['WAVE27_UBUNTU_BATANG_SHA256'])):
        assert sha(Path(p).read_bytes())==h,'FONT_PIN'
    print('WAVE27_DISTINCT_UBUNTU_FONT_COHORT_NOT_EXACT_LOCAL_RASTER',flush=True)
    tmp_path.chmod(0o700);fd=os.open(tmp_path,os.O_DIRECTORY|os.O_RDONLY);results=[]
    def consumer(scan,manifest_pin,cert_pin,version):
        q=old.queue(a)
        with FixtureStore(fd) as store:
            for i,mode in enumerate(('mixed','batang','conflict')):
                raw,ref=fixture(mode);key='tenant/ci-a/'+str(i+1)*32
                old.seed(tmp_path,'ci-a',key,raw);job,created=old.submit(q,'ci-a',key,raw,'wave27-pdf-case-'+str(i),'pdf','ci-ua');assert created
                bs=BoundStore(store);bq=BoundQueue(q,lambda:psycopg.connect(a),bs)
                gate=ScanBound(scan=scan,parser=review,manifest_pin=manifest_pin,cert_pin=cert_pin,version=version,ack=ACK)
                state=process_review_job(bq,bs,ack=ACK,scan=gate.scan,parser=gate.parse)
                if state!='NEEDS_REVIEW':
                    with psycopg.connect(a) as c:detail=c.execute('SELECT state,last_error_code FROM jw_dev.ocr_jobs_v112 WHERE id=%s',(job,)).fetchone()
                    pytest.fail('QUEUE_CASE_'+mode+' '+str(detail))
                with psycopg.connect(a) as c:r=read_bound(c.cursor(),store,tenant='ci-a',job_id=job)
                assert r['source_sha256']==sha(raw) and r['scan_receipt']['input_sha256']==sha(raw) and r['scan_receipt_sha256']==sha(canon(r['scan_receipt'])) and r['scan_receipt']['manifest_sha256']==manifest_pin
                assert r['requires_human_review'] and all(r[k] is False for k in ('posting_authorized','recognition_authorized','automatic_resolution_authorized','production_authorized'))
                if mode=='mixed':
                    assert r['pdf_text_review']['field_count']==3 and r['field_count']==7 and r['review_sha256']==ref and 'pdf_line_review' not in r
                elif mode=='batang':
                    assert r['pdf_line_review']['field_count']==7 and r['pdf_line_review']['review_sha256']==ref and r['pdf_line_automatic_resolution_authorized'] is False
                    assert r['review_sha256']==r['pdf_raster_review']['review_sha256'] and r['pdf_text_review']['field_count']==0
                else:
                    assert r['status']=='MANUAL_CORRECTION_REQUIRED' and 'CONFLICT_COUNTERPARTY_ID' in r['issues'] and 'pdf_line_review' not in r
                with psycopg.connect(b) as c:assert c.execute('SELECT count(*) FROM jw_dev.ocr_jobs_v112 WHERE id=%s',(job,)).fetchone()==(0,)
                rejected=ScanBound(scan=lambda _:r['scan_receipt'],parser=lambda **kw:pytest.fail('OCR must not run'),manifest_pin=manifest_pin,cert_pin=cert_pin,version=version,ack=ACK)
                with pytest.raises(Blocked):rejected.scan(raw+b'x')
                results.append(mode)
                print('WAVE27_ACTUAL_OFFICIAL_PG17_PDF_CASE '+json.dumps(dict(mode=mode,fields=r['field_count'],line_fields=r.get('pdf_line_review',{}).get('field_count'),exact_reference=r['review_sha256']==ref or r.get('pdf_line_review',{}).get('review_sha256')==ref,issues=r['issues'],source_sha256=sha(raw),receipt_sha256=r['scan_receipt_sha256'],production_authorized=False)),flush=True)
    try:
        main(*os.environ['WAVE20_SCANNER_PATHS'].split('|'),consumer=consumer)
        assert results==['mixed','batang','conflict'],'OFFICIAL_PDF_QUEUE_BLOCKED'
        print('WAVE27_UBUNTU_COHORT_THREE_ACTUAL_PDF_CASES_PASS',flush=True)
    finally:os.close(fd)
