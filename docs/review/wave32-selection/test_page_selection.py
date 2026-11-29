"""Synthetic evidence contract tests; no real OCR, DB or external authorization."""
import copy
import unittest
from page_batch import assemble
from page_selection import ACK, prepare, sha
from queue_integrity import encode
from review_gates import Blocked
from scan_bound import canon
from pinned.naruv_document_review import review_document, FIELDS

RAW=b'%PDF-1.7 synthetic evidence only, not a parser input'
H=sha(RAW)
TENANT='ci-a'
JOB='a'*32
VALUES=dict(document_kind='quote',counterparty_id='K527',document_date='2026-11-28',
            reference_number='M938',subtotal=100000,vat=10000,gross_amount=110000)

def obs(n):
    return [dict(field=k,value=v,page=n) for k,v in VALUES.items()]

def summary(n,conflict=False):
    a=obs(n)
    if conflict:a.append(dict(field='counterparty_id',value='X728',page=n))
    r=review_document(tenant=TENANT,source_bytes=RAW,registered_sha256=H,observations=a)
    return {k:r[k] for k in ('review_sha256','field_count','issues','status')}

def record():
    pages=[]
    for n in (1,2,3):
        s=summary(n,n==2)
        pages.append(dict(page=n,combined=s,text=s,raster=s,channels={k:'BOTH' for k in FIELDS}))
    batch=assemble(H,TENANT,pages)
    receipt=dict(status='NO_DETECTION_REVIEW_ONLY',version=28196,
                 build_at='2026-11-29T06:25:42+00:00',input_sha256=H,
                 manifest_sha256='b'*64,cert_manifest_sha256='c'*64,engine_exit=0,
                 adapter_independence_attested=False,production_authorized=False,
                 malware_free_guaranteed=False)
    return dict(batch,scan_receipt=receipt,scan_receipt_sha256=sha(canon(receipt)),
                scan_binding_scope='SYNTHETIC_REVIEW_ONLY')

def inputs(n=1):
    r=record()
    return dict(tenant=TENANT,job_id=JOB,raw=RAW,registered_sha256=H,
                stored_result=r,result_sha256=sha(encode(r)),selected_page=n,
                observations=obs(n),ack=ACK)

class Selection(unittest.TestCase):
    def blocked(self,code,**kwargs):
        a=inputs()
        a.update(kwargs)
        with self.assertRaisesRegex(Blocked,code):prepare(**a)

    def test_clean_page(self):
        r=prepare(**inputs())
        self.assertEqual(r['fields'],VALUES)
        self.assertEqual(r['page'],1)
        self.assertTrue(r['requires_human_review'])
        for k in ('selection_authorization_verified','live_scan_authorized',
                  'posting_authorized','recognition_authorized',
                  'automatic_resolution_authorized','production_authorized'):
            self.assertIs(r[k],False)
        p=dict(r);h=p.pop('selection_sha256')
        self.assertEqual(h,sha(canon(p)))

    def test_same_values_different_page_distinct(self):
        a,b=prepare(**inputs(1)),prepare(**inputs(3))
        self.assertEqual(a['fields'],b['fields'])
        self.assertNotEqual(a['selection_sha256'],b['selection_sha256'])
        self.assertNotEqual(a['page_review_sha256'],b['page_review_sha256'])

    def test_conflict_page(self):
        self.blocked('SELECTION_CONFLICT_OR_INCOMPLETE',selected_page=2,observations=obs(2))

    def test_balanced_but_changed_amount(self):
        a=obs(1)
        for x in a:
            if x['field'] in ('subtotal','gross_amount'):x['value']+=1
        self.blocked('SELECTION_PAGE_PROOF',observations=a)

    def test_source_tamper(self):
        self.blocked('SELECTION_SOURCE',raw=RAW+b'x')

    def test_tenant(self):
        self.blocked('BATCH_OUTPUT_BINDING',tenant='ci-b')

    def test_wrong_result_pin(self):
        self.blocked('SELECTION_RESULT_CHANGED',result_sha256='d'*64)

    def test_resealed_batch_authority(self):
        r=record();r['automatic_resolution_authorized']=True
        self.blocked('BATCH_OUTPUT_BINDING',stored_result=r,result_sha256=sha(encode(r)))

    def test_cross_page(self):
        a=obs(1);a[0]['page']=3
        self.blocked('SELECTION_OBSERVATIONS',observations=a)

    def test_duplicate_field(self):
        a=obs(1);a[-1]=dict(a[0])
        self.blocked('SELECTION_FIELDS',observations=a)

    def test_boolean_page(self):
        self.blocked('SELECTION_PAGE',selected_page=True)

    def test_receipt_integrity(self):
        r=record();r['scan_receipt']['version']+=1
        self.blocked('SELECTION_SCAN_RECEIPT',stored_result=r,result_sha256=sha(encode(r)))

    def test_resealed_wrong_scan_source(self):
        r=record();r['scan_receipt']['input_sha256']='e'*64
        r['scan_receipt_sha256']=sha(canon(r['scan_receipt']))
        self.blocked('SELECTION_SCAN_SCOPE',stored_result=r,result_sha256=sha(encode(r)))

    def test_ack(self):
        self.blocked('SELECTION_DISABLED',ack=True)

    def test_job_pin(self):
        self.blocked('SELECTION_PINS',job_id='bad')

    def test_order_stability_and_job_binding(self):
        a=inputs();r=prepare(**a)
        a['observations'].reverse()
        self.assertEqual(prepare(**a),r)
        a['job_id']='f'*32
        self.assertNotEqual(prepare(**a)['selection_sha256'],r['selection_sha256'])
