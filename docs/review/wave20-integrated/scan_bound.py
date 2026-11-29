"""Bind a strict scanner review receipt to exactly one OCR parse. Synthetic QA only.
The scan callback must be an independently configured trusted engine adapter.
A clean result is not a malware-free guarantee, and never authorizes posting.
"""
import hashlib,hmac,json,copy
from datetime import datetime,timezone,timedelta
from review_gates import need,digest,utc,Blocked

def sha(b):return hashlib.sha256(b).hexdigest()
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')

class ScanBound:
    def __init__(self,*,scan,parser,manifest_pin,cert_pin,version,ack):
        need(ack=='SYNTHETIC_REVIEW_ONLY' and callable(scan) and callable(parser) and digest(manifest_pin) and digest(cert_pin) and type(version) is int and 0<version<=2**32-1,'SCAN_BIND_POLICY')
        self.scanner=scan;self.parser=parser;self.manifest_pin=manifest_pin;self.cert_pin=cert_pin;self.version=version;self.state='NEW';self.receipt=None
    def fresh(self,r):
        try:t=datetime.fromisoformat(r['build_at'])
        except (ValueError,TypeError,KeyError):raise Blocked('SCAN_BIND_TIME') from None
        need(utc(t) and timedelta(0)<=datetime.now(timezone.utc)-t<=timedelta(hours=48),'SCAN_BIND_STALE')
    def scan(self,raw):
        need(self.state=='NEW','SCAN_BIND_REUSE');self.state='FAILED'
        need(type(raw) is bytes and 0<len(raw)<=2*1024*1024,'SCAN_BIND_INPUT')
        r=copy.deepcopy(self.scanner(raw))
        need(type(r) is dict and set(r)=={'status','version','build_at','input_sha256','manifest_sha256','cert_manifest_sha256','engine_exit','adapter_independence_attested','production_authorized','malware_free_guaranteed'},'SCAN_BIND_RECEIPT')
        need(r['status']=='NO_DETECTION_REVIEW_ONLY' and type(r['engine_exit']) is int and r['engine_exit']==0 and type(r['version']) is int and r['version']==self.version and r['input_sha256']==sha(raw) and r['manifest_sha256']==self.manifest_pin and r['cert_manifest_sha256']==self.cert_pin and all(r[k] is False for k in ('adapter_independence_attested','production_authorized','malware_free_guaranteed')),'SCAN_BIND_REJECTED')
        self.fresh(r);self.receipt=r;self.state='SCANNED';return True
    def parse(self,*,raw,registered,tenant,format,timeout):
        need(self.state=='SCANNED','SCAN_BIND_REQUIRED');self.state='FAILED';r=self.receipt;self.receipt=None
        need(type(raw) is bytes and digest(registered) and hmac.compare_digest(sha(raw),registered) and registered==r['input_sha256'],'SCAN_BIND_INPUT_CHANGED')
        self.fresh(r)
        result=copy.deepcopy(self.parser(raw=raw,registered=registered,tenant=tenant,format=format,timeout=timeout))
        need(type(result) is dict and result.get('source_sha256')==registered and digest(result.get('review_sha256')) and result.get('status') in ('ORIGINAL_REVIEW_REQUIRED','MANUAL_CORRECTION_REQUIRED') and result.get('posting_authorized') is False and result.get('recognition_authorized') is False and result.get('requires_human_review') is True and 'scan_receipt' not in result and 'scan_receipt_sha256' not in result,'SCAN_BIND_PARSE_RESULT')
        self.fresh(r);self.state='CONSUMED'
        return dict(result,scan_receipt=r,scan_receipt_sha256=sha(canon(r)),scan_binding_scope='SYNTHETIC_REVIEW_ONLY',production_authorized=False)
