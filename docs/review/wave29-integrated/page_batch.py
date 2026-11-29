"""Page-scoped PDF review; no cross-page document association or posting."""
import hashlib,json,os,re,signal,subprocess,sys,tempfile
from pathlib import Path
from review_gates import need,digest,Blocked
ROOT=Path(__file__).resolve().parent
ISSUE='MULTIPAGE_ASSOCIATION_REQUIRED'

def sha(raw):return hashlib.sha256(raw).hexdigest()
def pin(value):return sha(json.dumps(value,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode('ascii'))

def summary(v):
    need(type(v) is dict and set(v)=={'review_sha256','field_count','issues','status'} and digest(v['review_sha256']) and type(v['field_count']) is int and 0<=v['field_count']<=7 and type(v['issues']) is list and len(v['issues'])<=32 and all(type(x) is str and re.fullmatch(r'[A-Z_]{1,128}',x) for x in v['issues']) and v['status'] in ('ORIGINAL_REVIEW_REQUIRED','MANUAL_CORRECTION_REQUIRED'),'BATCH_PAGE_OUTPUT')
    need((v['status']=='MANUAL_CORRECTION_REQUIRED')==bool(v['issues']),'BATCH_PAGE_STATUS')

def assemble(registered,tenant,pages):
    from pinned.naruv_document_review import FIELDS
    need(digest(registered) and type(tenant) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,128}',tenant),'BATCH_SCOPE')
    need(type(pages) is list and 2<=len(pages)<=3,'BATCH_PAGE_LIMIT')
    for n,p in enumerate(pages,1):
        need(type(p) is dict and set(p) in ({'page','combined','text','raster','channels'},{'page','combined','text','raster','channels','raster_line'}) and type(p['page']) is int and p['page']==n,'BATCH_PAGE_ORDER')
        for k in ('combined','text','raster'):summary(p[k])
        if 'raster_line' in p:
            need(any(x.startswith('CONFLICT_') for x in p['combined']['issues']),'BATCH_LINE_SCOPE');summary(p['raster_line'])
        need(type(p['channels']) is dict and set(p['channels'])==FIELDS and all(x in ('BOTH','TEXT_ONLY','RASTER_ONLY','ABSENT') for x in p['channels'].values()),'BATCH_CHANNELS')
    proof=dict(schema='NARUV_PAGE_BATCH_V1',source_sha256=registered,tenant=tenant,pages=pages)
    return dict(source_sha256=registered,review_sha256=pin(proof),status='MANUAL_CORRECTION_REQUIRED',issues=[ISSUE],field_count=0,confidence=None,requires_human_review=True,posting_authorized=False,recognition_authorized=False,production_authorized=False,automatic_resolution_authorized=False,pdf_page_count=len(pages),pdf_page_reviews=pages,pdf_review_scope='PAGE_ISOLATED_SYNTHETIC_ONLY',network_fence='SOCKET_SYSCALL_DENIAL_ONLY')

def validate(result,registered,tenant):
    need(type(result) is dict,'BATCH_OUTPUT')
    expected=assemble(registered,tenant,result.get('pdf_page_reviews'))
    # JSON types are significant: Python False == 0 must not pass.
    try:equal=pin(result)==pin(expected)
    except (ValueError,TypeError,RecursionError):equal=False
    need(equal,'BATCH_OUTPUT_BINDING')
    return result

def review(*,raw,registered,tenant,format,timeout=20):
    need(type(raw) is bytes and 0<len(raw)<=2*1024*1024 and digest(registered) and sha(raw)==registered,'DOC_SOURCE_CHANGED')
    need(sys.platform=='linux' and format=='pdf' and type(tenant) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,128}',tenant),'BATCH_SCOPE')
    need(type(timeout) is int and 1<=timeout<=30,'OCR_DEADLINE')
    with tempfile.TemporaryDirectory(prefix='naruv-page-batch-') as d:
        p=Path(d);inp=p/'input';out=p/'out';inp.write_bytes(raw)
        env={'PATH':os.defpath,'LANG':'C.UTF-8','HOME':d,'TMPDIR':d,'OMP_THREAD_LIMIT':'1'}
        try:
            with out.open('xb') as f:
                proc=subprocess.Popen([sys.executable,'-I',str(ROOT/'page_batch_worker.py'),str(inp),registered,tenant],cwd=d,env=env,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.DEVNULL,close_fds=True,start_new_session=True)
                try:proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    try:os.killpg(proc.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                    proc.wait(timeout=5);raise Blocked('OCR_WORKER_TIMEOUT') from None
        except OSError:raise Blocked('OCR_WORKER_START') from None
        need(proc.returncode==0 and 0<out.stat().st_size<=65536,'OCR_WORKER_FAILED')
        try:r=json.loads(out.read_bytes())
        except (ValueError,UnicodeError):raise Blocked('OCR_WORKER_OUTPUT') from None
        need(type(r) is dict,'BATCH_OUTPUT')
        if r.get('status')=='BLOCKED':raise Blocked(r.get('code','OCR_WORKER_FAILED'))
        return validate(r,registered,tenant)
