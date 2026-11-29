"""Worker entry point; install before PDF or image parsing. No network namespace claim."""
import hashlib,io,json,resource,sys,subprocess,warnings
from pathlib import Path
resource.setrlimit(resource.RLIMIT_CPU,(20,21))
resource.setrlimit(resource.RLIMIT_AS,(768*1024**2,768*1024**2))
resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024**2,16*1024**2))
resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
sys.path.insert(0,str(Path(__file__).resolve().parent))
from network_fence import install,FenceError
from review_gates import Blocked,need

try:
    fence=install()
    from korean_observations import observations
    from pinned.naruv_document_review import review_document
    path,h,tenant,fmt=sys.argv[1:]
    with open(path,'rb') as f:raw=f.read(2*1024*1024+1)
    need(0<len(raw)<=2*1024*1024 and hashlib.sha256(raw).hexdigest()==h,'DOC_SOURCE_CHANGED')
    need(fmt=='pdf' and raw.startswith(b'%PDF-'),'MIXED_FORMAT')
    import pdfplumber,math,pypdfium2 as pdfium
    from PIL import ImageOps
    from pinned.naruv_document_review import FIELDS
    with pdfplumber.open(io.BytesIO(raw)) as pdf:
        need(1<=len(pdf.pages)<=3,'MIXED_PAGE_LIMIT')
        # No implicit cross-document association across pages. Existing multi-page path is unchanged.
        need(len(pdf.pages)==1,'MIXED_MULTIPAGE_REVIEW_REQUIRED')
        pages=[p.extract_text() or '' for p in pdf.pages]
    layer=observations(pages,allow_empty=True)
    raster=[];total=0;line_obs=[]
    # The old path rendered only pages with no embedded text. Render every bounded page.
    with pdfium.PdfDocument(raw) as pdf:
        need(len(pdf)==len(pages),'MIXED_PAGE_MISMATCH')
        for i in range(len(pages)):
            page=pdf[i]
            try:
                w,h=page.get_size();scale=200/72
                need(math.isfinite(w) and math.isfinite(h) and 0<w<=1800 and 0<h<=1800,'MIXED_DIMENSIONS')
                pixels=math.ceil(w*scale)*math.ceil(h*scale);total+=pixels
                need(pixels<=12_000_000 and total<=24_000_000,'MIXED_DIMENSIONS')
                bm=page.render(scale=scale)
                try:ImageOps.autocontrast(ImageOps.grayscale(bm.to_pil())).save('page.png')
                finally:bm.close()
                with open('ocr.txt','wb') as f:
                    cp=subprocess.run(['/usr/bin/tesseract','page.png','stdout','-l','kor+eng','--psm','6'],stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.DEVNULL,timeout=8,check=False,close_fds=True)
                need(cp.returncode==0 and Path('ocr.txt').stat().st_size<=64000,'MIXED_OCR')
                raster.append(Path('ocr.txt').read_text('utf-8'))
                if not pages[i].strip():
                    from PIL import Image
                    from line_review import split_observations
                    def read(crop,lang,mode):
                        ImageOps.expand(crop,border=24,fill=255).save('line.png')
                        with open('line.txt','wb') as f:
                            rr=subprocess.run(['/usr/bin/tesseract','line.png','stdout','-l',lang,'--psm',str(mode)],stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.DEVNULL,timeout=3,check=False,close_fds=True)
                        if rr.returncode or Path('line.txt').stat().st_size>1024:return None
                        return Path('line.txt').read_text('utf-8').strip()
                    with Image.open('page.png') as im:line_obs=split_observations(im,read)
            finally:page.close()
    image=observations(raster,allow_empty=True)
    need(len(layer)+len(image)<=128,'MIXED_OBSERVATION_LIMIT')
    def make(obs):
        return review_document(tenant=tenant,source_bytes=raw,registered_sha256=hashlib.sha256(raw).hexdigest(),observations=obs or [dict(field=k,value=None,page=1) for k in sorted(FIELDS)])
    a,b,r=make(layer),make(image),make(layer+image)
    def view(x):return {k:x[k] for k in ('review_sha256','field_count','issues','status')}
    presence={k:('BOTH' if any(x['field']==k for x in layer) and any(x['field']==k for x in image) else 'TEXT_ONLY' if any(x['field']==k for x in layer) else 'RASTER_ONLY' if any(x['field']==k for x in image) else 'ABSENT') for k in sorted(FIELDS)}
    r.update(pdf_field_channels=presence,pdf_text_review=view(a),pdf_raster_review=view(b),pdf_channel_match=a['review_sha256']==b['review_sha256'],pdf_page_count=len(pages),pdf_review_scope='SYNTHETIC_DUAL_CHANNEL_ONLY',recognition_authorized=False,automatic_resolution_authorized=False,production_authorized=False,network_fence=fence)
    if not pages[0].strip():
        r.update(pdf_line_review=view(make(line_obs)),pdf_line_scope='SEPARATE_RASTER_LINE_CANDIDATE',pdf_line_automatic_resolution_authorized=False)
except (Blocked,FenceError) as e:r={'status':'BLOCKED','code':str(e)}
except Exception:r={'status':'BLOCKED','code':'OCR_WORKER_FAILED'}
print(json.dumps(r,separators=(',',':'),ensure_ascii=True))
