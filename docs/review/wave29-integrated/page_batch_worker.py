"""Bounded sequential page rendering and extraction. Never aggregate fields across pages."""
import hashlib,io,json,resource,sys,subprocess,math
from pathlib import Path
resource.setrlimit(resource.RLIMIT_CPU,(20,21))
# Preserve predecessor per-process address-space cap. Not a container-wide 512 MiB guarantee.
resource.setrlimit(resource.RLIMIT_AS,(768*1024**2,768*1024**2))
resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024**2,16*1024**2))
resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
sys.path.insert(0,str(Path(__file__).resolve().parent))
from network_fence import install,FenceError
from review_gates import need,Blocked
try:
    fence=install();need(fence=='SOCKET_SYSCALL_DENIAL_ONLY','BATCH_FENCE')
    import pdfplumber,pypdfium2 as pdfium
    from PIL import ImageOps
    from korean_observations import observations
    from pinned.naruv_document_review import review_document,FIELDS
    from page_batch import assemble
    path,h,tenant=sys.argv[1:];raw=Path(path).read_bytes()
    need(0<len(raw)<=2*1024*1024 and hashlib.sha256(raw).hexdigest()==h,'DOC_SOURCE_CHANGED')
    need(raw.startswith(b'%PDF-'),'MIXED_FORMAT')
    results=[];total=0;text_total=0
    with pdfplumber.open(io.BytesIO(raw)) as text,pdfium.PdfDocument(raw) as pdf:
        need(2<=len(text.pages)<=3 and len(text.pages)==len(pdf),'BATCH_PAGE_LIMIT')
        for i,p in enumerate(text.pages):
            t=p.extract_text() or '';text_total+=len(t);need(text_total<=64000,'OCR_TEXT_LIMIT')
            p.close()
            page=pdf[i]
            try:
                w,z=page.get_size();scale=200/72
                need(math.isfinite(w) and math.isfinite(z) and 0<w<=1800 and 0<z<=1800,'MIXED_DIMENSIONS')
                pixels=math.ceil(w*scale)*math.ceil(z*scale);total+=pixels
                need(pixels<=8_000_000 and total<=18_000_000,'MIXED_DIMENSIONS')
                bm=page.render(scale=scale)
                try:
                    with bm.to_pil() as im:
                        ImageOps.autocontrast(ImageOps.grayscale(im)).save('page.png')
                finally:bm.close()
            finally:page.close()
            with open('ocr.txt','wb') as f:
                cp=subprocess.run(['/usr/bin/tesseract','page.png','stdout','-l','kor+eng','--psm','6'],stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.DEVNULL,timeout=8,check=False,close_fds=True)
            need(cp.returncode==0 and Path('ocr.txt').stat().st_size<=64000,'MIXED_OCR')
            r=Path('ocr.txt').read_text('utf-8')
            layer=[dict(x,page=i+1) for x in observations([t],allow_empty=True)]
            image=[dict(x,page=i+1) for x in observations([r],allow_empty=True)]
            need(len(layer)+len(image)<=128,'MIXED_OBSERVATION_LIMIT')
            def make(obs):
                x=review_document(tenant=tenant,source_bytes=raw,registered_sha256=h,observations=obs or [dict(field=k,value=None,page=i+1) for k in sorted(FIELDS)])
                return {k:x[k] for k in ('review_sha256','field_count','issues','status')}
            channels={k:('BOTH' if any(x['field']==k for x in layer) and any(x['field']==k for x in image) else 'TEXT_ONLY' if any(x['field']==k for x in layer) else 'RASTER_ONLY' if any(x['field']==k for x in image) else 'ABSENT') for k in sorted(FIELDS)}
            entry=dict(page=i+1,combined=make(layer+image),text=make(layer),raster=make(image),channels=channels)
            # Separate raster-only review for text/raster conflicts, never replace observations.
            if any(x.startswith('CONFLICT_') for x in entry['combined']['issues']):
                from PIL import Image
                from batch_line_review import split_observations
                def read(crop,lang,mode):
                    ImageOps.expand(crop,border=24,fill=255).save('line.png')
                    with open('line.txt','wb') as f:
                        rr=subprocess.run(['/usr/bin/tesseract','line.png','stdout','-l',lang,'--psm',str(mode)],stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.DEVNULL,timeout=3,check=False,close_fds=True)
                    if rr.returncode or Path('line.txt').stat().st_size>1024:return None
                    return Path('line.txt').read_text('utf-8').strip()
                with Image.open('page.png') as im:
                    entry['raster_line']=make([dict(x,page=i+1) for x in split_observations(im,read,conflicts={x[len('CONFLICT_'):].lower() for x in entry['combined']['issues'] if x.startswith('CONFLICT_')})])
            results.append(entry)
    result=assemble(h,tenant,results)
except (Blocked,FenceError) as e:result={'status':'BLOCKED','code':str(e)}
except Exception:result={'status':'BLOCKED','code':'OCR_WORKER_FAILED'}
print(json.dumps(result,separators=(',',':'),ensure_ascii=True))
