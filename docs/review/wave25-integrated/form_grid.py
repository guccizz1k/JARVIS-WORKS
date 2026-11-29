"""Explicit template for separate field cells in a synthetic raster form.
No learned layout or automatic field assignment. Two OCR passes are not independent engines.
Strict template hash and original source hash; never automatically post or approve.
"""
import hashlib,json,io,os,subprocess,tempfile,warnings
from pathlib import Path
from PIL import Image,ImageOps,ImageChops,ImageFilter
from review_gates import need,digest,Blocked
from korean_observations import value
from pinned.naruv_document_review import review_document,FIELDS

def pin(x):return hashlib.sha256(json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()

def observations(raw,template,expected_pin,read,*,recheck=None,glyph=None):
    need(type(template) is dict and set(template)=={'width','height','cells'} and digest(expected_pin) and pin(template)==expected_pin,'GRID_TEMPLATE_PIN')
    w,h=template['width'],template['height'];need(type(w) is int and type(h) is int and 1<=w<=3000 and 1<=h<=3000 and w*h<=6_000_000,'GRID_DIMENSIONS')
    cells=template['cells'];need(type(cells) is dict and set(cells)==FIELDS,'GRID_FIELDS');boxes=[]
    for box in cells.values():
        need(type(box) is list and len(box)==4 and all(type(x) is int for x in box),'GRID_BOX');x,y,x2,y2=box
        need(0<=x<x2<=w and 0<=y<y2<=h and 20<=x2-x<=1200 and 20<=y2-y<=400,'GRID_BOX')
        need(not any(x<b[2] and x2>b[0] and y<b[3] and y2>b[1] for b in boxes),'GRID_OVERLAP');boxes.append(box)
    need(type(raw) is bytes and 0<len(raw)<=2*1024*1024,'GRID_INPUT')
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error',Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(raw)) as img:
                need(img.format in ('PNG','JPEG') and img.size==(w,h) and getattr(img,'n_frames',1)==1,'GRID_IMAGE');img.verify()
            with Image.open(io.BytesIO(raw)) as img:
                img=ImageOps.autocontrast(ImageOps.grayscale(img));out=[]
                for field,box in sorted(cells.items()):
                    crop=img.crop(box);lang='kor+eng' if field=='document_kind' else 'eng'
                    if glyph is not None and field in ('counterparty_id','reference_number'):
                        from glyph_verify import recognize
                        glyph[field]=recognize(crop,field)
                    # Trim whitespace from the independently pinned value cell only.
                    identifier=field in ('counterparty_id','reference_number')
                    if identifier:
                        crop=crop.filter(ImageFilter.MedianFilter(3))
                    bounds=ImageChops.invert(crop).point(lambda p:255 if p>(100 if identifier else 60) else 0).getbbox()
                    if bounds is None:
                        out.append(dict(field=field,value=None,page=1));continue
                    crop=crop.crop(bounds)
                    original_crop=crop
                    if identifier:
                        crop=crop.resize((crop.width*2,crop.height*2),Image.Resampling.LANCZOS)
                    # Separate grayscale/binary views, no substitutions or character whitelist.
                    mode=8 if field in ('counterparty_id','reference_number') else 7
                    readings=[]
                    for view in (crop,crop.point(lambda p:255 if p>180 else 0)):
                        v=read(view,lang,mode);readings.append(value(field,v) if type(v) is str else None)
                    out.extend(dict(field=field,value=v,page=1) for v in readings)
                    # A distinct candidate only when both baseline views are invalid.
                    # Never replace a valid observation or resolve conflicting valid values.
                    if recheck is not None and identifier and readings==[None,None]:
                        larger=original_crop.resize((original_crop.width*3,original_crop.height*3),Image.Resampling.LANCZOS)
                        alternatives=[]
                        for image,psm in ((crop,7),(larger,8)):
                            for view in (image,image.point(lambda p:255 if p>180 else 0)):
                                v=read(view,lang,psm);alternatives.append(value(field,v) if type(v) is str else None)
                        if alternatives[0] is not None and all(v==alternatives[0] for v in alternatives):
                            recheck[field]=alternatives[0]
                return out
    except (OSError,Image.DecompressionBombWarning,Image.DecompressionBombError):raise Blocked('GRID_IMAGE') from None

def review(raw,*,template,expected_pin,registered,tenant,read,glyph_profile=None,glyph_profile_pin=None):
    need(type(raw) is bytes and digest(registered) and hashlib.sha256(raw).hexdigest()==registered,'DOC_SOURCE_CHANGED')
    glyph=None
    if glyph_profile is not None or glyph_profile_pin is not None:
        from glyph_verify import validate
        validate(glyph_profile,glyph_profile_pin)
        need((glyph_profile['source_sha256'],glyph_profile['template_sha256'],glyph_profile['tenant'])==(registered,expected_pin,tenant),'GLYPH_PROFILE_BINDING')
        glyph={}
    recheck={};obs=observations(raw,template,expected_pin,read,recheck=recheck,glyph=glyph)
    original=review_document(tenant=tenant,source_bytes=raw,registered_sha256=registered,observations=obs)
    r=original
    if recheck:
        candidate=[x for x in obs if x['field'] not in recheck]+[dict(field=k,value=v,page=1) for k,v in sorted(recheck.items())]
        r=review_document(tenant=tenant,source_bytes=raw,registered_sha256=registered,observations=candidate)
        r=dict(r,grid_original_review={k:original[k] for k in ('review_sha256','field_count','issues','status')},identifier_recheck_fields=sorted(recheck))
    if glyph is not None:
        # Preserve the earlier complete proof, even if the new separate candidate differs.
        before={k:r[k] for k in ('review_sha256','field_count','issues','status')}
        matched=set(glyph)=={'counterparty_id','reference_number'} and all(type(v) is str for v in glyph.values())
        extra={k:v for k,v in r.items() if k in ('grid_original_review','identifier_recheck_fields')}
        if matched:
            candidate=[x for x in obs if x['field'] not in glyph]+[dict(field=k,value=v,page=1) for k,v in sorted(glyph.items())]
            r=review_document(tenant=tenant,source_bytes=raw,registered_sha256=registered,observations=candidate)
            r=dict(r,**extra)
        r=dict(r,grid_before_glyph_review=before,glyph_profile_sha256=glyph_profile_pin,glyph_status='GLYPH_CANDIDATE_REVIEW_ONLY' if matched else 'GLYPH_UNRESOLVED',glyph_scope='SYNTHETIC_REGISTERED_FONT_ONLY')
    return dict(r,template_sha256=expected_pin,recognition_authorized=False,production_authorized=False)
