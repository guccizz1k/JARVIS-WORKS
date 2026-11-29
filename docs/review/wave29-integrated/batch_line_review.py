"""Bounded label/value geometry cross-check, no fixed row positions or font profiles.
Two Tesseract views are correlated, not independent engines. Review only.
"""
import re
from PIL import Image,ImageOps
from korean_observations import LABELS,value
from review_gates import need

def runs(bits):
    out=[];start=None
    for i,on in enumerate(list(bits)+[False]):
        if on and start is None:start=i
        elif not on and start is not None:out.append((start,i));start=None
    return out

def split_observations(img,read,*,conflicts):
    need(img.mode=='L' and 0<img.width*img.height<=12_000_000,'LINE_DIMENSIONS')
    mask=img.point(lambda p:255 if p<128 else 0)
    _,ys=mask.getprojection();rows=[(a,b) for a,b in runs(ys) if 15<=b-a<=120]
    if not 1<=len(rows)<=12:return []
    out=[]
    for y,z in rows:
        band=mask.crop((0,y,img.width,z));xs,_=band.getprojection();rr=runs(xs)
        if not 2<=len(rr)<=128:continue
        gaps=sorted(((b-c,c,b) for (_,c),(b,_) in zip(rr,rr[1:])),reverse=True)[:3]
        candidates=[]
        for gap,a,b in gaps:
            if gap<5:continue
            mid=(a+b)//2;left=img.crop((rr[0][0],y,mid,z));right=img.crop((mid,y,rr[-1][1],z))
            if min(left.width,right.width)<10:continue
            labels=[read(left,'kor',m) for m in (8,13)]
            if labels[0]!=labels[1] or type(labels[0]) is not str:continue
            m=re.fullmatch(r'([^:：]{1,32})[:：]',labels[0].strip())
            field=LABELS.get(m[1].strip()) if m else None
            if not field:continue
            lang='kor' if field=='document_kind' else 'eng'
            larger=right.resize((right.width*2,right.height*2),Image.Resampling.LANCZOS)
            modes=(8,13) if field in conflicts and field in ('counterparty_id','reference_number') else (7,7)
            reads=[read(v,lang,m) for v,m in zip((right,larger),modes)]
            vals=[value(field,s) if type(s) is str else None for s in reads]
            candidates.append((field,vals[0] if vals[0] is not None and vals[0]==vals[1] else None))
        # Do not select one of competing label splits. Preserve each observation.
        for k,v in candidates:out.append(dict(field=k,value=v,page=1))
    need(len(out)<=128,'LINE_OBSERVATION_LIMIT');return out
