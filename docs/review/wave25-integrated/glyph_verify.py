"""Deterministic raster comparison for explicitly registered synthetic font/layout.
Not a learned model, general OCR engine, or permission to replace source observations.
Compare the full printable ASCII repertoire; do not force identifier syntax to select glyphs.
"""
import hashlib, io, json, re
from functools import lru_cache
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont, ImageOps, ImageChops
from review_gates import need, digest
from korean_observations import value

FONT=Path('/usr/share/fonts/truetype/nanum/NanumGothic.ttf')
FONT_SHA='48a28e97b34fc8e5b157657633670cd1b7de126cfc414da65ce9c3d5bc8be733'
ALPHABET=''.join(chr(i) for i in range(33,127))
FIELDS=('counterparty_id','reference_number')

def pin(x):return hashlib.sha256(json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')).hexdigest()
def validate(p,expected):
    need(type(p) is dict and set(p)=={'schema','scope','source_sha256','template_sha256','tenant','font_sha256','font_size_px'} and digest(expected) and pin(p)==expected,'GLYPH_PROFILE_PIN')
    need(p['schema']=='NARUV_GLYPH_PROFILE_V1' and p['scope']=='SYNTHETIC_REGISTERED_FONT_ONLY' and digest(p['source_sha256']) and digest(p['template_sha256']) and type(p['tenant']) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,128}',p['tenant']) and p['font_sha256']==FONT_SHA and type(p['font_size_px']) is int and p['font_size_px']==52,'GLYPH_PROFILE_SCOPE')

def mask(im):return ImageOps.invert(im.convert('L')).point(lambda p:255 if p>=128 else 0)
def trimmed(m):
    b=m.getbbox();return m.crop(b) if b else None

def render(text,font):
    im=Image.new('L',(max(160,int(font.getlength(text))+40),160),255)
    ImageDraw.Draw(im).text((20,20),text,font=font,fill=0)
    return trimmed(mask(im))

def score(a,b):
    if a is None or b is None or abs(a.width-b.width)>2 or abs(a.height-b.height)>2:return 1.0
    w,h=max(a.width,b.width)+4,max(a.height,b.height)+4
    ca=Image.new('L',(w,h));ca.paste(a,(2,2));best=1.
    for x in (-1,0,1):
        for y in (-1,0,1):
            cb=Image.new('L',(w,h));cb.paste(b,(2+x,2+y))
            union=ImageChops.lighter(ca,cb).histogram()[255];diff=ImageChops.difference(ca,cb).histogram()[255]
            best=min(best,diff/union if union else 1.)
    return best

@lru_cache(maxsize=1)
def assets():
    # Load exact pinned bytes from memory; no unpinned font substitution or path reread.
    need(not FONT.is_symlink() and FONT.is_file() and FONT.stat().st_size<=8*1024*1024,'GLYPH_FONT')
    b=FONT.read_bytes();need(hashlib.sha256(b).hexdigest()==FONT_SHA,'GLYPH_FONT_PIN')
    font=ImageFont.truetype(io.BytesIO(b),52)
    return font,{c:render(c,font) for c in ALPHABET}

def recognize(crop,field):
    need(field in FIELDS and 20<=crop.width<=1200 and 20<=crop.height<=400,'GLYPH_CELL')
    m=trimmed(mask(crop))
    if m is None or m.height>80:return None
    # Disjoint vertical runs only; touching or clipped glyphs are not repaired.
    projection=[bool(m.crop((i,0,i+1,m.height)).getbbox()) for i in range(m.width)]
    runs=[];start=None
    for i,on in enumerate(projection+[False]):
        if on and start is None:start=i
        elif not on and start is not None:runs.append((start,i));start=None
    if not 1<=len(runs)<=32:return None
    font,refs=assets();chars=[]
    for a,b in runs:
        g=trimmed(m.crop((a,0,b,m.height)))
        ranked=sorted((score(g,t),s) for s,t in refs.items())
        best,c=ranked[0]
        if best>0.12 or ranked[1][0]-best<0.10:return None
        chars.append(c)
    text=''.join(chars)
    # Whole-string reconstruction preserves spacing and vertical placement. A
    # literal punctuation glyph is recognized before validating identifier syntax.
    if score(m,render(text,font))>0.12 or value(field,text)!=text:return None
    return text
