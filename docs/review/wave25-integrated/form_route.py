"""Exact registered layout route, review only. No automatic layout guessing.
Keep primary OCR conflicts visible, and attach independent template review.
All trusted catalog entries must bind source, tenant and format. Synthetic QA only.
"""
import copy,hashlib,hmac,json
from review_gates import need,digest,Blocked
from pinned.naruv_document_review import review_document,FIELDS
from form_grid_process import review as grid
from isolated_document import review as primary
from ocr_grid import pin


def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def sha(b):return hashlib.sha256(b).hexdigest()

def review(*,raw,registered,tenant,format,timeout,registration,registration_pin,glyph_profile=None,glyph_profile_pin=None):
    r=copy.deepcopy(registration)
    need(type(r) is dict and set(r)=={'schema','tenant','source_sha256','format','template','template_sha256'} and r['schema']=='NARUV_REGISTERED_FORM_V1' and digest(registration_pin) and hmac.compare_digest(sha(canonical(r)),registration_pin),'FORM_REGISTRATION_PIN')
    need(type(raw) is bytes and digest(registered) and sha(raw)==registered and (r['tenant'],r['source_sha256'],r['format'])==(tenant,registered,format) and format in ('png','jpeg'),'FORM_REGISTRATION_SCOPE')
    need(digest(r['template_sha256']) and pin(r['template'])==r['template_sha256'],'FORM_LAYOUT_PIN')
    need(type(timeout) is int and 2<=timeout<=45,'FORM_DEADLINE')
    # Strict total budget for the two child workers, never use OCR results to choose layout.
    import time
    start=time.monotonic()
    try:p=primary(raw=raw,registered=registered,tenant=tenant,format=format,timeout=min(20,timeout//2))
    except Blocked as e:
        # Only the specific absence of labelled fields permits a separate template
        # candidate. Malformed, timeout and sandbox errors remain hard failures.
        if str(e)!='OCR_NO_LABELLED_FIELDS':raise
        p=review_document(tenant=tenant,source_bytes=raw,registered_sha256=registered,observations=[dict(field=k,value=None,page=1) for k in sorted(FIELDS)])
        p.update(recognition_authorized=False,primary_failure='OCR_NO_LABELLED_FIELDS',network_fence='SOCKET_SYSCALL_DENIAL_ONLY')
    left=int(timeout-(time.monotonic()-start));need(left>=1,'FORM_DEADLINE')
    g=grid(raw,template=r['template'],expected_pin=r['template_sha256'],registered=registered,tenant=tenant,ack='SYNTHETIC_REVIEW_ONLY',timeout=min(45,left),**({} if glyph_profile is None and glyph_profile_pin is None else dict(glyph_profile=glyph_profile,glyph_profile_pin=glyph_profile_pin)))
    need(g['source_sha256']==registered and g['requires_human_review'] is True and g['posting_authorized'] is False,'FORM_GRID_SCOPE')
    # Keep authoritative original result untouched. A different proof is never silently substituted.
    candidate={k:g[k] for k in ('review_sha256','field_count','issues','status','template_sha256')}
    result=dict(p,registered_form_review=candidate,registration_sha256=registration_pin,template_agrees_with_primary=g['review_sha256']==p['review_sha256'],automatic_resolution_authorized=False,production_authorized=False)
    if 'grid_original_review' in g:
        original=g['grid_original_review'];fields=g.get('identifier_recheck_fields')
        need(type(original) is dict and set(original)=={'review_sha256','field_count','issues','status'} and digest(original['review_sha256']) and original['status']=='MANUAL_CORRECTION_REQUIRED' and type(original['field_count']) is int and 0<=original['field_count']<=7 and type(original['issues']) is list and type(fields) is list and 1<=len(fields)<=2 and set(fields)<={'counterparty_id','reference_number'} and len(fields)==len(set(fields)),'FORM_RECHECK_OUTPUT')
        result.update(registered_form_original_review=original,identifier_recheck_fields=fields)
    if glyph_profile is not None or glyph_profile_pin is not None:
        before=g.get('grid_before_glyph_review');status=g.get('glyph_status')
        need(type(before) is dict and set(before)=={'review_sha256','field_count','issues','status'} and digest(before['review_sha256']) and type(before['field_count']) is int and 0<=before['field_count']<=7 and type(before['issues']) is list and all(type(x) is str and len(x)<=128 for x in before['issues']) and before['status'] in ('MANUAL_CORRECTION_REQUIRED','ORIGINAL_REVIEW_REQUIRED') and g.get('glyph_profile_sha256')==glyph_profile_pin and g.get('glyph_scope')=='SYNTHETIC_REGISTERED_FONT_ONLY' and status in ('GLYPH_CANDIDATE_REVIEW_ONLY','GLYPH_UNRESOLVED'),'GLYPH_WORKER_OUTPUT')
        result.update(registered_form_before_glyph_review=before,glyph_profile_sha256=glyph_profile_pin,glyph_status=status,glyph_scope=g['glyph_scope'])
    return result
