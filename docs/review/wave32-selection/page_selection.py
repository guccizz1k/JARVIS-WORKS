"""Offline, synthetic-only explicit page selection for a persisted batch review.
Inputs raw, stored_result, result_sha256 and job_id must be resolved by an
authenticated server from the same tenant and committed queue row. A matching
hash is not authentication or independent production authorization.
No OCR rerun, posting, writes, automatic page merging or conflict resolution.
"""
import hashlib
import hmac
import json
from datetime import datetime
from page_batch import validate
from queue_integrity import encode
from review_gates import Blocked, need, digest, utc
from scan_bound import canon
from pinned.naruv_document_review import FIELDS, review_document, ReviewBlocked

ACK = 'SYNTHETIC_PAGE_SELECTION_REVIEW_ONLY'
RECEIPT_FIELDS = {'status','version','build_at','input_sha256','manifest_sha256',
                  'cert_manifest_sha256','engine_exit','adapter_independence_attested',
                  'production_authorized','malware_free_guaranteed'}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def prepare(*, tenant, job_id, raw, registered_sha256, stored_result,
            result_sha256, selected_page, observations, ack):
    need(type(ack) is str and ack == ACK, 'SELECTION_DISABLED')
    need(digest(job_id,32) and digest(registered_sha256) and digest(result_sha256),
         'SELECTION_PINS')
    need(type(raw) is bytes and 0 < len(raw) <= 2*1024*1024 and
         hmac.compare_digest(sha(raw),registered_sha256), 'SELECTION_SOURCE')
    # Exact serialized queue bytes, not an editable client-supplied summary.
    encoded = encode(stored_result)
    need(hmac.compare_digest(sha(encoded),result_sha256), 'SELECTION_RESULT_CHANGED')
    record = json.loads(encoded)
    need(record.get('source_sha256') == registered_sha256 and
         record.get('scan_binding_scope') == 'SYNTHETIC_REVIEW_ONLY', 'SELECTION_SCOPE')
    receipt = record.get('scan_receipt')
    need(type(receipt) is dict and set(receipt)==RECEIPT_FIELDS and
         digest(record.get('scan_receipt_sha256')) and
         hmac.compare_digest(sha(canon(receipt)),record['scan_receipt_sha256']),
         'SELECTION_SCAN_RECEIPT')
    need(receipt['status']=='NO_DETECTION_REVIEW_ONLY' and
         type(receipt['engine_exit']) is int and receipt['engine_exit']==0 and
         type(receipt['version']) is int and 0<receipt['version']<=2**32-1 and
         receipt['input_sha256']==registered_sha256 and
         digest(receipt['manifest_sha256']) and digest(receipt['cert_manifest_sha256']) and
         all(receipt[k] is False for k in ('adapter_independence_attested',
                                          'production_authorized','malware_free_guaranteed')),
         'SELECTION_SCAN_SCOPE')
    try:
        t=datetime.fromisoformat(receipt['build_at'])
    except (ValueError,TypeError):
        raise Blocked('SELECTION_SCAN_TIME') from None
    need(utc(t),'SELECTION_SCAN_TIME')
    # Historical scan evidence only; it does not authorize a fresh scan or import.
    bare={k:v for k,v in record.items() if k not in
          ('scan_receipt','scan_receipt_sha256','scan_binding_scope')}
    validate(bare,registered_sha256,tenant)
    pages=bare['pdf_page_reviews']
    need(type(selected_page) is int and 1<=selected_page<=len(pages),'SELECTION_PAGE')
    p=pages[selected_page-1]['combined']
    need(p['status']=='ORIGINAL_REVIEW_REQUIRED' and p['field_count']==len(FIELDS)
         and p['issues']==[], 'SELECTION_CONFLICT_OR_INCOMPLETE')
    need(type(observations) is list and len(observations)==len(FIELDS)
         and all(type(x) is dict and set(x)=={'field','value','page'}
                 and type(x['field']) is str and x['field'] in FIELDS
                 and type(x['page']) is int and x['page']==selected_page
                 for x in observations), 'SELECTION_OBSERVATIONS')
    need(len({x['field'] for x in observations})==len(FIELDS),'SELECTION_FIELDS')
    try:
        review=review_document(tenant=tenant,source_bytes=raw,
                               registered_sha256=registered_sha256,
                               observations=observations)
    except ReviewBlocked:
        raise Blocked('SELECTION_OBSERVATIONS') from None
    need(review['status']=='ORIGINAL_REVIEW_REQUIRED' and review['issues']==[]
         and review['field_count']==len(FIELDS)
         and hmac.compare_digest(review['review_sha256'],p['review_sha256']),
         'SELECTION_PAGE_PROOF')
    proposal=dict(schema='NARUV_PAGE_SELECTION_V1',tenant=tenant,job_id=job_id,
                  source_sha256=registered_sha256,queue_result_sha256=result_sha256,
                  batch_review_sha256=bare['review_sha256'],page=selected_page,
                  page_review_sha256=p['review_sha256'],
                  fields={x['field']:x['value'] for x in sorted(observations,key=lambda x:x['field'])},
                  status='PAGE_SELECTION_REVIEW_ONLY',requires_human_review=True,
                  selection_authorization_verified=False,live_scan_authorized=False,
                  posting_authorized=False,recognition_authorized=False,
                  automatic_resolution_authorized=False,production_authorized=False)
    return dict(proposal,selection_sha256=sha(canon(proposal)))
