"""Compose two independently pinned policies only for the same candidate and host.
This cannot enable hosted mode; provider trust and deployment acceptance are external.
"""
import copy
from review_gates import need,Blocked
from ingress_boundary import Boundary,authorize
from qa_readonly import check_policy

def compose(app,*,qa_policy,qa_pin,ingress,proxy_headers_disabled):
    q=copy.deepcopy(qa_policy);kw=copy.deepcopy(ingress)
    check_policy(q,qa_pin)
    p,_,_=authorize(**kw)
    need((p['candidate_sha'],p['host'])==(q['candidate_sha'],q['host']),'INGRESS_QA_BINDING')
    need(q['environment']=='LOCAL_TLS_FIXTURE' and p['scope']=='LOCAL_PROXY_FIXTURE','HOSTED_INGRESS_NOT_VERIFIED')
    return Boundary(app,proxy_headers_disabled=proxy_headers_disabled,**kw)
