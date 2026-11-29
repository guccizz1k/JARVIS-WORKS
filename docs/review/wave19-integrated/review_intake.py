"""Redacted external review intake. Signed and exact-byte evidence is necessary,
not sufficient to establish actual statutory correctness or physical key custody.
No real customer data, no key material, no external network, no release authorization.
"""
import copy,hashlib,hmac,re
from review_gates import need,digest,Blocked
from independent_receipts import assess,canonical
from trusted_index import read_private,parse

PAYROLL=('worker_scope','payment_date','gross_components','statutory_formula_eligibility','deduction_provider_mapping','qualified_reviewer')
KINDS=('payroll_expert_review','payroll_provider_mapping','offline_key_access','recovery_acl_baseline','historical_provenance')

def sha(b):return hashlib.sha256(b).hexdigest()
def anchor_check(a,pin):
    need(type(a) is dict and set(a)=={'candidate_sha','tenant','worker_ref','period','proposal_sha256','original_receipt_sha256','backup_inventory_sha256','backup_count','key_refs','independent_site_ref','challenge_sha256','acl_reference_sha256','historical_receipt_sha256','provider_mapping_sha256','provider_test_channel_ref','provider_test_case_count'} and digest(pin) and hmac.compare_digest(sha(canonical(a)),pin),'INTAKE_ANCHOR')
    need(digest(a['candidate_sha'],40) and all(type(a[k]) is str and re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}',a[k]) for k in ('tenant','worker_ref','independent_site_ref','provider_test_channel_ref')) and type(a['period']) is str and re.fullmatch(r'2026-(0[1-9]|1[0-2])',a['period']),'INTAKE_SCOPE')
    need(all(digest(a[k]) for k in ('proposal_sha256','original_receipt_sha256','backup_inventory_sha256','challenge_sha256','acl_reference_sha256','historical_receipt_sha256','provider_mapping_sha256')) and type(a['provider_test_case_count']) is int and 1<=a['provider_test_case_count']<=10000 and type(a['backup_count']) is int and 1<=a['backup_count']<=10000,'INTAKE_REFERENCES')
    k=a['key_refs'];need(type(k) is list and 1<=len(k)<=32 and all(digest(v) for v in k) and len(set(k))==len(k),'INTAKE_KEY_REFS')

def templates(anchor,anchor_pin):
    a=copy.deepcopy(anchor);anchor_check(a,anchor_pin)
    base=dict(anchor_sha256=anchor_pin,candidate_sha=a['candidate_sha'],tenant=a['tenant'])
    # Missing entries are deliberately NOT PASS. Only opaque references are used.
    return {
        'payroll_expert_review':dict(base,worker_ref=a['worker_ref'],period=a['period'],proposal_sha256=a['proposal_sha256'],original_receipt_sha256=a['original_receipt_sha256'],checks={k:{'result':'NOT_PROVIDED','basis_sha256':None} for k in PAYROLL},qualification_sha256=None),
        'payroll_provider_mapping':dict(base,worker_ref=a['worker_ref'],period=a['period'],proposal_sha256=a['proposal_sha256'],mapping_sha256=a['provider_mapping_sha256'],channel_ref=a['provider_test_channel_ref'],case_count=a['provider_test_case_count'],mapping_result='NOT_PROVIDED',provider_receipt_sha256=None),
        'offline_key_access':dict(base,inventory_sha256=a['backup_inventory_sha256'],key_refs=a['key_refs'],site_ref=a['independent_site_ref'],challenge_sha256=a['challenge_sha256'],access_assertion='NOT_PROVIDED',offline_evidence_sha256=None),
        'recovery_acl_baseline':dict(base,inventory_sha256=a['backup_inventory_sha256'],restore_count=a['backup_count'],site_ref=a['independent_site_ref'],challenge_sha256=a['challenge_sha256'],acl_reference_sha256=a['acl_reference_sha256'],restoration='NOT_PROVIDED',acl_comparison='NOT_PROVIDED',restore_evidence_sha256=None),
        'historical_provenance':dict(base,historical_receipt_sha256=a['historical_receipt_sha256'],historical_scope='NOT_PROVIDED',provenance_evidence_sha256=None)
    }

def semantic(k,row,template):
    need(type(row) is dict and set(row)==set(template),'INTAKE_ARTIFACT_SCHEMA')
    dynamic={
        'payroll_expert_review':('checks','qualification_sha256'),
        'payroll_provider_mapping':('mapping_result','provider_receipt_sha256'),
        'offline_key_access':('access_assertion','offline_evidence_sha256'),
        'recovery_acl_baseline':('restoration','acl_comparison','restore_evidence_sha256'),
        'historical_provenance':('historical_scope','provenance_evidence_sha256')
    }[k]
    need(all(type(row[n]) is type(v) and row[n]==v for n,v in template.items() if n not in dynamic),'INTAKE_ARTIFACT_BINDING')
    if k=='payroll_expert_review':
        c=row['checks'];need(type(c) is dict and set(c)==set(PAYROLL) and all(type(x) is dict and set(x)=={'result','basis_sha256'} and x['result']=='PASS' and digest(x['basis_sha256']) for x in c.values()) and digest(row['qualification_sha256']),'INTAKE_PAYROLL_CHECKS')
    elif k=='payroll_provider_mapping':need(row['mapping_result']=='PASS' and digest(row['provider_receipt_sha256']),'INTAKE_PROVIDER_CHECK')
    elif k=='offline_key_access':need(row['access_assertion']=='PASS' and digest(row['offline_evidence_sha256']),'INTAKE_OFFLINE_CHECK')
    elif k=='recovery_acl_baseline':need(row['restoration']==row['acl_comparison']=='PASS' and digest(row['restore_evidence_sha256']),'INTAKE_RECOVERY_CHECK')
    else:need(row['historical_scope']=='HISTORICAL_SOURCE_ATTESTED' and digest(row['provenance_evidence_sha256']),'INTAKE_HISTORICAL_CHECK')

def review(*,fd,anchor,anchor_pin,policy,policy_pin,receipts,now):
    a,p,r=copy.deepcopy((anchor,policy,receipts));t=templates(a,anchor_pin)
    res=assess(policy=p,policy_pin=policy_pin,receipts=r,now=now)
    need((p['candidate_sha'],p['tenant'])==(a['candidate_sha'],a['tenant']),'INTAKE_POLICY_SCOPE')
    need(p['requirements']['payroll_provider_mapping']['signer_pin']!=p['requirements']['payroll_expert_review']['signer_pin'],'INTAKE_PROVIDER_INDEPENDENCE')
    findings={}
    for k in KINDS:
        if res['findings'][k]!='SIGNED_ASSERTION_ONLY':findings[k]='BLOCKED_SIGNED_CLAIM';continue
        try:
            raw=read_private(fd,k+'.json',2*1024*1024)
            need(hmac.compare_digest(sha(raw),p['requirements'][k]['artifact_pin']),'INTAKE_ARTIFACT_HASH')
            semantic(k,parse(raw),t[k]);findings[k]='SIGNED_SCOPE_AND_BYTES_MATCH_ONLY'
        except (Blocked,ValueError,TypeError,RecursionError) as e:findings[k]='BLOCKED_'+str(e) if isinstance(e,Blocked) else 'BLOCKED_ARTIFACT_INVALID'
    return dict(status='BLOCKED' if any(v.startswith('BLOCKED') for v in findings.values()) else 'EXTERNAL_REVIEW_REQUIRED',findings=findings,other_release_evidence={k:v for k,v in res['findings'].items() if k not in KINDS},statutory_validated=False,physical_custody_verified=False,release_authorized=False,production_authorized=False)
