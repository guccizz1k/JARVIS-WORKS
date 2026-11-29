"""Verify exact referenced evidence bytes after Wave19's signed semantic review.
No real identity, legal correctness, physical possession or release is attested.
Supply a separate private directory of redacted artifacts named by digest.
"""
import os,stat,hashlib,copy
from review_gates import need,digest,Blocked
from trusted_index import read_private,parse
from review_intake import review,KINDS,PAYROLL

def references(k,row):
    if k=='payroll_expert_review':return {'proposal':row['proposal_sha256'],'original_receipt':row['original_receipt_sha256'],'qualification':row['qualification_sha256'],**{n:row['checks'][n]['basis_sha256'] for n in PAYROLL}}
    if k=='payroll_provider_mapping':return {'mapping':row['mapping_sha256'],'provider_receipt':row['provider_receipt_sha256']}
    if k=='offline_key_access':return {'inventory':row['inventory_sha256'],'challenge':row['challenge_sha256'],'offline_evidence':row['offline_evidence_sha256']}
    if k=='recovery_acl_baseline':return {'inventory':row['inventory_sha256'],'challenge':row['challenge_sha256'],'acl_reference':row['acl_reference_sha256'],'restore_evidence':row['restore_evidence_sha256']}
    return {'historical_receipt':row['historical_receipt_sha256'],'provenance':row['provenance_evidence_sha256']}

def check(*,artifact_fd,leaf_fd,anchor,anchor_pin,policy,policy_pin,receipts,now):
    a,p,r=copy.deepcopy((anchor,policy,receipts))
    first=review(fd=artifact_fd,anchor=a,anchor_pin=anchor_pin,policy=p,policy_pin=policy_pin,receipts=r,now=now)
    st=os.fstat(leaf_fd);at=os.fstat(artifact_fd)
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700 and (st.st_dev,st.st_ino)!=(at.st_dev,at.st_ino),'LEAF_DIRECTORY')
    seen={};findings={};expected=set()
    for k in KINDS:
        if first['findings'][k]!='SIGNED_SCOPE_AND_BYTES_MATCH_ONLY':findings[k]={'review':'BLOCKED_PARENT'};continue
        raw=read_private(artifact_fd,k+'.json',2*1024*1024)
        need(hashlib.sha256(raw).hexdigest()==p['requirements'][k]['artifact_pin'],'LEAF_PARENT_CHANGED')
        refs=references(k,parse(raw));f={}
        for name,h in refs.items():
            need(digest(h),'LEAF_PIN');expected.add(h+'.json')
            if h not in seen:
                try:
                    b=read_private(leaf_fd,h+'.json',2*1024*1024)
                    seen[h]='BYTES_MATCH_ONLY' if hashlib.sha256(b).hexdigest()==h else 'BLOCKED_HASH'
                except Blocked:seen[h]='BLOCKED_MISSING_OR_UNSAFE'
            f[name]=seen[h]
        findings[k]=f
    actual=set(os.listdir(leaf_fd));extra=actual-expected
    return dict(status='EXTERNAL_REVIEW_REQUIRED' if not extra and all(v=='BYTES_MATCH_ONLY' for f in findings.values() for v in f.values()) else 'BLOCKED',findings=findings,unexpected_count=len(extra),other_release_evidence=first['other_release_evidence'],statutory_validated=False,physical_custody_verified=False,release_authorized=False,production_authorized=False)
