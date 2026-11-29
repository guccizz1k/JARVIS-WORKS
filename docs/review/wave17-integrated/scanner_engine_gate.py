"""Version/asset gate derived from separately approved engine policy. No network/update.
A successful download or exit code never substitutes for modern signature validation.
"""
import re,hashlib,json
from review_gates import need,digest
NAMES=('main.cvd','daily.cvd','bytecode.cvd')

def pin(doc):return hashlib.sha256(json.dumps(doc,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')).hexdigest()

def assess(*,policy,policy_pin,version_output,engine_sha,available,verified):
    need(type(policy) is dict and set(policy)=={'schema','approved_version','engine_sha256'} and policy['schema']=='NARUV_SCANNER_ENGINE_POLICY_V1' and digest(policy_pin) and pin(policy)==policy_pin,'ENGINE_POLICY_PIN')
    need(type(policy['approved_version']) is str and re.fullmatch(r'1\.5\.[0-9]{1,3}',policy['approved_version']) and int(policy['approved_version'].split('.')[-1])>=5 and digest(policy['engine_sha256']),'ENGINE_POLICY_VERSION')
    need(type(version_output) is str and len(version_output)<=256 and digest(engine_sha),'ENGINE_OBSERVATION')
    m=re.fullmatch(r'ClamAV (1\.5\.[0-9]{1,3})(?:/[^\r\n]{1,200})?\s*',version_output)
    need(type(available) is list and all(type(x) is str for x in available) and len(set(available))==len(available) and set(available)<=set(NAMES)|{n+'.sign' for n in NAMES},'ENGINE_ASSETS')
    need(type(verified) is dict and set(verified)<=set(NAMES) and all(type(x) is bool for x in verified.values()),'ENGINE_VERIFIED')
    reasons=[]
    if not m or m[1]!=policy['approved_version']:reasons.append('ENGINE_PATCH_NOT_APPROVED')
    if engine_sha!=policy['engine_sha256']:reasons.append('ENGINE_BINARY_PIN_MISMATCH')
    missing=sorted((set(NAMES)|{n+'.sign' for n in NAMES})-set(available))
    if missing:reasons.append('SIGNATURE_ASSET_MISSING')
    if set(verified)!=set(NAMES) or not all(verified.values()):reasons.append('DETACHED_SIGNATURE_NOT_VERIFIED')
    return dict(status='BLOCKED' if reasons else 'ENGINE_ASSERTIONS_MATCH_ONLY',reasons=reasons,missing=missing,scan_authorized=False,production_authorized=False)
