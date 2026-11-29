"""Candidate trusted ingress for a separate synthetic QA app. Not a Render deployment.
The ASGI server MUST disable automatic proxy header rewriting. A pinned, independently
signed provider-specific contract is mandatory; a local fixture cannot assert hosted trust.
"""
import copy, hashlib, hmac, ipaddress, json, re
from datetime import datetime, timezone, timedelta
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from review_gates import need, digest, utc, Blocked

def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def sha(b):return hashlib.sha256(b).hexdigest()
def ip(s):
    try:return str(ipaddress.ip_address(s)) if type(s) is str else None
    except ValueError:return None

def authorize(*,policy,policy_pin,claim,public_key,signature,probe_artifact,now,environment):
    p,c=copy.deepcopy((policy,claim))
    need(type(p) is dict and set(p)=={'schema','scope','candidate_sha','service','deployment','host','peers','signer_pin','max_age_seconds','probe_artifact_pin'} and p['schema']=='NARUV_INGRESS_V1' and digest(policy_pin) and hmac.compare_digest(sha(canonical(p)),policy_pin),'INGRESS_POLICY')
    need(environment in ('LOCAL_PROXY_FIXTURE','HOSTED_QA') and p['scope']==environment and digest(p['candidate_sha'],40) and digest(p['signer_pin']) and type(p['max_age_seconds']) is int and 1<=p['max_age_seconds']<=3600,'INGRESS_SCOPE')
    need(all(type(p[k]) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,128}',p[k]) for k in ('service','deployment')),'INGRESS_DEPLOYMENT')
    need(type(p['host']) is str and (re.fullmatch(r'[a-z0-9-]+\.onrender\.com',p['host']) if environment=='HOSTED_QA' else re.fullmatch(r'localhost:[1-9][0-9]{0,4}',p['host'])),'INGRESS_HOST')
    peers=p['peers'];need(type(peers) is list and 1<=len(peers)<=32 and all(type(x) is str and ip(x)==x for x in peers) and len(set(peers))==len(peers),'INGRESS_PEERS')
    if environment=='LOCAL_PROXY_FIXTURE':need(int(p['host'].split(':')[1])<=65535,'INGRESS_HOST')
    else:need(all(not (ipaddress.ip_address(x).is_loopback or ipaddress.ip_address(x).is_unspecified or ipaddress.ip_address(x).is_multicast) for x in peers),'INGRESS_HOSTED_PEERS')
    need(type(probe_artifact) is bytes and 0<len(probe_artifact)<=65536 and digest(p['probe_artifact_pin']) and hmac.compare_digest(sha(probe_artifact),p['probe_artifact_pin']),'INGRESS_ARTIFACT_PIN')
    need(type(c) is dict and set(c)=={'policy_pin','observed_at','expires_at','tls_redirect_verified','proto_overwrite_verified','direct_bypass_denied','probe_artifact_sha256'} and c['policy_pin']==policy_pin and c['probe_artifact_sha256']==p['probe_artifact_pin'] and all(c[k] is True for k in ('tls_redirect_verified','proto_overwrite_verified','direct_bypass_denied')),'INGRESS_PROBE')
    try:a,z=(datetime.fromisoformat(c[k]) for k in ('observed_at','expires_at'))
    except (ValueError,TypeError):raise Blocked('INGRESS_TIME') from None
    need(utc(now) and utc(a) and utc(z) and a<=now<=z and timedelta(0)<z-a<=timedelta(seconds=p['max_age_seconds']),'INGRESS_TIME')
    need(type(public_key) is bytes and len(public_key)==32 and hmac.compare_digest(sha(public_key),p['signer_pin']) and type(signature) is bytes and len(signature)==64,'INGRESS_SIGNER')
    try:Ed25519PublicKey.from_public_bytes(public_key).verify(signature,b'NARUV_INGRESS_PROBE_V1\0'+bytes.fromhex(policy_pin)+canonical(c))
    except (InvalidSignature,ValueError):raise Blocked('INGRESS_SIGNATURE') from None
    return p,a,z

class Boundary:
    def __init__(self,app,*,proxy_headers_disabled,**kw):
        need(proxy_headers_disabled is True,'INGRESS_SERVER_PROXY_HEADERS_MUST_BE_DISABLED')
        self.app=app;self.p,self.a,self.z=authorize(**kw)
    async def __call__(self,scope,receive,send):
        if scope['type']=='lifespan':return await self.app(scope,receive,send)
        if scope['type']=='websocket':return await send({'type':'websocket.close','code':1008})
        async def deny():
            await send({'type':'http.response.start','status':403,'headers':[(b'cache-control',b'no-store'),(b'content-type',b'application/json')]})
            await send({'type':'http.response.body','body':b'{"detail":"INGRESS_DENIED"}'})
        if scope['type']!='http':return
        # The raw socket peer is meaningful only when the server has not already
        # rewritten scope.client/scheme from arbitrary forwarded headers.
        client=scope.get('client');headers=scope.get('headers',[])
        def vals(n):return [v for k,v in headers if k.lower()==n]
        if not (self.a<=datetime.now(timezone.utc)<=self.z and type(client) in (tuple,list) and len(client)==2 and ip(client[0]) in self.p['peers'] and scope.get('scheme')=='http' and vals(b'host')==[self.p['host'].encode('ascii')] and vals(b'x-forwarded-proto')==[b'https']):return await deny()
        # The candidate deliberately rejects alternative forwarding semantics.
        if any(vals(n) for n in (b'forwarded',b'x-forwarded-host',b'x-forwarded-port')):return await deny()
        forwarded=dict(scope,scheme='https',headers=[(k,v) for k,v in headers if not k.lower().startswith(b'x-forwarded-')])
        return await self.app(forwarded,receive,send)
