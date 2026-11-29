"""Separate narrow synthetic QA ASGI app. Never mounts existing ERP or changes its guards.
Real hosted readiness requires independent deployment and PG17 validation. No startup writes.
All runtime credentials are passed by a trusted caller; this file contains no real credentials.
"""
import base64,binascii,hmac,hashlib,json,re,asyncio
from datetime import datetime,timezone
from fastapi import FastAPI,Request,HTTPException
from fastapi.responses import JSONResponse,HTMLResponse
from starlette.concurrency import run_in_threadpool
from review_gates import need,digest,Blocked
from postconfirm_adjustment import read_proposal
from adjustment_view import render
from trusted_index import load as load_index,parse as parse_index

HEADERS={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'",'Strict-Transport-Security':'max-age=31536000'}
IDENT=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}')
DENIED_ENV=('DATABASE_URL','JW_PG_STAGE_DSN','JW_PG_CI_ROOT_DSN','JW_PG_SOURCE_DSN','JW_PG_TARGET_ADMIN_DSN','SUPABASE_SERVICE_ROLE_KEY','JW_PG_BACKUP_KEY','JW_PG_BACKUP_RO_PASSWORD')

def pin(doc):return hashlib.sha256(json.dumps(doc,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')).hexdigest()

def check_policy(p,expected):
    need(type(p) is dict and set(p)=={'schema','candidate_sha','environment','host','tenant','worker','period','request_id'} and p['schema']=='NARUV_NARROW_QA_V1' and digest(expected) and pin(p)==expected,'QA_POLICY_PIN')
    need(digest(p['candidate_sha'],40) and p['environment'] in ('LOCAL_TLS_FIXTURE','HOSTED_ISOLATED_PG17') and all(type(p[k]) is str and IDENT.fullmatch(p[k]) for k in ('tenant','worker','request_id')) and type(p['period']) is str and re.fullmatch(r'2026-(0[1-9]|1[0-2])',p['period']),'QA_SCOPE')
    h=p['host'];need(type(h) is str and (re.fullmatch(r'localhost:[1-9][0-9]{0,4}',h) if p['environment']=='LOCAL_TLS_FIXTURE' else re.fullmatch(r'[a-z0-9-]+\.onrender\.com',h)),'QA_HOST')
    if p['environment']=='LOCAL_TLS_FIXTURE':need(int(h.split(':')[1])<=65535,'QA_HOST')

def check_runtime(p,env):
    need(not any(env.get(k) for k in DENIED_ENV),'QA_EXTERNAL_CREDENTIALS')
    need(env.get('NARUV_NARROW_QA')=='SYNTHETIC_READ_ONLY' and env.get('NARUV_QA_SHA')==p['candidate_sha'],'QA_RUNTIME')
    if p['environment']=='HOSTED_ISOLATED_PG17':
        need(env.get('RENDER')=='true' and env.get('RENDER_EXTERNAL_HOSTNAME')==p['host'],'QA_RENDER_RUNTIME')
        # No hosted mode until a separately reviewed actual local PG provisioner is available.
        raise Blocked('QA_HOSTED_PROVISIONER_NOT_VERIFIED')

def single(request,name):
    b=name.encode('ascii'); vals=[v for k,v in request.scope['headers'] if k.lower()==b]
    if len(vals)!=1:return None
    try:return vals[0].decode('ascii')
    except UnicodeError:return None

def basic(value,user,password):
    if type(value) is not str or not value.startswith('Basic ') or len(value)>512:return False
    try:
        raw=base64.b64decode(value[6:],validate=True);u,sep,p=raw.partition(b':')
        return bool(sep) and hmac.compare_digest(u,user.encode('ascii')) and hmac.compare_digest(p,password.encode('ascii'))
    except (ValueError,binascii.Error,UnicodeError):return False

def create_app(*,policy,policy_pin,env,basic_user,basic_password,index_args,auth,validated_cursor,verify_identity):
    # Detached JSON snapshot prevents caller mutation after validation.
    p=json.loads(json.dumps(policy));check_policy(p,policy_pin);check_runtime(p,env)
    need(type(basic_user) is str and re.fullmatch(r'[A-Za-z0-9_-]{4,40}',basic_user) and type(basic_password) is str and re.fullmatch(r'[A-Za-z0-9_-]{32,128}',basic_password),'QA_BASIC_CONFIG')
    need(type(index_args) is dict and set(index_args)=={'fd','policy_bytes','policy_pin','expected_index_pin','public_key'},'QA_SIGNED_RESOLVER_REQUIRED')
    # Load inside this factory so a resolver for a different release cannot be injected.
    args=dict(index_args)
    need(type(args['policy_bytes']) is bytes and 0<len(args['policy_bytes'])<=4096,'QA_INDEX_POLICY_SIZE')
    index_policy=parse_index(args['policy_bytes'])
    need(type(index_policy) is dict and index_policy.get('candidate_sha')==p['candidate_sha'],'QA_INDEX_CANDIDATE_MISMATCH')
    resolve_pin=load_index(**args,now=datetime.now(timezone.utc))
    app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
    slots=asyncio.Semaphore(4)
    origin='https://'+p['host'];path='/qa/payroll/'+p['worker']+'/'+p['period']+'/adjustment/'+p['request_id']+'/review'
    def deny(code):return JSONResponse({'detail':'QA_REVIEW_UNAVAILABLE'},status_code=code,headers=HEADERS)
    @app.middleware('http')
    async def boundary(request:Request,call_next):
        # Never trust arbitrary X-Forwarded-* values. ASGI server sets trusted scheme.
        if request.scope.get('scheme')!='https' or single(request,'host')!=p['host']:return deny(400)
        if request.scope.get('query_string') or request.scope.get('raw_path')!=request.url.path.encode('ascii',errors='replace'):return deny(422)
        if request.url.path=='/qa/health' and request.method=='GET':return JSONResponse({'scope':'SYNTHETIC_READ_ONLY','candidate_sha':p['candidate_sha'],'hosted_verified':False},headers=HEADERS)
        if request.url.path!=path or request.method!='POST':return deny(404)
        if not basic(single(request,'authorization'),basic_user,basic_password):
            r=deny(401);r.headers['WWW-Authenticate']='Basic realm="NARUV isolated QA"';return r
        if single(request,'origin')!=origin:return deny(403)
        # This is only a display/access preference; never treated as authorization.
        ua=single(request,'user-agent') or ''
        if not ua or re.search(r'Android|iPhone|iPad|Mobile',ua,re.I):return deny(403)
        csrf=single(request,'x-csrf-token');cookie=single(request,'cookie')
        if not csrf or not cookie or len(csrf)>256 or len(cookie)>2048:return deny(401)
        tokens=[part.strip().split('=',1)[1] for part in cookie.split(';') if part.strip().startswith('__Host-jw_session=')]
        if len(tokens)!=1 or not re.fullmatch(r'[A-Za-z0-9_-]{32,128}',tokens[0]):return deny(401)
        try:
            async with asyncio.timeout(5):
                async for chunk in request.stream():
                    if chunk:return deny(422)
        except Exception:return deny(400)
        def read():
            # Authentication and DB validation must use actual existing callbacks in integration.
            prior=auth(tokens[0],csrf)
            with validated_cursor(tokens[0]) as (cur,identity):
                actor,tenant=verify_identity(identity,csrf)
                if (actor,tenant)!=prior or tenant!=p['tenant']:raise HTTPException(403)
                cur.execute("SET LOCAL statement_timeout='8s'");cur.execute("SET LOCAL lock_timeout='4s'")
                h=resolve_pin(tenant=tenant,worker=p['worker'],period=p['period'],request_id=p['request_id'])
                if not digest(h):raise HTTPException(404)
                return render(read_proposal(cur,tenant=tenant,worker=p['worker'],period=p['period'],request_id=p['request_id'],proposal_pin=h,csrf=csrf))
        try:
            try:await asyncio.wait_for(slots.acquire(),timeout=1)
            except TimeoutError:return deny(503)
            try:return HTMLResponse(await run_in_threadpool(read),headers=HEADERS)
            finally:slots.release()
        except HTTPException as e:return deny(e.status_code if e.status_code in (401,403,404,409,422) else 503)
        except Blocked:return deny(409)
        except Exception:return deny(503)
    return app
