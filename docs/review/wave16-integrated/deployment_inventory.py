"""Classify actual provider deployment metadata without generating network load.
A matching commit still requires isolated fixture and authorization evidence.
"""
from review_gates import need,digest
import re

def assess(*,candidate,services):
    need(digest(candidate,40) and type(services) is list and 1<=len(services)<=100,'DEPLOY_INVENTORY')
    seen=set();matches=[];older=[]
    for s in services:
        need(type(s) is dict and set(s)=={'service','deployment','sha','status','plan'} and all(type(s[k]) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,128}',s[k]) for k in ('service','deployment','status','plan')) and digest(s['sha'],40) and s['service'] not in seen,'DEPLOY_ROW')
        seen.add(s['service'])
        if s['sha']==candidate and s['status']=='live':matches.append(s['service'])
        else:older.append(s['service'])
    return dict(status='TARGET_METADATA_MATCH_ONLY' if matches else 'BLOCKED_NO_LIVE_CANDIDATE',matching_services=matches,nonmatching_services=older,authenticated_fixture_verified=False,load_authorized=False,production_authorized=False)
