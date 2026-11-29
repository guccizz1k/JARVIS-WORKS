"""2026 LTC monthly contribution comparison, not statutory payroll approval.
Law No. 21690, Art. 9(1), effective 2026-11-27, Addendum Art. 3:
the new ratio rule applies from the insurance contribution month of enactment.
Inputs are independently classified, assessed employee health/LTC amounts,
not gross pay or pay date. No eligibility, relief, allocation, or filing inference.
"""
from fractions import Fraction
import hashlib
import json
import re

LAW='https://www.law.go.kr/lsLinkCommonInfo.do?chrClsCd=010202&lsJoLnkSeq=1028266881'
ADDENDUM='https://law.go.kr/LSW/lsRvsDocListP.do?chrClsCd=010202&lsId=010436&lsRvsGubun=all'
RATES='https://edi.nhis.or.kr/portal/images/popup/20251204_pop01longdesc.html'
RAW_RATIO=Fraction(9448,71900)
# Nonnegative rational half-up to four decimal places; no binary float.
ROUNDED_RATIO=Fraction((RAW_RATIO*10000+Fraction(1,2))//1,10000)
SCOPE='ORDINARY_FULL_MONTH_NO_RELIEF_ASSESSED_EMPLOYEE_CONTRIBUTIONS'

class Blocked(ValueError):pass
def need(ok,code):
    if not ok:raise Blocked(code)
def exact(n):return dict(numerator=n.numerator,denominator=n.denominator)
def digest(o):
    return hashlib.sha256(json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')).hexdigest()

def review(*,tenant,worker,premium_period,assessed_health_krw,
           assessed_ltc_krw,assessment_sha256,scope):
    need(all(type(x) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}',x)
             for x in (tenant,worker)), 'LTC_SCOPE')
    need(type(scope) is str and scope==SCOPE,'LTC_SCOPE')
    need(type(premium_period) is str and re.fullmatch(r'2026-(0[1-9]|1[0-2])',premium_period),'LTC_PERIOD')
    need(type(assessed_health_krw) is int and 1<=assessed_health_krw<=10**9
         and type(assessed_ltc_krw) is int and 0<=assessed_ltc_krw<=10**9,'LTC_AMOUNT')
    need(type(assessment_sha256) is str and re.fullmatch(r'[0-9a-f]{64}',assessment_sha256),'LTC_EVIDENCE')
    month=int(premium_period[-2:])
    ratio=RAW_RATIO if month<=10 else ROUNDED_RATIO
    value=assessed_health_krw*ratio
    # Compare on the supplied employee amount. Final collection/worker
    # allocation and actual agency rounding are still independently assessed.
    candidate=(value//10)*10
    previous=(assessed_health_krw*RAW_RATIO//10)*10
    rounded=(assessed_health_krw*ROUNDED_RATIO//10)*10
    result=dict(schema='KR_LTC_MONTH_REFERENCE_2026_V1',tenant=tenant,worker=worker,
                premium_period=premium_period,policy='PRE_NOVEMBER_EXACT_RATIO' if month<=10 else 'NOVEMBER_ONWARD_ROUNDED_RATIO',
                scope=scope,assessment_sha256=assessment_sha256,
                law_effective_date='2026-11-27',first_rounded_premium_month='2026-11',
                source_urls=[LAW,ADDENDUM,RATES],ratio=exact(ratio),
                assessed_health_krw=assessed_health_krw,assessed_ltc_krw=assessed_ltc_krw,
                exact_reference_krw=exact(value),ten_won_truncated_candidate_krw=candidate,
                old_ratio_candidate_krw=previous,new_ratio_candidate_krw=rounded,
                status='REFERENCE_MATCH_ONLY' if candidate==assessed_ltc_krw else 'AGENCY_DIFFERENCE_REVIEW_REQUIRED',
                requires_human_review=True,statutory_validated=False,
                assessment_authenticity_verified=False,collection_rounding_verified=False,
                payment_authorized=False,production_authorized=False)
    return dict(result,review_sha256=digest(result))
