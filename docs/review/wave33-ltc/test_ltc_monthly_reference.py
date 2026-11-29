"""Reference arithmetic plus effective-month and authority regressions."""
import unittest
from fractions import Fraction
from ltc_monthly_reference import review,Blocked,SCOPE,RAW_RATIO,ROUNDED_RATIO,digest

def inputs(**kw):
    a=dict(tenant='ci-a',worker='fixture-worker',premium_period='2026-11',
           assessed_health_krw=36910,assessed_ltc_krw=4840,assessment_sha256='a'*64,scope=SCOPE)
    a.update(kw)
    return a

class Ltc(unittest.TestCase):
    def test_ratio(self):
        self.assertEqual(RAW_RATIO,Fraction(2362,17975))
        self.assertEqual(ROUNDED_RATIO,Fraction(657,5000))
    def test_october(self):
        r=review(**inputs(premium_period='2026-10',assessed_ltc_krw=4850))
        self.assertEqual(r['ten_won_truncated_candidate_krw'],4850)
        self.assertEqual(r['policy'],'PRE_NOVEMBER_EXACT_RATIO')
        self.assertEqual(r['status'],'REFERENCE_MATCH_ONLY')
    def test_november(self):
        r=review(**inputs())
        self.assertEqual(r['ten_won_truncated_candidate_krw'],4840)
        self.assertEqual(r['policy'],'NOVEMBER_ONWARD_ROUNDED_RATIO')
        self.assertEqual(r['old_ratio_candidate_krw'],4850)
        self.assertEqual(r['new_ratio_candidate_krw'],4840)
    def test_all_months(self):
        for m in range(1,13):
            r=review(**inputs(premium_period=f'2026-{m:02}'))
            self.assertEqual(r['ten_won_truncated_candidate_krw'],4850 if m<=10 else 4840)
    def test_agency_mismatch(self):
        r=review(**inputs(assessed_ltc_krw=4850))
        self.assertEqual(r['status'],'AGENCY_DIFFERENCE_REVIEW_REQUIRED')
        self.assertFalse(r['payment_authorized'])
    def test_exact_no_float(self):
        r=review(**inputs())
        self.assertEqual(Fraction(**r['exact_reference_krw']),Fraction(2424987,500))
    def test_proof_and_authority(self):
        r=review(**inputs())
        for k in ('statutory_validated','assessment_authenticity_verified','collection_rounding_verified','payment_authorized','production_authorized'):
            self.assertIs(r[k],False)
        self.assertIs(r['requires_human_review'],True)
        h=r.pop('review_sha256')
        self.assertEqual(h,digest(r))
    def test_scope_tenant_worker_and_evidence_binding(self):
        base=review(**inputs())['review_sha256']
        for k,v in [('tenant','ci-b'),('worker','different'),('assessment_sha256','b'*64),('premium_period','2026-12'),('assessed_ltc_krw',4850)]:
            self.assertNotEqual(review(**inputs(**{k:v}))['review_sha256'],base)
    def test_invalid_period(self):
        for m in ('2025-11','2027-01','2026-00','2026-13','2026-11-27',True):
            with self.assertRaisesRegex(Blocked,'LTC_PERIOD'):review(**inputs(premium_period=m))
    def test_invalid_amount(self):
        for k,v in [('assessed_health_krw',0),('assessed_health_krw',True),('assessed_health_krw',1.0),('assessed_health_krw',10**9+1),('assessed_ltc_krw',-1),('assessed_ltc_krw',False)]:
            with self.assertRaisesRegex(Blocked,'LTC_AMOUNT'):review(**inputs(**{k:v}))
    def test_invalid_evidence_and_scope(self):
        for k,v,code in [('assessment_sha256','z'*64,'LTC_EVIDENCE'),('scope','RELIEF','LTC_SCOPE'),('tenant','../other','LTC_SCOPE'),('worker',True,'LTC_SCOPE')]:
            with self.assertRaisesRegex(Blocked,code):review(**inputs(**{k:v}))
    def test_rounding_boundary_sweep(self):
        for amount in range(35950,359501,10):
            for period,num,den in [('2026-10',9448,71900),('2026-11',1314,10000)]:
                r=review(**inputs(premium_period=period,assessed_health_krw=amount))
                self.assertEqual(r['ten_won_truncated_candidate_krw'],(amount*num//(den*10))*10)
