import copy
import itertools
import json
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from clocktrust.cli import sarif
from clocktrust.engine import audit, cycle_nodes, quorum_regions, regression
from clocktrust.model import InputError, load_json, parse_policy, parse_snapshot, timestamp

ROOT = Path(__file__).resolve().parents[1]
P = json.loads((ROOT / 'examples/policy.json').read_text())
S = json.loads((ROOT / 'examples/healthy.json').read_text())
T = timestamp('2026-01-01T12:00:00Z')


def result(policy=P, snapshot=S, t=T):
    return audit(parse_policy(policy), parse_snapshot(snapshot), t)


def rules(report):
    return {x['rule'] for x in report['findings']}


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.p, self.s = copy.deepcopy(P), copy.deepcopy(S)
        self.h = self.s['hosts'][0]
        self.sample = self.h['sources'][0]

    def check(self, code, t=T):
        self.assertIn(code, rules(result(self.p, self.s, t)))

    def test_clean(self):
        r = result()
        self.assertEqual(r['findings'], [])
        self.assertEqual(r['metrics']['core-01']['clock_error_us'], 200)

    def test_future(self): self.check('CT001', timestamp('2026-01-01T11:59:59Z'))
    def test_stale(self): self.check('CT002', timestamp('2026-01-01T12:02:01Z'))
    def test_missing(self):
        self.s['hosts'].pop(0); self.check('CT003'); self.check('CT019')
    def test_unmanaged(self):
        self.h['id'] = 'other'; self.check('CT004')
    def test_unsync(self):
        self.h['synchronized'] = False; self.check('CT005'); self.check('CT019'); self.check('CT022')
    def test_error(self):
        self.h['system_offset_us'] = -5001; self.check('CT006')
    def test_holdover(self):
        self.h['holdover_s'] = 181; self.check('CT007')
    def test_unknown_selected(self):
        self.sample['id'] = 'rogue'; self.check('CT008')
    def test_unknown_unselected(self):
        self.h['sources'][1]['id'] = 'rogue'; self.check('CT009')
    def test_auth(self):
        self.sample['authentication'] = 'none'; self.check('CT010'); self.check('CT011')
    def test_symmetric_opt_in(self):
        self.p['hosts'][0]['require_nts'] = False; self.sample['authentication'] = 'symmetric'
        self.assertNotIn('CT011', rules(result(self.p,self.s)))
    def test_unhealthy(self):
        self.sample['reachable'] = False; self.check('CT012'); self.check('CT010')
    def test_old_sample(self): self.check('CT012', timestamp('2026-01-01T12:01:28Z'))
    def test_bad_stratum(self):
        self.sample['stratum'] = 16; self.check('CT012')
    def test_uncertainty(self):
        self.sample['delay_us'] = 4001; self.check('CT012')
    def test_no_selected(self):
        self.sample['selected'] = False; self.check('CT013')
    def test_multi_selected(self):
        self.h['sources'][1]['selected'] = True; self.check('CT013')
    def test_quorum_not_source_count(self):
        self.h['sources'] = [self.h['sources'][0], self.h['sources'][3]]; self.check('CT014')
    def test_no_intersection(self):
        self.h['sources'][1]['offset_us'] = 10000; self.h['sources'][2]['offset_us'] = -10000; self.check('CT015')
    def test_split_quorum(self):
        self.h['sources'] = self.h['sources'][:3]
        self.h['sources'][0]['offset_us'] = -100; self.h['sources'][1]['offset_us'] = 100
        self.h['sources'][2]['offset_us'] = 0
        self.h['sources'][2]['delay_us'] = 100; self.h['sources'][2]['dispersion_us'] = 100
        # Two overlapping regions touch at 0 in this setup, so widen separation.
        self.h['sources'][0]['offset_us'] = -150; self.h['sources'][1]['offset_us'] = 150
        self.check('CT016')
    def test_selected_disagreement(self):
        self.h['sources'][0]['offset_us'] = 50000; self.h['sources'].pop(3); self.check('CT017')
    def test_cycle(self):
        self.p['sources'][0]['upstream_host'] = 'app-01'; self.check('CT018')
    def test_leap(self):
        self.sample['leap'] = 'insert'; self.check('CT020')
    def test_domain_conflict(self):
        self.h['sources'][3]['offset_us'] = 10000; self.check('CT021'); self.check('CT017')
    def test_upstream_risk(self):
        self.h['root_dispersion_us'] = 99999; self.check('CT022')
    def test_order_independence(self):
        original = result(self.p, self.s)
        self.p['sources'].reverse(); self.p['hosts'].reverse(); self.s['hosts'].reverse()
        for h in self.s['hosts']: h['sources'].reverse()
        self.assertEqual(original, result(self.p,self.s))
    def test_regression(self):
        bad = json.loads((ROOT/'examples/regression.json').read_text()); after = result(P,bad,timestamp(bad['observed_at']))
        self.assertTrue(regression(result(),after)['new'])
        self.assertTrue(regression(after,after)['persistent'])
        self.assertTrue(regression(after,result())['resolved'])
    def test_sarif(self):
        self.sample['authentication']='none'; r=sarif(result(self.p,self.s))
        self.assertEqual(r['version'],'2.1.0'); self.assertTrue(r['runs'][0]['results'])
        self.assertEqual(len(r['runs'][0]['tool']['driver']['rules']),22)


class MathTests(unittest.TestCase):
    def test_closed_boundary(self): self.assertEqual(quorum_regions({'a':[(0,2)],'b':[(2,3)]},2),[(2,2)])
    def test_same_group(self): self.assertEqual(quorum_regions({'a':[(0,3),(1,2)]},2),[])
    def test_disjoint(self): self.assertEqual(quorum_regions({'a':[(0,1),(4,5)],'b':[(0,5)]},2),[(0,1),(4,5)])
    def test_empty(self): self.assertEqual(quorum_regions({},1),[])
    def test_property(self):
        rng=random.Random(149)
        for _ in range(400):
            g={str(i):[tuple(sorted(rng.sample(range(-8,9),2))) for _ in range(rng.randint(1,3))] for i in range(rng.randint(1,5))}
            k=rng.randint(1,6); regions=quorum_regions(g,k)
            for x in range(-17,18):
                expected=sum(any(2*a<=x<=2*b for a,b in rs) for rs in g.values())>=k
                self.assertEqual(expected,any(2*a<=x<=2*b for a,b in regions))
    def test_cycle_nodes(self): self.assertEqual(cycle_nodes({'a':'b','b':'a','c':'a','d':'d','e':'z'}),{'a','b','d'})
    def test_graph_exhaustive(self):
        nodes=('a','b','c')
        for targets in itertools.product((*nodes,None),repeat=3):
            edges={a:b for a,b in zip(nodes,targets) if b is not None}; expected=set()
            for n in nodes:
                cur=edges.get(n)
                for _ in nodes:
                    if cur==n: expected.add(n); break
                    cur=edges.get(cur)
            self.assertEqual(cycle_nodes(edges),expected)


class ValidationTests(unittest.TestCase):
    def test_malformed_policy(self):
        for key,val in [('version',True),('hosts',[]),('max_snapshot_age_s',-1),('sources',[]),('extra',True)]:
            with self.subTest(key=key):
                p=copy.deepcopy(P); p[key]=val
                with self.assertRaises(InputError): parse_policy(p)
    def test_invalid_host_policy(self):
        for key,val in [('id','bad\nname'),('require_nts',1),('min_groups',64),('allowed',['missing']),('allowed',['ntp-a','ntp-a']),('max_error_us',True),('max_stratum',16)]:
            with self.subTest(key=key,val=val):
                p=copy.deepcopy(P); p['hosts'][0][key]=val
                with self.assertRaises(InputError): parse_policy(p)
    def test_bad_sample(self):
        for key,val in [('selected',0),('stratum',17),('offset_us',1.2),('delay_us',-1),('authentication','fake'),('leap',None),('age_s',-1),('id','../../secret')]:
            with self.subTest(key=key):
                s=copy.deepcopy(S);s['hosts'][0]['sources'][0][key]=val
                with self.assertRaises(InputError): parse_snapshot(s)
    def test_duplicate_host_source(self):
        s=copy.deepcopy(S);s['hosts'].append(s['hosts'][0]);
        with self.assertRaises(InputError): parse_snapshot(s)
        s=copy.deepcopy(S);s['hosts'][0]['sources'].append(s['hosts'][0]['sources'][0])
        with self.assertRaises(InputError): parse_snapshot(s)
    def test_unknown_upstream(self):
        p=copy.deepcopy(P);p['sources'][0]['upstream_host']='missing'
        with self.assertRaises(InputError): parse_policy(p)
    def test_invalid_time(self):
        for t in ('2026-02-30T00:00:00Z','2026-01-01T00:00:00+00:00','2026-01-01T00:00:60Z',None):
            with self.subTest(t=t),self.assertRaises(InputError): timestamp(t)
    def test_json_adversarial(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'x.json'
            for raw in (b'{"a":1,"a":2}',b'{"a":NaN}',b'\xff',b'['*2000,b' '* (4*1024*1024+1)):
                with self.subTest(size=len(raw)):
                    p.write_bytes(raw)
                    with self.assertRaises(InputError): load_json(p)
            with self.assertRaises(InputError): load_json(p.with_name('missing'))


class CLITests(unittest.TestCase):
    def call(self,cmd='audit',snapshot='healthy.json',at='2026-01-01T12:00:00Z',extra=()):
        return subprocess.run([sys.executable,'-m','clocktrust',cmd,'--policy',str(ROOT/'examples/policy.json'),'--snapshot',str(ROOT/'examples'/snapshot),'--as-of',at,*extra],capture_output=True,text=True)
    def test_ok(self):
        r=self.call();self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(json.loads(r.stdout)['findings'],[])
    def test_fail(self):
        r=self.call(snapshot='regression.json',at='2026-01-01T12:01:00Z');self.assertEqual(r.returncode,1,r.stderr)
    def test_none(self): self.assertEqual(self.call(snapshot='regression.json',at='2026-01-01T12:01:00Z',extra=['--fail-on','none']).returncode,0)
    def test_invalid(self): self.assertEqual(self.call(at='not a timestamp').returncode,2)
    def test_sarif(self): self.assertEqual(json.loads(self.call(extra=['--format','sarif']).stdout)['version'],'2.1.0')
    def test_compare(self):
        r=self.call('compare','regression.json','2026-01-01T12:01:00Z',['--baseline',str(ROOT/'examples/healthy.json'),'--baseline-as-of','2026-01-01T12:00:00Z','--new-only']);self.assertEqual(r.returncode,1,r.stderr);self.assertTrue(json.loads(r.stdout)['regression']['new'])
    def test_stale_baseline(self):
        r=self.call('compare','regression.json','2026-01-01T12:10:00Z',['--baseline',str(ROOT/'examples/healthy.json'),'--baseline-as-of','2026-01-01T12:09:00Z']);self.assertEqual(r.returncode,2)
    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'report.json';self.assertEqual(self.call(extra=['--output',str(p)]).returncode,0);before=p.read_bytes();self.assertEqual(self.call(extra=['--output',str(p)]).returncode,2);self.assertEqual(p.read_bytes(),before)


if __name__=='__main__': unittest.main()
