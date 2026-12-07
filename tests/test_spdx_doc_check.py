import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from spdx_doc_check import (InputError, check_document, compute_verification_code,
    evaluate_cisa_2026, load_spdx_bytes, parse_license_expression, split_tool_creator)

EXPECTED_PROFILE = 'samples/valid.json cisa-2026 present: SBOM Author - Tool: demo-1.0\nsamples/valid.json cisa-2026 missing: SBOM Author Signature - no SPDX 2.3.1 field; signature is external\nsamples/valid.json cisa-2026 present: SBOM Data Format Name - SPDX\nsamples/valid.json cisa-2026 present: SBOM Data Format Version - 2.3\nsamples/valid.json cisa-2026 missing: SBOM Generation Context - no Annex L.2 lifecycle keyword in creationInfo.comment\nsamples/valid.json cisa-2026 present: SBOM Timestamp - 2026-11-28T12:00:00Z\nsamples/valid.json cisa-2026 present: SBOM Tool Name - demo (last-hyphen split heuristic)\nsamples/valid.json cisa-2026 present: SBOM Tool Version - 1.0 (last-hyphen split heuristic)\nsamples/valid.json cisa-2026 present: SBOM Version - documentNamespace approximation (https://example.com/spdx/demo-1)\nsamples/valid.json cisa-2026 missing: Component Producer - packages[].originator (clause 7.6)\nsamples/valid.json cisa-2026 missing: Component Dependency Relationship - no DEPENDS_ON relationship\nsamples/valid.json cisa-2026 missing: Component Hash Value - packages[].checksums[].checksumValue (clause 7.10)\nsamples/valid.json cisa-2026 missing: Component Hash Algorithm - packages[].checksums[].algorithm (clause 7.10)\nsamples/valid.json cisa-2026 missing: Component Identifiers - packages[].externalRefs[] (clause 7.21)\nsamples/valid.json cisa-2026 missing: Component License - packages[].licenseConcluded or licenseDeclared (clauses 7.13, 7.15)\nsamples/valid.json cisa-2026 present: Component Name - packages[].name (clause 7.1)\nsamples/valid.json cisa-2026 missing: Component Version - packages[].versionInfo (clause 7.3; Annex L.2 prints 7.1 in error)\nsamples/valid.json cisa-2026 info: NOASSERTION cannot distinguish unknown information from withheld information\nsamples/valid.json cisa-2026 info: created value is acceptable under RFC 9557 only in the SPDX subset form (YYYY-MM-DDThh:mm:ssZ)\nsamples/valid.json: 0 errors, 0 warnings, 2 info\n'
BASE = json.loads(Path('samples/valid.json').read_text())
def base(): return copy.deepcopy(BASE)
def rules(d): return {x.rule_id for x in check_document(d)}
def run(*args): return subprocess.run([sys.executable, '-B', '-m', 'spdx_doc_check', *args], capture_output=True, text=True)

class CheckerTests(unittest.TestCase):
    def test_base_document_zero_findings(self):
        self.assertEqual(check_document(base()), [])
    def test_schema_gap_probes_p02_to_p14(self):
        for key, value, rule in [('dataLicense','MIT','spdx-6.2'),('SPDXID','bad','spdx-6.3'),('documentNamespace','x#y','spdx-6.5'),('spdxVersion','x','spdx-6.1')]:
            d=base(); d[key]=value; self.assertIn(rule, rules(d))
        d=base(); d['packages'][0]['packageVerificationCode']={}; self.assertIn('spdx-7.8', rules(d))
        d=base(); d['packages'][0]['licenseConcluded']='MIT AND'; self.assertIn('spdx-annex-d', rules(d))
        probes = [
            ({'packages': [base()['packages'][0], dict(base()['packages'][0])]}, 'spdx-7.2'),
            ({'documentDescribes': ['SPDXRef-missing']}, 'spdx-11.1'),
            ({'relationships': [{'spdxElementId': 'SPDXRef-missing', 'relationshipType': 'DEPENDS_ON', 'relatedSpdxElement': 'NONE'}]}, 'spdx-11.1'),
            ({'files': [{'SPDXID': 'SPDXRef-f', 'fileName': 'f', 'checksums': [{'algorithm': 'MD5', 'checksumValue': 'ab'}]}]}, 'spdx-8.4'),
            ({'creationInfo': {'created': '2026-11-28T12:00:00Z', 'creators': ['nobody']}}, 'spdx-6.8'),
            ({'packages': [dict(base()['packages'][0], checksums=[{'algorithm': 'SHA1', 'checksumValue': 'ABCDEF'}])]}, 'spdx-7.10'),
            ({'packages': [dict(base()['packages'][0], downloadLocation='not a url')]}, 'spdx-7.7'),
        ]
        for changes, rule in probes:
            d = base(); d.update(changes)
            self.assertTrue(any(f.rule_id == rule and f.severity == 'error' for f in check_document(d)), rule)
    def test_schema_covered_probes_p15_to_p21(self):
        d=base(); d['creationInfo']['created']='2026-02-30T12:00:00Z'; self.assertIn('spdx-6.9', rules(d))
        d=base(); d['relationships']=[{'spdxElementId':'SPDXRef-DOCUMENT','relatedSpdxElement':'NONE','relationshipType':'LIKES'}]
        self.assertIn('AMENDS', str(check_document(d))); self.assertIn('VARIANT_OF', str(check_document(d)))
        from spdx_doc_check import RELATIONS
        probes = [({'creationInfo': dict(base()['creationInfo'], created='2026-11-28T12:00:00.1Z')}, 'spdx-6.9'),
                  ({'packages': [dict(base()['packages'][0], SPDXID='SPDXRef-a_b')]}, 'spdx-7.2'),
                  ({'packages': [dict(base()['packages'][0], checksums=[{'algorithm':'SHA256','checksumValue':'xyz'}])]}, 'spdx-7.10'),
                  ({'relationships': [{'spdxElementId':'SPDXRef-DOCUMENT','relatedSpdxElement':'NONE','relationshipType':'LIKES'}]}, 'spdx-11.1'),
                  ({'creationInfo': dict(base()['creationInfo'], creators=[])}, 'spdx-6.8'),
                  ({'documentNamespace':'relative'}, 'spdx-6.5'),
                  ({'packages': [dict(base()['packages'][0], downloadLocation='file://host/a')]}, 'spdx-7.7')]
        for changes, rule in probes:
            d=base(); d.update(changes); findings=check_document(d)
            self.assertTrue(any(f.rule_id == rule and f.severity == 'error' for f in findings))
            if rule == 'spdx-11.1': self.assertIn(', '.join(RELATIONS), str(findings))
    def test_document_header_and_timestamp_edges(self):
        for value in ('', ' ', None):
            d=base(); d['name']=value; self.assertIn('spdx-6.4', rules(d))
        d=base(); del d['creationInfo']; self.assertTrue({'spdx-6.8','spdx-6.9'} <= rules(d))
        for ns in ('urn:example:1','https://example.org/a%20b','http://[::1]:8080/spdx/demo'):
            d=base(); d['documentNamespace']=ns; self.assertNotIn('spdx-6.5',rules(d))
        for val in ('2026-02-30T12:00:00Z','2026-11-28T12:00:00+00:00'):
            d=base(); d['creationInfo']['created']=val; self.assertIn('spdx-6.9',rules(d))
        for prefix in ('Person: ', 'Organization: ', 'Tool: '):
            d=base(); d['creationInfo']['creators']=[prefix+'example']; self.assertNotIn('spdx-6.8',rules(d))
            d['creationInfo']['creators']=[prefix+'  ']; self.assertIn('spdx-6.8',rules(d))
        for val in ('a b:x','urn:a#b','relative','urn:a[b]','https://example.com/a[b]','https://[.]/x'):
            d=base(); d['documentNamespace']=val; self.assertIn('spdx-6.5',rules(d))
        d=base(); del d['name']; self.assertIn('spdx-6.4',rules(d))
    def test_element_ids_and_duplicate_rules(self):
        d=base(); d['files']=[{'SPDXID':'SPDXRef-Package-a','fileName':'f','checksums':[]}]; self.assertIn('spdx-8.2', rules(d))
        d['snippets']=[{'SPDXID':'SPDXRef-DOCUMENT'}]; self.assertIn('spdx-9.1', rules(d))
        for key in ('packages','files','snippets'):
            d=base(); d[key]={}; self.assertTrue(check_document(d))
        d=base(); d['SPDXID']='wrong'; d['packages'][0]['SPDXID']='SPDXRef-DOCUMENT'
        d['files']=[{'SPDXID':'SPDXRef-DOCUMENT','checksums':[]}]; d['snippets']=[{'SPDXID':'SPDXRef-DOCUMENT'}]
        self.assertTrue({'spdx-7.2','spdx-8.2','spdx-9.1','spdx-8.1'} <= rules(d))
        d=base(); del d['packages'][0]['name']; d['files']=[{'SPDXID':'SPDXRef-Package-a','checksums':[]}]; d['snippets']=[{'SPDXID':'SPDXRef-Package-a'}]
        self.assertTrue({'spdx-7.1','spdx-8.1','spdx-8.2','spdx-9.1'} <= rules(d))
    def test_download_location_allowlist(self):
        for value in ('NONE','NOASSERTION','https://example.org/x','git+ssh://[::1]:22/a@rev#path'):
            d=base(); d['packages'][0]['downloadLocation']=value; self.assertNotIn('spdx-7.7', rules(d))
        for value in ('https://alice@host/x','file://host/a','https://host:99999/','relative'):
            d=base(); d['packages'][0]['downloadLocation']=value; self.assertIn('spdx-7.7',rules(d))
        d=base(); d['packages'][0]['downloadLocation']='https://host:' + '9'*5000; d['dataLicense']='MIT'
        self.assertTrue({'spdx-7.7','spdx-6.2'} <= rules(d))
        d['packages'][0]['downloadLocation']='https://host:' + '0'*5000 + '80'; self.assertNotIn('spdx-7.7',rules(d))
        for val in ('https://user:pass@host/a','cvs+https://host/a','https://host/a b','https://host:0/a','https://[.]/x','https://[:::]/x','https://example.com/a[b]'):
            d=base(); d['packages'][0]['downloadLocation']=val; self.assertIn('spdx-7.7',rules(d))
    def test_download_location_single_fragment_delimiter(self):
        for value in ('https://host/a#fragment', 'https://host/a?q=1#frag/x?y', 'https://host/a?x?y/z', 'git+ssh://host/repo@rev#path/sub', 'https://host#frag', 'https://host?q'):
            d=base(); d['packages'][0]['downloadLocation']=value; self.assertNotIn('spdx-7.7', rules(d), value)
        for value in ('https://host/a#fragment#extra', 'git+ssh://host/repo@rev#path#extra', 'https://host/a?q=1#f#', 'https://host##', 'https://host/a#b?c#d'):
            d=base(); d['packages'][0]['downloadLocation']=value; self.assertIn('spdx-7.7', rules(d), value)
    def test_deep_nesting_reports_instead_of_crashing(self):
        # Verify iterative traversal handles nesting deeper than sys.getrecursionlimit() on all Python versions.
        deep_doc = base()
        nested = []
        cursor = nested
        for _ in range(3000):
            nxt = []
            cursor.append(nxt)
            cursor = nxt
        cursor.append('NOASSERTION')
        deep_doc['aaa'] = nested
        deep_doc['packages'][0]['licenseConcluded'] = 'MIT'
        deep_doc['packages'][0]['licenseDeclared'] = 'MIT'
        self.assertIn('NOASSERTION cannot distinguish unknown information from withheld information', evaluate_cisa_2026(deep_doc).info)
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir) / 'deep_nesting.json'
            # Within every supported Python JSON decoder limit: succeeds cleanly with no traceback.
            text_900 = json.dumps({'aaa': '@@', **base()}).replace('"@@"', '[' * 900 + ']' * 900)
            d = load_spdx_bytes(text_900.encode('utf-8'))
            self.assertIn('NOASSERTION cannot distinguish unknown information from withheld information', evaluate_cisa_2026(d).info)
            tmp.write_text(text_900, encoding='utf-8')
            p = run('--profile', 'cisa-2026', str(tmp))
            self.assertEqual(p.returncode, 0, p.stderr); self.assertNotIn('Traceback', p.stderr)
            # Depth 3000 succeeds on Python 3.12+ and raises RecursionError -> InputError on Python <=3.11.
            text_3000 = json.dumps({'aaa': '@@', **base()}).replace('"@@"', '[' * 3000 + ']' * 3000)
            tmp.write_text(text_3000, encoding='utf-8')
            p = run('--profile', 'cisa-2026', str(tmp))
            self.assertNotIn('Traceback', p.stderr)
            try:
                d = load_spdx_bytes(text_3000.encode('utf-8'), 'deep3000.json')
            except InputError as exc:
                self.assertEqual(str(exc), 'deep3000.json: JSON nesting is too deep')
                self.assertEqual(p.returncode, 2); self.assertIn('JSON nesting is too deep', p.stderr)
            else:
                self.assertIn('NOASSERTION cannot distinguish unknown information from withheld information', evaluate_cisa_2026(d).info)
                self.assertEqual(p.returncode, 0, p.stderr)
            # Deeper than the JSON decoder supports: invalid input, exit 2, no traceback.
            depth = 200000
            text = json.dumps({'aaa': '@@', **base()}).replace('"@@"', '[' * depth + ']' * depth)
            with self.assertRaises(InputError) as ctx: load_spdx_bytes(text.encode('utf-8'), 'deep.json')
            self.assertEqual(str(ctx.exception), 'deep.json: JSON nesting is too deep')
            tmp.write_text(text, encoding='utf-8')
            p = run('--profile', 'cisa-2026', str(tmp))
            self.assertEqual(p.returncode, 2); self.assertNotIn('Traceback', p.stderr); self.assertIn('JSON nesting is too deep', p.stderr)
    def test_checksum_algorithms_and_file_sha1_cardinality(self):
        d=base(); d['files']=[{'SPDXID':'SPDXRef-f','fileName':'f','checksums':[{'algorithm':'SHA1','checksumValue':'a'*40},{'algorithm':'MD5','checksumValue':'ab'}]}]; self.assertNotIn('spdx-8.4',rules(d))
        d['files'][0]['checksums'][0]['checksumValue']='ABC'; self.assertIn('spdx-8.4',rules(d))
        from spdx_doc_check import ALGORITHMS
        for alg in ALGORITHMS:
            d=base(); d['packages'][0]['checksums']=[{'algorithm':alg,'checksumValue':'a'*40 if alg=='SHA1' else 'ab'}]
            self.assertNotIn('spdx-7.10',rules(d),alg)
        for cs in ([{'algorithm':'unknown','checksumValue':'ab'}], [{'algorithm':'SHA1','checksumValue':'A'*40}], [{'algorithm':'SHA1','checksumValue':'a'}], [{'algorithm':'SHA256','checksumValue':'xyz'}]):
            d=base(); d['packages'][0]['checksums']=cs; self.assertIn('spdx-7.10',rules(d))
            d['files']=[{'SPDXID':'SPDXRef-f','fileName':'f','checksums':cs}]; self.assertIn('spdx-8.4',rules(d))
        for count in (0,2):
            d=base(); d['files']=[{'SPDXID':'SPDXRef-f','fileName':'f','checksums':[{'algorithm':'SHA1','checksumValue':'a'*40}]*count}]; self.assertIn('spdx-8.4',rules(d))
    def test_annex_d_license_expression_grammar(self):
        for v in ('MIT','GPL-2.0-only+','MIT WITH Classpath-exception-2.0','(MIT)AND(Apache-2.0)','LicenseRef-x','DocumentRef-a:LicenseRef-b','NONE'):
            self.assertTrue(parse_license_expression(v)[0], v)
        for v in ('','MIT AND','MIT and Apache-2.0','MIT +','LicenseRef-a+','(NONE)','(MIT) WITH x','MIT WITH LicenseRef-a','MIT\nOR x'):
            self.assertFalse(parse_license_expression(v)[0], v)
        deep = '('*5000 + 'MIT' + ')'*5000
        self.assertTrue(parse_license_expression(deep)[0])
        self.assertFalse(parse_license_expression(deep + ')')[0])
        d=base(); d['packages'][0]['licenseConcluded']=deep; self.assertNotIn('spdx-annex-d',rules(d))
        d['packages'][0]['licenseConcluded']=deep[:-1]; self.assertIn('spdx-annex-d',rules(d))
        valid=['MIT OR Apache-2.0','GPL-2.0-only+ WITH exception','(MIT OR Apache-2.0)','NOASSERTION']
        invalid=['MIT OR (NONE)', '(MIT))', 'MIT) OR Apache', 'AND MIT','MIT OR','MIT or Apache','MIT with x','DocumentRef-a','NONE OR MIT','(NOASSERTION)','()','(MIT','MIT WITH x WITH y',' MIT','MIT_foo']
        for value in valid: self.assertTrue(parse_license_expression(value)[0],value)
        for value in invalid:
            self.assertFalse(parse_license_expression(value)[0],value)
            for group, key in [('packages','licenseConcluded'),('packages','licenseDeclared'),('packages','licenseInfoFromFiles'),('files','licenseConcluded'),('files','licenseInfoInFiles'),('snippets','licenseConcluded'),('snippets','licenseInfoInSnippets')]:
                d=base()
                if group!='packages': d[group]=[{'SPDXID':'SPDXRef-extra','fileName':'f','checksums':[]}]
                d[group][0][key]=[value] if key.startswith('licenseInfo') else value
                self.assertIn('spdx-annex-d',rules(d),(group,value))
    def test_relationships_describes_and_external_refs(self):
        d=base(); d['packages'].append({'SPDXID':'SPDXRef-b','name':'b','downloadLocation':'NONE'}); del d['documentDescribes']; self.assertIn('spdx-11.1',rules(d))
        d['relationships']=[{'spdxElementId':'SPDXRef-DOCUMENT','relationshipType':'DESCRIBES','relatedSpdxElement':'SPDXRef-b'}]; self.assertNotIn('spdx-11.1',rules(d))
        for kind in ('DESCRIBED_BY','DESCRIBES'):
            d=base(); d['packages'].append({'SPDXID':'SPDXRef-b','name':'b','downloadLocation':'NONE'}); del d['documentDescribes']
            d['relationships']=[{'spdxElementId':'SPDXRef-b' if kind=='DESCRIBED_BY' else 'SPDXRef-DOCUMENT','relationshipType':kind,'relatedSpdxElement':'SPDXRef-DOCUMENT' if kind=='DESCRIBED_BY' else 'SPDXRef-b'}]
            self.assertNotIn('spdx-11.1',rules(d))
        f={'SPDXID':'SPDXRef-f','fileName':'f','checksums':[{'algorithm':'SHA1','checksumValue':'a'*40}]}
        for mode in ('none','hasFiles','CONTAINS','CONTAINED_BY'):
            d=base(); del d['documentDescribes']; d['files']=[f]; p=d['packages'][0]; p['filesAnalyzed']=True
            if mode=='hasFiles': p['hasFiles']=['SPDXRef-f']
            if mode in ('CONTAINS','CONTAINED_BY'): d['relationships']=[{'spdxElementId':'SPDXRef-Package-a' if mode=='CONTAINS' else 'SPDXRef-f','relationshipType':mode,'relatedSpdxElement':'SPDXRef-f' if mode=='CONTAINS' else 'SPDXRef-Package-a'}]
            self.assertEqual('spdx-11.1' in rules(d),mode=='none')
        for key in ('documentDescribes','hasFiles'):
            d=base(); (d if key=='documentDescribes' else d['packages'][0])[key]=['SPDXRef-missing']; self.assertIn('spdx-11.1',rules(d))
        d=base(); d['relationships']=[{'spdxElementId':'SPDXRef-Package-a','relationshipType':'DEPENDS_ON','relatedSpdxElement':'DocumentRef-x:SPDXRef-y'}]
        self.assertIn('spdx-11.1',rules(d)); d['externalDocumentRefs']=[{'externalDocumentId':'DocumentRef-x'}]; self.assertNotIn('spdx-11.1',rules(d))
        d=base(); del d['documentDescribes']; d['packages']=[]; d['files']=[dict(f), dict(f)]
        findings=check_document(d)
        self.assertIn('spdx-8.2', {x.rule_id for x in findings})
        self.assertTrue(any(x.rule_id=='spdx-11.1' and 'missing DESCRIBES' in x.message for x in findings))
    def test_files_analyzed_false_constraints(self):
        for key, val, rule in [('hasFiles',[],'spdx-7.8'),('licenseInfoFromFiles',[],'spdx-7.14'),('filesAnalyzed','false','spdx-7.8')]:
            d=base(); d['packages'][0][key]=val; self.assertIn(rule,rules(d))
        for key,value in [('packageVerificationCode',{}),('hasFiles',['SPDXRef-f']),('licenseInfoFromFiles',['MIT'])]:
            d=base(); d['packages'][0][key]=value; self.assertIn('spdx-7.14' if key=='licenseInfoFromFiles' else 'spdx-7.8',rules(d))
        for typ in ('CONTAINS','CONTAINED_BY'):
            d=base(); d['files']=[{'SPDXID':'SPDXRef-f','fileName':'f','checksums':[{'algorithm':'SHA1','checksumValue':'a'*40}]}]
            d['relationships']=[{'spdxElementId':'SPDXRef-Package-a' if typ=='CONTAINS' else 'SPDXRef-f','relationshipType':typ,'relatedSpdxElement':'SPDXRef-f' if typ=='CONTAINS' else 'SPDXRef-Package-a'}]
            self.assertIn('spdx-7.8',rules(d))
    def test_verification_code_vectors_and_unsorted_detection(self):
        hashes=[hashlib.sha1(s.encode()).hexdigest() for s in ('alpha\n','bravo\n','charlie\n','doc')]
        self.assertEqual(compute_verification_code(hashes),'d7ba2ebaa692038369ae516a63fcc2de112ece59')
        self.assertEqual(compute_verification_code([]),'da39a3ee5e6b4b0d3255bfef95601890afd80709')
        d=base(); p=d['packages'][0]; p['filesAnalyzed']=True; p['hasFiles']=[]; p['packageVerificationCode']={'packageVerificationCodeValue':'a'*40}; self.assertIn('spdx-7.9',rules(d))
        self.assertEqual(compute_verification_code(hashes[:3]),'d50e2e0c88e83635030da2d17d307ab8d498d2b2')
        self.assertEqual(compute_verification_code(hashes[:1]),'c53a4ca83709154fa8a857b54a328e24ee790ceb')
        d=base(); p=d['packages'][0]; p['filesAnalyzed']=True
        d['files']=[{'SPDXID':'SPDXRef-f'+str(i),'fileName':name,'checksums':[{'algorithm':'SHA1','checksumValue':h}]} for i,(name,h) in enumerate(zip(('./a.txt','./b.txt','./c.txt','./pkg.spdx'),hashes))]
        p['hasFiles']=['SPDXRef-f'+str(i) for i in range(4)]
        for ids, code, excluded in [(p['hasFiles'], 'd7ba2ebaa692038369ae516a63fcc2de112ece59',[]),(p['hasFiles'],'d50e2e0c88e83635030da2d17d307ab8d498d2b2',['pkg.spdx']),(['SPDXRef-f0'],'c53a4ca83709154fa8a857b54a328e24ee790ceb',[]),([], 'da39a3ee5e6b4b0d3255bfef95601890afd80709',[])]:
            p['hasFiles']=ids; p['packageVerificationCode']={'packageVerificationCodeValue':code,'packageVerificationCodeExcludedFiles':excluded}; self.assertNotIn('spdx-7.9',rules(d))
        p['hasFiles']=['SPDXRef-f'+str(i) for i in range(3)]; p['packageVerificationCode']={'packageVerificationCodeValue':'4e17d6915134d44ab47d1904eafb8c161edbcc06'}
        self.assertTrue(any(f.rule_id=='spdx-7.9' and 'matches the unsorted order' in f.message for f in check_document(d)))
        del p['hasFiles']; p['packageVerificationCode']['packageVerificationCodeValue']='a'*40; self.assertNotIn('spdx-7.9',rules(d))
        for typ in ('CONTAINS','CONTAINED_BY'):
            d['relationships']=[{'spdxElementId':'SPDXRef-Package-a' if typ=='CONTAINS' else 'SPDXRef-f0','relationshipType':typ,'relatedSpdxElement':'SPDXRef-f0' if typ=='CONTAINS' else 'SPDXRef-Package-a'}]
            p['packageVerificationCode']['packageVerificationCodeValue']='c53a4ca83709154fa8a857b54a328e24ee790ceb'; self.assertNotIn('spdx-7.9',rules(d))
    def test_verification_code_required_when_files_analyzed(self):
        d = base(); d['packages'][0]['filesAnalyzed'] = True
        findings = check_document(d)
        self.assertTrue(any(f.rule_id == 'spdx-7.9' and f.severity == 'error' for f in findings), findings)
        d = base(); del d['packages'][0]['filesAnalyzed']
        findings = check_document(d)
        self.assertTrue(any(f.rule_id == 'spdx-7.9' and f.severity == 'error' for f in findings), findings)
        d = base()
        self.assertEqual(check_document(d), [])
    def test_cisa_2026_base_and_dual_noassertion(self):
        d=base(); report=evaluate_cisa_2026(d); self.assertEqual(len(report.fields),17); self.assertEqual(len(report.info),2)
        d['packages'][0].update(licenseConcluded='NOASSERTION',licenseDeclared='NOASSERTION'); report=evaluate_cisa_2026(d)
        self.assertEqual(report.fields[14].status,'unknown-marked'); self.assertEqual(len(report.info),3); self.assertIn('both licenseConcluded and licenseDeclared are NOASSERTION; fails SPDX Annex L.2 rule although CISA 2026 allows an explicit unknown marker',report.info)
        self.assertEqual(split_tool_creator('Tool: my-sbom-tool-2.1'),('my-sbom-tool','2.1'))
        self.assertEqual(split_tool_creator('Tool: simple'),('simple',None))
        report=evaluate_cisa_2026(base()); self.assertEqual([f.status for f in report.fields],['present','missing','present','present','missing','present','present','present','present','missing','missing','missing','missing','missing','missing','present','missing'])
        self.assertIn('NOASSERTION cannot distinguish unknown information from withheld information',report.info)
        self.assertIn('created value is acceptable under RFC 9557 only in the SPDX subset form (YYYY-MM-DDThh:mm:ssZ)',report.info)
        self.assertNotIn('compliant',str(report).lower())
    def test_cisa_2026_full_and_multipackage_aggregation(self):
        d=base(); d['packages'].append({'name':'NOASSERTION'}); self.assertEqual(evaluate_cisa_2026(d).fields[15].status,'unknown-marked')
        d['packages']=[]; self.assertEqual(evaluate_cisa_2026(d).fields[15].status,'missing')
        self.assertEqual(run('--profile','cisa-2026','samples/valid.json').returncode,0)
        d=base(); p=d['packages'][0]; p.update(originator='Organization: example',checksums=[{'algorithm':'MD5','checksumValue':'ab'}],externalRefs=[{'referenceCategory':'PACKAGE-MANAGER','referenceType':'purl','referenceLocator':'pkg:pypi/demo@1.0'}],licenseDeclared='MIT',versionInfo='1')
        d['creationInfo']['comment']='Build'; d['relationships']=[{'spdxElementId':p['SPDXID'],'relationshipType':'DEPENDS_ON','relatedSpdxElement':'SPDXRef-other'}]
        report=evaluate_cisa_2026(d); self.assertEqual([f.status for f in report.fields],['present','missing']+['present']*15)
        for ext_ref, expected_status in [
            ({'referenceCategory': 'SECURITY', 'referenceType': 'advisory', 'referenceLocator': 'https://example.com/adv/1'}, 'missing'),
            ({'referenceCategory': 'OTHER', 'referenceType': 'x', 'referenceLocator': 'x'}, 'missing'),
            ({'referenceCategory': 'SECURITY', 'referenceType': 'cpe23Type', 'referenceLocator': 'cpe:2.3:a:example:demo:1.0:*:*:*:*:*:*:*'}, 'present'),
            ({'referenceCategory': 'PERSISTENT-ID', 'referenceType': 'gitoid', 'referenceLocator': 'gitoid:blob:sha1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'}, 'present'),
            # SPDX 2.3 Annex F.2.6 puts swid under SECURITY, not PERSISTENT-ID.
            ({'referenceCategory': 'PERSISTENT-ID', 'referenceType': 'swid', 'referenceLocator': 'urn:swid:example:demo:1.0'}, 'missing'),
            ({'referenceCategory': 'SECURITY', 'referenceType': 'swid', 'referenceLocator': 'swid:2df9de35-0aff-4a86-ace6-f7dddd1ade4c'}, 'present'),
            # SPDX 2.3.1 Annex L.2 maps Component Identifiers to OTHER for SWID or gitoid.
            ({'referenceCategory': 'OTHER', 'referenceType': 'gitoid', 'referenceLocator': 'gitoid:blob:sha1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'}, 'present'),
            ({'referenceCategory': 'OTHER', 'referenceType': 'swid', 'referenceLocator': 'swid:2df9de35-0aff-4a86-ace6-f7dddd1ade4c'}, 'present'),
            ({'referenceCategory': 'OTHER', 'referenceType': 'gitoid', 'referenceLocator': ''}, 'missing'),
        ]:
            p['externalRefs'] = [ext_ref]
            self.assertEqual(evaluate_cisa_2026(d).fields[13].status, expected_status, ext_ref)
        for targets, status in [(['NOASSERTION'],'unknown-marked'),(['NONE','NOASSERTION'],'missing'),(['NONE'],'missing'),(['NONE','SPDXRef-other'],'present')]:
            d['relationships']=[{'spdxElementId':p['SPDXID'],'relationshipType':'DEPENDS_ON','relatedSpdxElement':target} for target in targets]
            self.assertEqual(evaluate_cisa_2026(d).fields[10].status,status)
        d=base(); d['packages'].append({'name':''}); self.assertEqual(evaluate_cisa_2026(d).fields[15].status,'missing')
        for path in ('samples/valid.json','samples/fail.json'):
            self.assertEqual(run(path).returncode,run('--profile','cisa-2026',path).returncode)
    def test_strict_loader_and_single_line_sanitization(self):
        for value in (b'\xff', b'{', b'NaN', b'Infinity', b'-Infinity', b'[]', b'null', b'"str"'):
            with self.assertRaises(InputError): load_spdx_bytes(value)
        from spdx_doc_check.__main__ import clean
        self.assertEqual(clean('a\nb\x7f'),r'a\x0ab\x7f')
        self.assertEqual(clean('bad-\ud800-tool'), r'bad-\ud800-tool')
        script = (
            "import sys\n"
            "from unittest.mock import patch\n"
            "from spdx_doc_check import FileReport, check_document, evaluate_cisa_2026, load_spdx_bytes\n"
            "from spdx_doc_check.__main__ import main\n"
            "raw = b'{\"spdxVersion\":\"SPDX-2.3\",\"dataLicense\":\"CC0-1.0\",\"SPDXID\":\"SPDXRef-DOCUMENT\","
            "\"name\":\"demo\",\"documentNamespace\":\"https://example.com/spdx/demo-1\","
            "\"creationInfo\":{\"created\":\"2026-11-28T12:00:00Z\",\"creators\":[\"Tool: demo-\\\\ud800-1.0\"]},"
            "\"packages\":[{\"SPDXID\":\"SPDXRef-Package-a\",\"name\":\"a\",\"downloadLocation\":\"NONE\",\"filesAnalyzed\":false}]}'\n"
            "doc = load_spdx_bytes(raw, 'mem.json')\n"
            "cisa = evaluate_cisa_2026(doc)\n"
            "report = FileReport('mem.json', {'error':0,'warning':0,'info':len(cisa.info)}, check_document(doc, filename='mem.json'), cisa)\n"
            "with patch('sys.argv', ['spdx_doc_check', '--profile', 'cisa-2026', 'mem.json']), patch('spdx_doc_check.__main__.check_file', return_value=report):\n"
            "    sys.exit(main())\n"
        )
        proc = subprocess.run([sys.executable, '-B', '-c', script], capture_output=True, text=True, encoding='utf-8')
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(r'Tool: demo-\ud800-1.0', proc.stdout)
    def test_cli_samples_and_json_output(self):
        self.assertEqual(run('samples/valid.json').returncode,0)
        result=run('--json','--profile','cisa-2026','samples/valid.json'); self.assertEqual(result.returncode,0); self.assertEqual(len(json.loads(result.stdout)['files'][0]['cisa_2026']['fields']),17)
        self.assertEqual(run('samples/fail.json').returncode,1)
        invalid=run('samples/invalid.json'); self.assertEqual(invalid.returncode,2); self.assertFalse(invalid.stdout)
        expected = EXPECTED_PROFILE
        result=run('samples/valid.json','--profile','cisa-2026'); self.assertEqual(result.stdout,expected)
        result=run('--json','samples/valid.json'); self.assertEqual(result.returncode,0); self.assertIsNone(json.loads(result.stdout)['files'][0]['cisa_2026'])
        result=run('--json','--profile','cisa-2026','samples/valid.json'); obj=json.loads(result.stdout); report=evaluate_cisa_2026(base())
        from dataclasses import asdict
        self.assertEqual(obj['files'][0]['cisa_2026'],asdict(report)); self.assertEqual(obj['counts'],{'error':0,'warning':0,'info':2})
        from unittest.mock import patch
        from io import StringIO
        from spdx_doc_check.__main__ import main
        from spdx_doc_check import FileReport
        d=base(); d['creationInfo']['creators']=['Tool: Compliant-1']; d['creationInfo']['comment']='Build compliant'
        report=FileReport('Compliant.json',{'error':0,'warning':0,'info':2},[],evaluate_cisa_2026(d))
        for args in (['prog','Compliant.json'],['prog','--json','Compliant.json']):
            output=StringIO()
            with patch('sys.argv',args), patch('sys.stdout',output), patch('spdx_doc_check.__main__.check_file',return_value=report): self.assertEqual(main(),0)
            self.assertNotIn('compliant',output.getvalue().lower())
            if '--json' in args: self.assertEqual(json.loads(output.getvalue())['files'][0]['file'],'[redacted].json')
    def test_cli_missing_and_invalid_options(self):
        for args in ((),('--j','samples/valid.json'),('--prof','cisa-2026','samples/valid.json'),('--bogus',),('--profile',),('--profile','ntia-2021','samples/valid.json'),('missing',),('samples',),('samples/valid.json','samples/invalid.json')):
            result=run(*args); self.assertEqual(result.returncode,2,args); self.assertFalse(result.stdout); self.assertTrue(result.stderr)
        result=run('--bogus\nsecond','samples/valid.json')
        self.assertEqual(result.returncode,2); self.assertFalse(result.stdout); self.assertIn(r'\x0a',result.stderr); self.assertNotIn('\nsecond',result.stderr)
        result=run('--COMPLIANT','samples/valid.json'); self.assertNotIn('compliant',result.stderr.lower())
