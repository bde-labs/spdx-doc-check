from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Sequence

@dataclass
class Finding:
    file: str
    rule_id: str
    severity: str
    message: str

@dataclass
class CisaFieldStatus:
    name: str
    status: str
    detail: str

@dataclass
class CisaReport:
    fields: list[CisaFieldStatus]
    info: list[str]

@dataclass
class FileReport:
    file: str
    counts: dict[str, int]
    findings: list[Finding]
    cisa_2026: CisaReport | None

class InputError(ValueError):
    pass

def load_spdx_bytes(raw_bytes: bytes, label: str = '<memory>') -> dict[str, Any]:
    def reject(value: str) -> None:
        raise ValueError('invalid JSON constant ' + value)
    try:
        data = json.loads(raw_bytes.decode('utf-8'), parse_constant=reject)
        if not isinstance(data, dict):
            raise ValueError('top-level value must be an object')
        return data
    except (UnicodeDecodeError, ValueError) as exc:
        raise InputError(f'{label}: {exc}') from exc
    except RecursionError:
        raise InputError(f'{label}: JSON nesting is too deep') from None

def compute_verification_code(file_sha1s: Sequence[str]) -> str:
    return hashlib.sha1(''.join(sorted(file_sha1s)).encode('ascii')).hexdigest()

def split_tool_creator(creator: str) -> tuple[str, str | None]:
    rest = creator[6:] if creator.startswith('Tool: ') else creator
    if '-' in rest:
        name, version = rest.rsplit('-', 1)
        if name and version:
            return name, version
    return rest, None

ID = r'[A-Za-z0-9.-]+'
RESERVED = {'AND', 'OR', 'WITH', 'NONE', 'NOASSERTION'}
def parse_license_expression(expr: Any) -> tuple[bool, str]:
    if expr in ('NONE', 'NOASSERTION'):
        return True, ''
    if not isinstance(expr, str) or not expr or expr != expr.strip() or not re.fullmatch(r'[A-Za-z0-9.+:() \t-]+', expr):
        return False, 'invalid license expression'
    tokens = list(re.finditer(r'[A-Za-z0-9.+:-]+|[()]', expr))
    pos = 0
    depth = 0
    expecting_primary = True
    while pos < len(tokens):
        token = tokens[pos].group()
        if expecting_primary:
            if token == '(':
                depth += 1
                pos += 1
                continue
            if token in RESERVED or token.lower() in {'and', 'or', 'with'}: break
            ref = re.fullmatch(rf'(?:DocumentRef-{ID}:)?LicenseRef-{ID}', token)
            plain = re.fullmatch(rf'{ID}\+?', token) and not token.startswith(('LicenseRef-', 'DocumentRef-'))
            if not (ref or plain): break
            pos += 1
            if pos < len(tokens) and tokens[pos].group() == 'WITH':
                op = tokens[pos]
                if op.start() == tokens[pos-1].end(): break
                pos += 1
                if pos >= len(tokens) or tokens[pos].start() == op.end(): break
                exception = tokens[pos].group()
                if not re.fullmatch(ID, exception) or exception in RESERVED or exception.lower() in {'and', 'or', 'with'} or exception.startswith(('LicenseRef-', 'DocumentRef-')): break
                pos += 1
            expecting_primary = False
        elif token == ')':
            if depth == 0: break
            depth -= 1
            pos += 1
        elif token in ('AND', 'OR'):
            previous = tokens[pos-1]
            if previous.end() == tokens[pos].start() and previous.group() != ')': break
            if pos + 1 >= len(tokens) or (tokens[pos].end() == tokens[pos+1].start() and tokens[pos+1].group() != '('): break
            pos += 1
            expecting_primary = True
        else:
            break
    ok = bool(tokens) and pos == len(tokens) and depth == 0 and not expecting_primary
    return ok, '' if ok else 'invalid license expression'

def nonempty(v: Any) -> bool: return isinstance(v, str) and bool(v.strip())
def _valid_ip_literal(bracketed: str) -> bool:
    if not (bracketed.startswith('[') and bracketed.endswith(']')):
        return False
    inner = bracketed[1:-1]
    if not inner or '%' in inner:
        return False
    if inner[0] in 'vV':
        return bool(re.fullmatch(r"[vV][0-9A-Fa-f]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+", inner))
    try:
        ipaddress.IPv6Address(inner)
        return True
    except ValueError:
        return False

def namespace(v: Any) -> bool:
    if not isinstance(v, str) or '#' in v:
        return False
    m = re.fullmatch(r'([A-Za-z][A-Za-z0-9+.-]*):(.+)', v)
    if not m:
        return False
    rest = m.group(2)
    hier, has_q, query = rest.partition('?')
    if has_q and not re.fullmatch(r"(?:[A-Za-z0-9._~:/?@!$&'()*+,;=-]|%[0-9A-Fa-f]{2})*", query):
        return False
    if hier.startswith('//'):
        authority, _, path = hier[2:].partition('/')
        if not re.fullmatch(r"(?:[A-Za-z0-9._~:/@!$&'()*+,;=-]|%[0-9A-Fa-f]{2})*", path):
            return False
        if '@' in authority:
            userinfo, _, hostport = authority.rpartition('@')
            if not re.fullmatch(r"(?:[A-Za-z0-9._~:!$&'()*+,;=-]|%[0-9A-Fa-f]{2})*", userinfo):
                return False
        else:
            hostport = authority
        if hostport.startswith('['):
            end = hostport.find(']')
            if end == -1 or not _valid_ip_literal(hostport[:end + 1]):
                return False
            tail = hostport[end + 1:]
            if tail and not re.fullmatch(r':[0-9]*', tail):
                return False
        else:
            if '[' in hostport or ']' in hostport:
                return False
            host, has_port, port = hostport.partition(':')
            if not re.fullmatch(r"(?:[A-Za-z0-9._~!$&'()*+,;=-]|%[0-9A-Fa-f]{2})*", host):
                return False
            if has_port and not re.fullmatch(r'[0-9]*', port):
                return False
        return True
    return bool(re.fullmatch(r"(?:[A-Za-z0-9._~:/@!$&'()*+,;=-]|%[0-9A-Fa-f]{2})+", hier))
def creator(v: Any) -> bool:
    return isinstance(v, str) and not re.search(r'[\x00-\x1f\x7f]', v) and any(v.startswith(p) and nonempty(v[len(p):]) for p in ('Person: ', 'Organization: ', 'Tool: '))
def timestamp(v: Any) -> bool:
    if not isinstance(v, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z', v): return False
    try: datetime.strptime(v, '%Y-%m-%dT%H:%M:%SZ'); return True
    except ValueError: return False

_PCHAR = r"(?:[A-Za-z0-9._~:@!$&'()*+,;=-]|%[0-9A-Fa-f]{2})"

def download(v: Any) -> bool:
    if v in ('NONE', 'NOASSERTION'): return True
    if not isinstance(v, str): return False
    # RFC 3986: path, then an optional "?" query, then an optional "#" fragment.
    # Query and fragment may hold "/" and "?", but never a second "#".
    m = re.fullmatch(rf"([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]+)(?:{_PCHAR}|/)*(?:\?(?:{_PCHAR}|[/?])*)?(?:#(?:{_PCHAR}|[/?])*)?", v)
    if not m: return False
    scheme, authority = m.groups(); scheme = scheme.lower()
    if scheme not in {'http','https','ftp','ftps','sftp','ssh','git'}:
        parts = scheme.split('+')
        if len(parts) != 2 or parts[0] not in {'git','hg','bzr','svn'} or parts[1] not in {'http','https','ssh','git','svn','ftp','ftps','sftp'}: return False
    host = re.fullmatch(r'(\[[^\[\]]+\]|[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*)(?::([0-9]+))?', authority)
    if not host: return False
    if host.group(1).startswith('[') and not _valid_ip_literal(host.group(1)):
        return False
    port = host.group(2)
    if port is None: return True
    port = port.lstrip('0')
    return bool(port and len(port) <= 5 and int(port) <= 65535)

ALGORITHMS = set('ADLER32 BLAKE2b-256 BLAKE2b-384 BLAKE2b-512 BLAKE3 MD2 MD4 MD5 MD6 SHA1 SHA224 SHA256 SHA3-256 SHA3-384 SHA3-512 SHA384 SHA512'.split())
RELATIONS = sorted('AMENDS ANCESTOR_OF BUILD_DEPENDENCY_OF BUILD_TOOL_OF CONTAINED_BY CONTAINS COPY_OF DATA_FILE_OF DEPENDENCY_MANIFEST_OF DEPENDENCY_OF DEPENDS_ON DESCENDANT_OF DESCRIBED_BY DESCRIBES DEV_DEPENDENCY_OF DEV_TOOL_OF DISTRIBUTION_ARTIFACT DOCUMENTATION_OF DYNAMIC_LINK EXAMPLE_OF EXPANDED_FROM_ARCHIVE FILE_ADDED FILE_DELETED FILE_MODIFIED GENERATED_FROM GENERATES HAS_PREREQUISITE METAFILE_OF OPTIONAL_COMPONENT_OF OPTIONAL_DEPENDENCY_OF OTHER PACKAGE_OF PATCH_APPLIED PATCH_FOR PREREQUISITE_FOR PROVIDED_DEPENDENCY_OF REQUIREMENT_DESCRIPTION_FOR RUNTIME_DEPENDENCY_OF SPECIFICATION_FOR STATIC_LINK TEST_CASE_OF TEST_DEPENDENCY_OF TEST_OF TEST_TOOL_OF VARIANT_OF'.split())
def checksum(c: Any) -> bool:
    return isinstance(c, dict) and isinstance(c.get('algorithm'), str) and c['algorithm'] in ALGORITHMS and isinstance(c.get('checksumValue'), str) and bool(re.fullmatch(r'[0-9a-f]{40}' if c['algorithm'] == 'SHA1' else r'[0-9a-f]+', c['checksumValue']))

def check_document(doc: dict[str, Any], *, filename: str = '<memory>') -> list[Finding]:
    out: list[Finding] = []
    def err(rule: str, msg: str) -> None: out.append(Finding(filename, rule, 'error', msg))
    for key, expected, rule in [('spdxVersion','SPDX-2.3','spdx-6.1'),('dataLicense','CC0-1.0','spdx-6.2'),('SPDXID','SPDXRef-DOCUMENT','spdx-6.3')]:
        if doc.get(key) != expected: err(rule, f'{key} must be {expected}')
    if not nonempty(doc.get('name')): err('spdx-6.4', 'name must be non-empty')
    if not namespace(doc.get('documentNamespace')): err('spdx-6.5', 'invalid documentNamespace')
    ci = doc.get('creationInfo'); ci = ci if isinstance(ci, dict) else {}
    creators = ci.get('creators')
    if not isinstance(creators, list) or not creators or not all(creator(c) for c in creators): err('spdx-6.8', 'invalid creationInfo.creators')
    if not timestamp(ci.get('created')): err('spdx-6.9', 'invalid creationInfo.created')
    def items(obj: dict, key: str, rule: str) -> list:
        value = obj.get(key, [])
        if not isinstance(value, list): err(rule, f'{key} must be a list'); return []
        return value
    packages = items(doc, 'packages', 'spdx-7.2'); files = items(doc, 'files', 'spdx-8.2'); snippets = items(doc, 'snippets', 'spdx-9.1'); rels = items(doc, 'relationships', 'spdx-11.1')
    seen = {'SPDXRef-DOCUMENT'}; ids = set(); filemap = {}
    for group, idrule, namerule, namekey in ((packages,'spdx-7.2','spdx-7.1','name'),(files,'spdx-8.2','spdx-8.1','fileName'),(snippets,'spdx-9.1',None,None)):
        for item in group:
            if not isinstance(item, dict): err(idrule, 'element must be an object'); continue
            ident = item.get('SPDXID')
            valid = isinstance(ident, str) and re.fullmatch(r'SPDXRef-[A-Za-z0-9.-]+', ident)
            if not valid or ident in seen: err(idrule, f'invalid or duplicate SPDXID: {ident}')
            if isinstance(ident, str):
                seen.add(ident); ids.add(ident)
                if group is files: filemap[ident] = item
            if namekey and not nonempty(item.get(namekey)): err(namerule, f'{namekey} must be non-empty')
            if group is packages and not download(item.get('downloadLocation')): err('spdx-7.7', 'invalid downloadLocation')
            if group is not snippets:
                rule = 'spdx-7.10' if group is packages else 'spdx-8.4'
                checks = items(item, 'checksums', rule)
                for c in checks:
                    if not checksum(c): err(rule, 'invalid checksum')
                if group is files and sum(isinstance(c, dict) and c.get('algorithm') == 'SHA1' for c in checks) != 1: err(rule, 'file must have exactly one SHA1 checksum')
            keys = ('licenseConcluded','licenseDeclared','licenseInfoFromFiles') if group is packages else (('licenseConcluded','licenseInfoInFiles') if group is files else ('licenseConcluded','licenseInfoInSnippets'))
            for key in keys:
                if key not in item: continue
                vals = items(item, key, 'spdx-annex-d') if key.startswith('licenseInfo') else [item[key]]
                for value in vals:
                    if not parse_license_expression(value)[0]: err('spdx-annex-d', f'invalid {key}: {value}')
    ext = {x.get('externalDocumentId') for x in items(doc, 'externalDocumentRefs', 'spdx-11.1') if isinstance(x, dict) and isinstance(x.get('externalDocumentId'), str)}
    def endpoint(v: Any) -> bool:
        if not isinstance(v, str): return False
        if v in ids or v in {'SPDXRef-DOCUMENT','NONE','NOASSERTION'}: return True
        m = re.fullmatch(rf'(DocumentRef-{ID}):SPDXRef-{ID}', v)
        return bool(m and m.group(1) in ext)
    validrels = []
    for r in rels:
        if not isinstance(r, dict): err('spdx-11.1', 'relationship must be an object'); continue
        a, typ, b = r.get('spdxElementId'), r.get('relationshipType'), r.get('relatedSpdxElement')
        if typ not in RELATIONS: err('spdx-11.1', 'invalid relationshipType; allowed: ' + ', '.join(RELATIONS))
        if not endpoint(a) or not endpoint(b): err('spdx-11.1', 'invalid relationship endpoint')
        if endpoint(a) and endpoint(b) and typ in RELATIONS: validrels.append((a,typ,b))
    describes = items(doc, 'documentDescribes', 'spdx-11.1'); described = False
    for x in describes:
        if not isinstance(x, str) or x not in ids or x == 'SPDXRef-DOCUMENT': err('spdx-11.1', 'invalid documentDescribes target')
        else: described = True
    packaged = set()
    for p in packages:
        if not isinstance(p, dict): continue
        pid = p.get('SPDXID'); members = []
        for x in items(p, 'hasFiles', 'spdx-11.1'):
            if not isinstance(x, str) or x not in filemap: err('spdx-11.1', 'invalid hasFiles target')
            elif x not in members: members.append(x)
        for a, typ, b in validrels:
            x = b if a == pid and typ == 'CONTAINS' else a if b == pid and typ == 'CONTAINED_BY' else None
            if x in filemap and x not in members: members.append(x)
        packaged.update(members)
        analyzed = p.get('filesAnalyzed', True)
        if not isinstance(analyzed, bool): err('spdx-7.8', 'filesAnalyzed must be boolean')
        if analyzed is False:
            if 'packageVerificationCode' in p: err('spdx-7.8', 'verification code forbidden when filesAnalyzed is false')
            if 'hasFiles' in p or members: err('spdx-7.8', 'file membership forbidden when filesAnalyzed is false')
            if 'licenseInfoFromFiles' in p: err('spdx-7.14', 'licenseInfoFromFiles forbidden when filesAnalyzed is false')
        elif analyzed is True:
            if 'packageVerificationCode' not in p:
                err('spdx-7.9', 'packageVerificationCode required when filesAnalyzed is true')
            else:
                vc = p['packageVerificationCode']; value = vc.get('packageVerificationCodeValue') if isinstance(vc, dict) else None
                excluded = vc.get('packageVerificationCodeExcludedFiles', []) if isinstance(vc, dict) else None
                if not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{40}', value): err('spdx-7.9', 'invalid verification code')
                if not isinstance(excluded, list) or not all(isinstance(x, str) for x in excluded): err('spdx-7.9', 'invalid excluded files'); continue
                if (members or 'hasFiles' in p) and isinstance(value, str) and re.fullmatch(r'[0-9a-f]{40}', value):
                    norm = lambda x: x[2:] if x.startswith('./') else x
                    hashes = []
                    for ident in members:
                        f = filemap[ident]; name = f.get('fileName')
                        if isinstance(name, str) and norm(name) in [norm(x) for x in excluded]: continue
                        cs = f.get('checksums'); sha = [c['checksumValue'] for c in cs if checksum(c) and c['algorithm'] == 'SHA1'] if isinstance(cs, list) else []
                        if len(sha) != 1: break
                        hashes.append(sha[0])
                    else:
                        expected = compute_verification_code(hashes); unsorted = hashlib.sha1(''.join(hashes).encode('ascii')).hexdigest()
                        if value != expected: err('spdx-7.9', 'verification code mismatch' + ('; matches the unsorted order' if value == unsorted and value != expected else ''))
    for a, typ, b in validrels:
        if (a == 'SPDXRef-DOCUMENT' and typ == 'DESCRIBES' and b not in {'NONE','NOASSERTION'}) or (b == 'SPDXRef-DOCUMENT' and typ == 'DESCRIBED_BY' and a not in {'NONE','NOASSERTION'}): described = True
    unpackaged_files = sum(
        1 for item in files
        if not (isinstance(item, dict) and isinstance(item.get('SPDXID'), str) and item['SPDXID'] in packaged)
    )
    if len(packages) + unpackaged_files > 1 and not described: err('spdx-11.1', 'missing DESCRIBES relationship')
    return out

def evaluate_cisa_2026(doc: dict[str, Any]) -> CisaReport:
    fields: list[CisaFieldStatus] = []
    def add(name: str, status: str, detail: str) -> None: fields.append(CisaFieldStatus(name, status, detail))
    ci = doc.get('creationInfo'); ci = ci if isinstance(ci, dict) else {}
    creators = ci.get('creators'); creators = [c for c in creators if creator(c)] if isinstance(creators, list) else []
    add('SBOM Author', 'present' if creators else 'missing', creators[0] if creators else 'no valid creator')
    add('SBOM Author Signature', 'missing', 'no SPDX 2.3.1 field; signature is external')
    version = doc.get('spdxVersion') == 'SPDX-2.3'
    add('SBOM Data Format Name', 'present' if version else 'missing', 'SPDX' if version else 'invalid spdxVersion')
    add('SBOM Data Format Version', 'present' if version else 'missing', '2.3' if version else 'invalid spdxVersion')
    comment = ci.get('comment')
    context = isinstance(comment, str) and bool(re.search(r'\b(Design|Source|Build|Analyzed|Deployed|Runtime)\b', comment))
    add('SBOM Generation Context', 'present' if context else 'unknown-marked' if comment == 'NOASSERTION' else 'missing', comment if context or comment == 'NOASSERTION' else 'no Annex L.2 lifecycle keyword in creationInfo.comment')
    created = ci.get('created'); validtime = timestamp(created)
    add('SBOM Timestamp', 'present' if validtime else 'missing', created if validtime else 'invalid creationInfo.created')
    tool = next((c for c in creators if c.startswith('Tool: ')), None)
    name, ver = split_tool_creator(tool) if tool else (None, None)
    add('SBOM Tool Name', 'present' if name else 'missing', f'{name} (last-hyphen split heuristic)' if name else 'no Tool creator')
    add('SBOM Tool Version', 'present' if ver else 'missing', f'{ver} (last-hyphen split heuristic)' if ver else 'no tool version (last-hyphen split heuristic)')
    ns = doc.get('documentNamespace'); validns = namespace(ns)
    add('SBOM Version', 'present' if validns else 'missing', f'documentNamespace approximation ({ns})' if validns else 'invalid documentNamespace approximation')
    packages = doc.get('packages'); packages = packages if isinstance(packages, list) else []
    relations = doc.get('relationships'); relations = relations if isinstance(relations, list) else []
    def state(v: Any) -> str: return 'unknown-marked' if v == 'NOASSERTION' else 'present' if nonempty(v) else 'missing'
    def aggregate(values: list[str]) -> str:
        return 'missing' if not values or 'missing' in values else 'unknown-marked' if 'unknown-marked' in values else 'present'
    def field(name: str, detail: str, fn: Any) -> None:
        add(name, aggregate([fn(p) if isinstance(p, dict) else 'missing' for p in packages]), detail)
    field('Component Producer', 'packages[].originator (clause 7.6)', lambda p: 'unknown-marked' if p.get('originator') == 'NOASSERTION' else 'present' if creator(p.get('originator')) and p['originator'].startswith(('Person: ', 'Organization: ')) else 'missing')
    def dependency(p: dict) -> str:
        targets = [r.get('relatedSpdxElement') for r in relations if isinstance(r, dict) and r.get('spdxElementId') == p.get('SPDXID') and r.get('relationshipType') == 'DEPENDS_ON']
        return 'present' if any(isinstance(t, str) and t not in {'NONE','NOASSERTION'} for t in targets) else 'unknown-marked' if targets and all(t == 'NOASSERTION' for t in targets) else 'missing'
    field('Component Dependency Relationship', 'no DEPENDS_ON relationship' if not any(isinstance(r, dict) and r.get('relationshipType') == 'DEPENDS_ON' for r in relations) else 'packages[].DEPENDS_ON relationships', dependency)
    def has_checksum(p: dict) -> str:
        checks = p.get('checksums'); return 'present' if isinstance(checks, list) and any(checksum(c) for c in checks) else 'missing'
    field('Component Hash Value', 'packages[].checksums[].checksumValue (clause 7.10)', has_checksum)
    field('Component Hash Algorithm', 'packages[].checksums[].algorithm (clause 7.10)', has_checksum)
    def refs(p: dict) -> str:
        entries = p.get('externalRefs')
        allowed_types = {
            'PACKAGE-MANAGER': {'purl', 'maven-central', 'npm', 'nuget', 'bower', 'pypi'},
            'PACKAGE_MANAGER': {'purl', 'maven-central', 'npm', 'nuget', 'bower', 'pypi'},
            # SPDX 2.3 Annex F lists only swh and gitoid as PERSISTENT-ID types.
            'PERSISTENT-ID': {'swh', 'gitoid'},
            'PERSISTENT_ID': {'swh', 'gitoid'},
            'SECURITY': {'cpe22Type', 'cpe23Type', 'swid'},
            # SPDX 2.3.1 Annex L.2 maps Component Identifiers to OTHER for SWID or gitoid.
            'OTHER': {'swid', 'gitoid'},
        }
        return 'present' if isinstance(entries, list) and any(
            isinstance(x, dict)
            and isinstance(x.get('referenceCategory'), str)
            and isinstance(x.get('referenceType'), str)
            and x.get('referenceType') in allowed_types.get(x.get('referenceCategory'), set())
            and nonempty(x.get('referenceLocator'))
            for x in entries
        ) else 'missing'
    field('Component Identifiers', 'packages[].externalRefs[] (clause 7.21)', refs)
    def license_state(p: dict) -> str:
        states = [state(p.get(k)) for k in ('licenseConcluded','licenseDeclared')]
        return 'present' if 'present' in states else 'unknown-marked' if 'unknown-marked' in states else 'missing'
    field('Component License', 'packages[].licenseConcluded or licenseDeclared (clauses 7.13, 7.15)', license_state)
    field('Component Name', 'packages[].name (clause 7.1)', lambda p: state(p.get('name')))
    field('Component Version', 'packages[].versionInfo (clause 7.3; Annex L.2 prints 7.1 in error)', lambda p: state(p.get('versionInfo')))
    def contains_unknown(value: Any) -> bool:
        # Explicit stack: deeply nested input must not hit the recursion limit.
        stack = [value]
        while stack:
            item = stack.pop()
            if isinstance(item, dict): stack.extend(item.values())
            elif isinstance(item, list): stack.extend(item)
            elif item == 'NOASSERTION': return True
        return False
    info = []
    if contains_unknown(doc): info.append('NOASSERTION cannot distinguish unknown information from withheld information')
    if any(isinstance(p, dict) and p.get('licenseConcluded') == p.get('licenseDeclared') == 'NOASSERTION' for p in packages): info.append('both licenseConcluded and licenseDeclared are NOASSERTION; fails SPDX Annex L.2 rule although CISA 2026 allows an explicit unknown marker')
    if validtime: info.append('created value is acceptable under RFC 9557 only in the SPDX subset form (YYYY-MM-DDThh:mm:ssZ)')
    return CisaReport(fields, info)

def check_file(path: str | Path, *, profile: str | None = None) -> FileReport:
    if profile not in (None, 'cisa-2026'): raise InputError('invalid profile')
    label = str(path)
    try: raw = Path(path).read_bytes()
    except OSError as exc: raise InputError(f'{label}: {exc}') from exc
    doc = load_spdx_bytes(raw, label); findings = check_document(doc, filename=label)
    report = evaluate_cisa_2026(doc) if profile else None
    counts = {key: sum(f.severity == key for f in findings) for key in ('error','warning','info')}
    if report: counts['info'] += len(report.info)
    return FileReport(label, counts, findings, report)
