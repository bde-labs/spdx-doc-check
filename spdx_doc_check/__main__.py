import argparse
import json
import re
import sys
from dataclasses import asdict
from . import InputError, check_file

def clean(s):
    text = re.sub(r'[\x00-\x1f\x7f]', lambda m: f'\\x{ord(m.group()):02x}', str(s))
    text = re.sub(r'[\ud800-\udfff]', lambda m: f'\\u{ord(m.group()):04x}', text)
    return re.sub(r'(?i)compliant', '[redacted]', text)

def redact(value):
    if isinstance(value, str): return re.sub(r'(?i)compliant', '[redacted]', value)
    if isinstance(value, list): return [redact(item) for item in value]
    if isinstance(value, dict): return {key: redact(item) for key, item in value.items()}
    return value

class ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, f'{clean(self.prog)}: error: {clean(message)}\n')

def main():
    parser = ArgumentParser(allow_abbrev=False)
    parser.prog = clean(parser.prog)
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--profile', choices=['cisa-2026'])
    parser.add_argument('files', nargs='+')
    args = parser.parse_args()
    try: reports = [check_file(path, profile=args.profile) for path in args.files]
    except InputError as exc:
        print(clean(exc), file=sys.stderr); return 2
    counts = {k: sum(r.counts[k] for r in reports) for k in ('error','warning','info')}
    if args.json:
        print(json.dumps(redact({'files': [asdict(r) for r in reports], 'counts': counts})))
    else:
        for r in reports:
            label = clean(r.file)
            for f in r.findings: print(f'{label} {f.rule_id} {f.severity}: {clean(f.message)}')
            if r.cisa_2026:
                for f in r.cisa_2026.fields: print(f'{label} cisa-2026 {f.status}: {clean(f.name)} - {clean(f.detail)}')
                for info in r.cisa_2026.info: print(f'{label} cisa-2026 info: {clean(info)}')
            print(f"{label}: {r.counts['error']} errors, {r.counts['warning']} warnings, {r.counts['info']} info")
    return int(counts['error'] > 0)

if __name__ == '__main__': sys.exit(main())
