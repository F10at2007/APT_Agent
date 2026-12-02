"""Resolve local validation config without persisting or printing credentials."""
import os
from pathlib import Path
import re

VARIABLE = re.compile(r'\$\{([A-Za-z_][A-Za-z0-9_]*)\}')
NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')


def load_model_config(path, environ=None):
    environment = os.environ if environ is None else environ
    raw = {}
    for line in Path(path).read_text(encoding='utf-8-sig').splitlines():
        text = line.strip()
        if text.startswith('export '):
            text = text[7:].lstrip()
        key, separator, value = text.partition('=')
        key, value = key.strip(), value.strip()
        if not separator or not NAME.fullmatch(key):
            continue
        if value[:1] in {'\"', "'"}:
            quote = value[0]
            end = value.find(quote, 1)
            if end < 0 or value[end + 1:].strip().split('#', 1)[0].strip():
                raise ValueError(f'Invalid quoted configuration: {key}')
            value = value[1:end]
        else:
            value = re.split(r'\s+#', value, maxsplit=1)[0].rstrip()
        raw[key] = value

    def resolve(value, visiting):
        def replace(match):
            name = match[1]
            if name in visiting:
                raise ValueError(f'Cyclic configuration reference: {name}')
            referenced = environment.get(name, raw.get(name))
            if referenced is None:
                raise ValueError(f'Missing configuration variable: {name}')
            return resolve(referenced, visiting | {name})
        expanded = VARIABLE.sub(replace, value)
        if '${' in expanded:
            raise ValueError('Unresolved configuration expression')
        return expanded

    result = {}
    for key in ('BASE_URL', 'API_KEY', 'MODEL_NAME'):
        value = resolve(raw.get(key, environment.get(key, '')), {key}).strip()
        if not value or '\r' in value or '\n' in value:
            raise ValueError(f'Missing or invalid configuration: {key}')
        result[key] = value
    return result
