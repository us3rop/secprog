"""Bounded metadata plus binary file contents inside the authenticated payload."""
import base64
from datetime import datetime, timezone
import json
import struct

from sfm.errors import VaultError
from sfm.memory import wipe
from sfm.paths import filename
from sfm.storage import MAX_FILE, MAX_VAULT

MAX_ENTRIES = 10000
MAX_INDEX = 12 * 1024 * 1024


def unique_dict(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError()
        result[key] = value
    return result


def parse_json(raw):
    return json.loads(raw, object_pairs_hook=unique_dict)


def pack(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode('ascii')


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def stored_name(name):
    try:
        return filename(name)
    except VaultError:
        raise ValueError() from None


def metadata(index):
    if not isinstance(index, dict) or len(index) > MAX_ENTRIES:
        raise ValueError()
    for name, row in index.items():
        stored_name(name)
        if not isinstance(row, dict) or set(row) != {'size', 'created', 'modified'}:
            raise ValueError()
        if type(row['size']) is not int or not 0 <= row['size'] <= MAX_FILE:
            raise ValueError()
        for label in ('created', 'modified'):
            stamp = row[label]
            if not isinstance(stamp, str) or len(stamp) != 25:
                raise ValueError()
            date = datetime.fromisoformat(stamp)
            if date.tzinfo != timezone.utc or date.isoformat(timespec='seconds') != stamp:
                raise ValueError()


def release(entries):
    for row in entries.values():
        wipe(row['data'])
    entries.clear()


def serialize(entries):
    index = {name: {k: v for k, v in row.items() if k != 'data'}
             for name, row in entries.items()}
    metadata(index)
    header = pack(index)
    total = 4 + len(header) + sum(len(row['data']) for row in entries.values())
    if len(header) > MAX_INDEX or total > MAX_VAULT:
        raise VaultError()
    out = bytearray(total)
    try:
        struct.pack_into('>I', out, 0, len(header))
        offset = 4 + len(header)
        out[4:offset] = header
        for name in sorted(entries):
            data = entries[name]['data']
            if len(data) != index[name]['size']:
                raise VaultError()
            out[offset:offset + len(data)] = data
            offset += len(data)
        return out
    except BaseException:
        wipe(out)
        raise


def deserialize(raw):
    if len(raw) < 4:
        raise ValueError()
    length, = struct.unpack_from('>I', raw)
    offset = 4 + length
    if length > MAX_INDEX or offset > len(raw):
        raise ValueError()
    index = parse_json(raw[4:offset])
    metadata(index)
    if offset + sum(row['size'] for row in index.values()) != len(raw):
        raise ValueError()
    entries = {}
    try:
        for name in sorted(index):
            row = index[name]
            end = offset + row['size']
            entries[name] = dict(row, data=raw[offset:end])
            offset = end
        return entries
    except BaseException:
        release(entries)
        raise


def legacy(raw):
    rows = parse_json(raw)
    if not isinstance(rows, dict) or len(rows) > MAX_ENTRIES:
        raise ValueError()
    entries = {}
    try:
        for name, row in rows.items():
            if not isinstance(row, dict) or set(row) != {'size', 'created', 'modified', 'data'}:
                raise ValueError()
            name = stored_name(name)
            encoded = row.pop('data')
            metadata({name: row})
            if not isinstance(encoded, str) or len(encoded) != 4 * ((row['size'] + 2) // 3):
                raise ValueError()
            entries[name] = dict(row, data=bytearray(base64.b64decode(encoded, validate=True)))
            if len(entries[name]['data']) != row['size']:
                raise ValueError()
        return entries
    except BaseException:
        release(entries)
        raise
