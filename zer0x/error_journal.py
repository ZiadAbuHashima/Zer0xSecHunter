#!/usr/bin/env python3
"""Summarize recorded failures from a saved SQLite run, without rerunning work."""
from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import sys


LABELS = {
    'stage_failed': 'Stage failed',
    'stage_budget_exhausted': 'Stage budget exhausted',
    'ai_error': 'Model error',
    'ai_budget_exhausted': 'Model budget exhausted',
    'reask_error': 'Recovery error',
    'checkpoint_declined': 'Operator declined checkpoint',
}
STAGES = frozenset('scope enumerate wildcard resolve liveness portscan crawl js_analysis api_discovery correlate report'.split())


def _utc(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        instant = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return instant.astimezone(timezone.utc).isoformat() if instant.tzinfo else None
    except (OverflowError, ValueError):
        return None


def read_journal(path: Path, *, limit: int = 100) -> dict:
    if not 1 <= limit <= 1000:
        raise ValueError('limit must be between 1 and 1000')
    if not path.is_file():
        raise FileNotFoundError('saved database not found')
    # Do not use immutable=1: that can hide committed rows in WAL files.
    uri = path.resolve().as_uri() + '?mode=ro'
    marks = ','.join('?' for _ in LABELS)
    with closing(sqlite3.connect(uri, uri=True, timeout=2)) as db:
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA trusted_schema=OFF')
        table = db.execute("SELECT type FROM sqlite_schema WHERE name='events'").fetchone()
        if table != ('table',):
            raise ValueError('database does not contain a saved events table')
        db.execute('BEGIN')  # Counts and records use the same read snapshot.
        totals = dict(db.execute(
            f'SELECT kind, COUNT(*) FROM events WHERE kind COLLATE BINARY IN ({marks}) GROUP BY kind',
            tuple(LABELS),
        ))
        result = db.execute(
            f'SELECT seq, ts, kind, substr(reason, 1, 24) FROM events '
            f'WHERE kind COLLATE BINARY IN ({marks}) ORDER BY seq DESC LIMIT ?',
            (*LABELS, limit),
        )
        records = []
        for seq, ts, kind, reason_prefix in result:
            stage = reason_prefix.partition(':')[0] if isinstance(reason_prefix, str) else ''
            records.append({'event': seq if type(seq) is int else None, 'utc': _utc(ts),
                            'category': kind, 'label': LABELS[kind],
                            'stage': stage if kind.startswith('stage_') and stage in STAGES else None})
    return {'total_recorded': sum(totals.values()), 'shown': len(records),
            'counts': dict(sorted(totals.items())), 'records': records}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('database', type=Path, help='path to a saved run.db')
    parser.add_argument('--limit', type=int, default=100, help='newest records to show (1 to 1000)')
    parser.add_argument('--json', action='store_true', help='write a structured report to stdout')
    args = parser.parse_args()
    try:
        data = read_journal(args.database, limit=args.limit)
    except (OSError, ValueError, sqlite3.Error) as exc:
        detail = str(exc) if type(exc) in (ValueError, FileNotFoundError) else 'could not read saved event records'
        print(f'Error journal: {detail}', file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print(f"Saved events: {data['total_recorded']} · Showing: {data['shown']}")
        for key, count in data['counts'].items():
            print(f'{LABELS[key]}: {count}')
        for row in data['records']:
            print(f"#{row['event']}  {row['utc'] or 'time unknown'}  {row['label']}"
                  + (f"  ({row['stage']})" if row['stage'] else ''))
        if not data['records']:
            print('No matching failure or checkpoint events were recorded. This is not a clean bill of health.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
