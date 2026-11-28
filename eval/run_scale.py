"""Measure ingestion/query scaling in isolated workers; no model calls."""

import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

from src.log_engine import LogEngine


def peak_memory():
    if sys.platform != 'win32':
        return None
    import ctypes
    from ctypes import wintypes
    class Counters(ctypes.Structure):
        _fields_ = [('cb', wintypes.DWORD), ('PageFaultCount', wintypes.DWORD)] + [
            (name, ctypes.c_size_t) for name in ('PeakWorkingSetSize', 'WorkingSetSize', 'QuotaPeakPagedPoolUsage',
            'QuotaPagedPoolUsage', 'QuotaPeakNonPagedPoolUsage', 'QuotaNonPagedPoolUsage', 'PagefileUsage', 'PeakPagefileUsage')]
    counters = Counters()
    counters.cb = ctypes.sizeof(counters)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    api = ctypes.WinDLL('psapi', use_last_error=True)
    api.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
    if not api.GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
        raise ctypes.WinError(ctypes.get_last_error())
    return counters.PeakWorkingSetSize


def worker(count):
    directory = ROOT/'eval/results/scale'
    directory.mkdir(parents=True, exist_ok=True)
    path = directory/f'logs_{count}.jsonl'
    start = datetime(2025,1,1,tzinfo=timezone.utc)
    template = {'host':'workstation.lab', 'channel':'Microsoft-Windows-Sysmon/Operational',
                'event_id':'1', 'user':'SYSTEM', 'process_name':'svchost.exe', 'parent_process':'services.exe',
                'command_line':'svchost.exe -k netsvcs', 'raw_msg':'routine service activity'}
    generated = perf_counter()
    with path.open('w', encoding='utf-8') as target:
        for index in range(count):
            row = template | {'log_id': f'log-{index}', 'timestamp': (start+timedelta(seconds=index)).isoformat(),
                              'process_guid': f'guid-{index}', 'pid': str(10000+index)}
            if index == count//2:
                row.update(process_name='rundll32.exe', process_guid='selected-process', pid='42',
                           command_line=r'rundll32.exe comsvcs.dll, MiniDump 768 C:\ProgramData\cache.dmp full')
            target.write(json.dumps(row, separators=(',',':'))+'\n')
    generation_seconds = perf_counter()-generated
    began = perf_counter()
    with LogEngine(path) as engine:
        ingestion = perf_counter()-began
        timings = {}
        for name, query in (
            ('structured', lambda: engine.query_logs(process_name='rundll32.exe')),
            ('process_tree', lambda: engine.get_process_tree('workstation.lab', process_guid='selected-process')),
            ('entity_search', lambda: engine.search_entity_across_hosts('MiniDump')),
            ('summary', lambda: engine.summarize_logs()),
        ):
            began = perf_counter()
            found = query()
            timings[name] = perf_counter()-began
            if name != 'summary':
                assert [row['log_id'] for row in found] == [f'log-{count//2}']
        assert engine.record_count == count
        result = {'records': count, 'file_bytes': path.stat().st_size, 'generation_seconds': generation_seconds,
                  'ingestion_seconds': ingestion, 'query_seconds': timings, 'peak_working_set_bytes': peak_memory(),
                  'correct_query_results': True, 'scope': 'Synthetic query scaling, not model detection accuracy'}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--counts', type=int, nargs='+', default=[1000,10000,100000])
    parser.add_argument('--worker-count', type=int)
    args = parser.parse_args()
    counts = [args.worker_count] if args.worker_count is not None else args.counts
    if any(count < 100 or count > 1_000_000 for count in counts):
        parser.error('counts must be between 100 and 1000000')
    if args.worker_count is not None:
        print(json.dumps(worker(args.worker_count)))
        return
    results = []
    for count in counts:
        completed = subprocess.run([sys.executable, str(Path(__file__).resolve()), '--worker-count', str(count)],
                                   capture_output=True, text=True, check=True, timeout=300)
        result = json.loads(completed.stdout)
        results.append(result)
        print(json.dumps(result), flush=True)
    summary = ROOT/'eval/results/scale/summary.json'
    previous = json.loads(summary.read_text(encoding='utf-8')) if summary.exists() else []
    combined = {row['records']: row for row in previous + results}
    summary.write_text(json.dumps([combined[key] for key in sorted(combined)], indent=2)+'\n', encoding='utf-8')


if __name__ == '__main__':
    main()
