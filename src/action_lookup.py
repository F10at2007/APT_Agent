"""Complete local identity lookup with bounded output, without LLM filtering.

Unrelated busy-window records are scanned locally, never sent as attack evidence.
Both direct counterparts and possible conflicting counterparts are retained.
"""
from .corroboration import WINDOW,_kind,relation
from .log_engine import LOG_FIELDS,SELECT_LOG_FIELDS
from .schema import LogRecord,parse_timestamp


def get_action_evidence(engine,log_ids,limit=100,max_scan_records=20000):
    identities=list(dict.fromkeys(log_ids))
    if not identities or len(identities)>100 or not 1<=limit<=engine.max_query_limit:
        raise ValueError('Require 1..100 anchor IDs and a valid output limit')
    anchors=[LogRecord.model_validate(r) for r in engine.get_logs_by_ids(identities)]
    if len(anchors)!=len(identities) or any(_kind(r) is None for r in anchors):
        raise ValueError('All anchors must exist and describe supported creation or service-install events')
    clauses=[]
    params=[]
    for row in anchors:
        center=parse_timestamp(row.timestamp)
        clauses.append('(lower(host)=lower(?) AND event_time BETWEEN ? AND ?)')
        params.extend([row.host,center-2*WINDOW,center+2*WINDOW])
    scope="("+' OR '.join(clauses)+") AND ((lower(channel)=? AND event_id='1') OR "\
          "(lower(channel)='security' AND event_id IN ('4688','4697')) OR (lower(channel)='system' AND event_id='7045'))"
    params.append('microsoft-windows-sysmon/operational')
    scanned=engine._connection.execute('SELECT count(*) FROM logs WHERE '+scope,params).fetchone()[0]
    if scanned>max_scan_records:
        raise ValueError('Identity lookup scan budget exceeded; no partial result can establish uniqueness')
    def rows():
        cursor=engine._connection.cursor()
        try:
            cursor.execute('SELECT '+SELECT_LOG_FIELDS+' FROM logs WHERE '+scope,params)
            while batch:=cursor.fetchmany(256):
                for values in batch:
                    yield LogRecord.model_validate(dict(zip(LOG_FIELDS,values)))
        finally:
            cursor.close()
    direct={}
    for row in rows():
        if any(relation(anchor,row) for anchor in anchors):
            direct[row.log_id]=row
            if len(direct)>limit:
                raise ValueError('Too many matching counterparts; output would be incomplete')
    relevant=dict(direct)
    for row in rows():
        if row.log_id not in relevant and any(relation(candidate,row) for candidate in direct.values()):
            relevant[row.log_id]=row
            if len(relevant)>limit:
                raise ValueError('Ambiguity neighborhood exceeds output limit; abstaining')
    return [row.model_dump() for row in sorted(relevant.values(),key=lambda r:(parse_timestamp(r.timestamp),r.log_id))]
