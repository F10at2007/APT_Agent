"""Keep unconfirmed observations distinct from submitted attack evidence."""
from .schema import parse_timestamp


def separate_observations(report):
    if report.verdict!='inconclusive' or not report.timeline:
        return report,[]
    original=report.observations+report.timeline
    observations=[node.model_copy(update={'step_index':index}) for index,node in enumerate(original,1)]
    moved=[key for node in report.timeline for key in node.supporting_log_ids]
    return report.model_copy(update={'timeline':[],'affected_hosts':[],'observations':observations}),moved


def normalize_observations(report,evidence):
    """Anchor contextual aggregates to an actual cited record, preserving every ID.

    This never edits an attack node. Unknown IDs remain invalid and are rejected.
    Observation coordinates represent one source record, not an asserted attack.
    """
    nodes=[]
    changes=[]
    for node in report.observations:
        rows=[evidence[key] for key in node.supporting_log_ids if key in evidence]
        if len(rows)==len(node.supporting_log_ids) and rows and not any(
                r.host==node.host and parse_timestamp(r.timestamp)==parse_timestamp(node.timestamp) for r in rows):
            anchor=next((r for r in rows if r.host==node.host),rows[0])
            changes.append(dict(log_ids=node.supporting_log_ids,before_host=node.host,before_timestamp=node.timestamp,
                                after_host=anchor.host,after_timestamp=anchor.timestamp))
            node=node.model_copy(update={'host':anchor.host,'timestamp':anchor.timestamp})
        nodes.append(node)
    ordered=sorted(nodes,key=lambda n:(parse_timestamp(n.timestamp),n.host,n.step_index))
    if ordered!=nodes:
        changes.append({'ordering':'Context observations sorted chronologically; no attack facts edited'})
    return report.model_copy(update={'observations':[n.model_copy(update={'step_index':i}) for i,n in enumerate(ordered,1)]}),changes
